"""Approved, short-lived, per-device SSH channels. No command in SSH_ORIGINAL_COMMAND."""

import asyncio
import base64
import json
import re
import time

from vmcommon import clean


class Session:
    def __init__(self):
        self.p = None
        self.id = None
        self.info = {}
        self.deadline = 0
        self.lock = asyncio.Lock()

    def close(self):
        if self.p:
            self.p.close()
        self.p = None
        self.id = None

    async def exchange(self, msg):
        self.p.stdin.write(json.dumps(msg) + "\n")
        await self.p.stdin.drain()
        line = await asyncio.wait_for(self.p.stdout.readline(), 8)
        return json.loads(line)

    async def execute(self, a, op, approval_id, shell, directory, text, offset, length):
        async with self.lock:
            if time.monotonic() >= self.deadline or (
                self.p and self.p.exit_status is not None
            ):
                self.close()
            if op == "list":
                return {"sessions": [self.info] if self.id else []}
            if not re.fullmatch("[a-f0-9]{32}", approval_id):
                return {"error": "approval_required"}
            if op == "start":
                if self.id:
                    return {"error": "busy"}
                await a.call("identity")
                self.p = await a.pool[a.key].create_process("fixed")
                result = await self.exchange(
                    dict(
                        op="session",
                        id=approval_id,
                        hash=a.target,
                        previous=shell,
                        path=directory,
                    )
                )
                if "error" in result:
                    self.close()
                    return result
                self.deadline = time.monotonic() + result["seconds"]
                self.id = approval_id
                self.info = {"session_id": self.id, "shell": shell, **result}
                return self.info
            if approval_id != self.id:
                return {"error": "unknown_session"}
            if (a.config / (a.key + ".disabled")).exists():
                self.close()
                return {"error": "disabled"}
            if op == "stop":
                try:
                    return await self.exchange({"op": "stop"})
                finally:
                    self.close()
            if len(text) > 4096 or not 1 <= length <= 8192:
                return {"error": "size"}
            row = await self.exchange({"op": op, "input": text})
            if "error" in row:
                return row
            data = base64.b64decode(row.pop("data")).decode(errors="replace")
            data = re.sub(
                r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*\x07)", "", data
            ).replace("\r", "")
            body = clean(data)
            if row["truncated"]:
                return {"error": "output_limit", "truncated": True}
            if offset < 0:
                offset = max(0, len(body) + offset)
            end = min(len(body), offset + length)
            return {
                "merged": True,
                "content": body[offset:end],
                "next_cursor": end,
                "truncated": end < len(body),
            }


class Job(Session):
    def __init__(self):
        super().__init__()
        self.completed = {}

    def page(self, source, offset, length):
        row = source.copy()
        for stream in ("stdout", "stderr"):
            data = row[stream]
            start = max(0, len(data) + offset) if offset < 0 else offset
            row[stream] = data[start : start + length]
            row[stream + "_cursor"] = min(len(data), start + length)
            if start + length < len(data):
                row["truncated"] = True
        return row

    async def request(self, a, op, approval_id, directory, argv, env, offset, length):
        async with self.lock:
            if time.monotonic() >= self.deadline:
                self.close()
            self.completed = {
                k: v for k, v in self.completed.items() if v[0] > time.monotonic()
            }
            if op == "poll" and approval_id in self.completed and 1 <= length <= 8192:
                return self.page(self.completed[approval_id][1], offset, length)
            if op == "jobs":
                return {"jobs": [self.info] if self.id else []}
            if not re.fullmatch("[a-f0-9]{32}", approval_id):
                return {"error": "approval_required"}
            if op == "process_start":
                if self.id:
                    return {"error": "busy"}
                msg = json.dumps(
                    {"argv": argv, "env": env},
                    sort_keys=True,
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode()
                if not argv or len(msg) > 8192 or not directory:
                    return {"error": "arguments"}
                await a.call("identity")
                self.p = await a.pool[a.key].create_process("fixed")
                result = await self.exchange(
                    dict(
                        op="process",
                        id=approval_id,
                        hash=a.target,
                        previous="process",
                        path=directory,
                        data=base64.b64encode(msg).decode(),
                    )
                )
                if "error" in result:
                    self.close()
                    return result
                self.deadline = time.monotonic() + result["seconds"]
                self.id = approval_id
                self.info = {"task_id": approval_id, **result}
                return self.info
            if approval_id != self.id:
                return {"error": "unknown_task"}
            if (a.config / (a.key + ".disabled")).exists():
                self.close()
                return {"error": "disabled"}
            if not 1 <= length <= 8192:
                return {"error": "size"}
            row = await self.exchange(
                {"op": {"poll": "read", "terminate": "stop", "force": "force"}[op]}
            )
            if "error" in row:
                return row
            if row.get("status") == "exited":
                self.close()
            if row.get("truncated"):
                return {
                    "error": "output_limit",
                    "truncated": True,
                    "exit_code": row.get("exit_code"),
                }
            for stream in ("stdout", "stderr"):
                row[stream] = clean(
                    base64.b64decode(row.get(stream, "")).decode(errors="replace")
                )
            if row.get("status") == "exited":
                if len(self.completed) >= 4:
                    self.completed.pop(next(iter(self.completed)))
                self.completed[approval_id] = (time.monotonic() + 120, row)
            return self.page(row, offset, length)
