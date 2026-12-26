"""One private disposable Linux PTY. No connection to a host shell."""

import asyncio
import secrets
import asyncssh


class Terminal:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.reader = None
        self.key = None
        self.code = None
        self.data = ""
        self.proc = None
        self.conn = None
        self.sent = 0

    async def collect(self):
        try:
            async with asyncio.timeout(135):
                while part := await self.proc.stdout.read(4096):
                    if len(self.data) + len(part) > 262144:
                        self.code = 125
                        break
                    self.data += part
                await self.proc.wait_closed()
                self.code = self.proc.exit_status
        except (OSError, asyncssh.Error, TimeoutError):
            self.code = -1
        finally:
            self.conn.close()
            asyncio.get_running_loop().call_later(300, self.expire, self.key)

    def expire(self, key):
        if self.key == key:
            self.data = ""
            self.key = None

    async def request(self, host, op, task, text, offset):
        async with self.lock:
            if len(text.encode()) > 4096 or offset < 0:
                return {"error": "size"}
            if op == "start":
                if self.reader and not self.reader.done():
                    return {"error": "busy"}
                try:
                    async with asyncio.timeout(8):
                        self.conn = await asyncssh.connect(
                            host,
                            username="root",
                            config=None,
                            agent_path=None,
                            known_hosts="/config/known_hosts",
                            client_keys=["/config/pty.env"],
                            connect_timeout=4,
                        )
                        self.proc = await self.conn.create_process(
                            "lab",
                            encoding="utf-8",
                            errors="replace",
                            stderr=asyncssh.DEVNULL,
                        )
                except (OSError, asyncssh.Error, ValueError):
                    if self.conn:
                        self.conn.close()
                    return {"error": "unavailable", "retry": False}
                self.key = secrets.token_hex(16)
                self.code = None
                self.sent = 0
                self.data = ""
                self.reader = asyncio.create_task(self.collect())
            elif not self.key or task != self.key:
                return {"error": "unknown_task"}
            if op in ("start", "input") and text:
                if self.reader.done():
                    return {"error": "finished"}
                self.sent += len(text.encode())
                if self.sent > 65536:
                    return {"error": "size"}
                try:
                    self.proc.stdin.write(text)
                    await asyncio.wait_for(self.proc.stdin.drain(), 2)
                except (OSError, asyncssh.Error, TimeoutError):
                    return {"error": "outcome_unknown", "retry": False}
            if op == "cancel" and not self.reader.done():
                self.conn.close()
                await asyncio.wait([self.reader], timeout=2)
            if op != "cancel" and not self.reader.done() and len(self.data) <= offset:
                for _ in range(10):
                    await asyncio.sleep(0.035)
                    if len(self.data) > offset or self.reader.done():
                        break
            part = self.data[offset : offset + 4096]
            return {
                "task": self.key,
                "running": not self.reader.done(),
                "exit_code": self.code,
                "output": part,
                "next": offset + len(part),
                "untrusted": True,
            }
