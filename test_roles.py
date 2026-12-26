"""Role and target policy on the real HTTP transport, including the audit projection."""

import asyncio
import base64
import json
import secrets
import sqlite3
import unittest
from contextlib import closing

import httpx

from device_policy import permits
from documents import operate
from test_bootstrap import SOURCE, isolated_server


async def handle_document(reader, writer):
    """Use the project's document processor behind an isolated test socket."""
    try:
        job = json.loads(await reader.readline())
        meta, data = operate(base64.b64decode(job["data"]), job["options"])
        result = {"metadata": meta, "output": base64.b64encode(data or b"").decode()}
        writer.write(json.dumps(result).encode() + b"\n")
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


class Authorization(unittest.IsolatedAsyncioTestCase):
    def test_strict_grants(self):
        for grants in (None, {}, {"codex": "files"}, {"codex": ["files", "other"]}):
            self.assertFalse(
                permits({"roles": ["codex"], "tools": grants}, "codex", "files")
            )
        self.assertFalse(permits({"roles": ["observer"]}, "observer", "files"))
        self.assertFalse(permits({"roles": ["chatgpt"]}, "codex", "files"))
        self.assertTrue(permits({"roles": ["codex"]}, "codex", "files"))

    async def test_roles_and_audit(self):
        profile = json.loads((SOURCE / "devices.example.json").read_text())
        profile["tower"]["tools"] = {
            "codex": ["files", "documents"],
            "chatgpt": ["terminal"],
        }
        profile["mac"]["tools"] = {
            "codex": ["terminal"],
            "chatgpt": ["files", "documents"],
        }
        sensitive = "synthetic-payload-" + secrets.token_hex(8)
        cloud = secrets.token_hex(32)
        marker = "private-" + secrets.token_hex(6)
        ids = {}

        def prepare(config, state):
            with (config / "tokens.env").open("a") as out:
                out.write("chatgpt " + cloud + "\n")

        with isolated_server(profile, prepare=prepare) as (url, local, config, state):
            handler = await asyncio.start_unix_server(
                handle_document, str(state / "doc")
            )
            async with (
                handler,
                httpx.AsyncClient(base_url=url, trust_env=False) as http,
            ):
                for role, endpoint, headers in (
                    ("codex", "/mcp", local),
                    ("chatgpt", "/chatgpt", {"x-towerbridge": "Bearer " + cloud}),
                ):

                    async def call(tool, target, permitted, **args):
                        r = await http.post(
                            endpoint,
                            headers={
                                **headers,
                                "Accept": "application/json, text/event-stream",
                            },
                            json={
                                "jsonrpc": "2.0",
                                "id": 16,
                                "method": "tools/call",
                                "params": {
                                    "name": tool,
                                    "arguments": {"target": target, **args},
                                },
                            },
                        )
                        self.assertEqual(r.status_code, 200)
                        result = r.json()["result"]
                        cid = result["_meta"]["towerbridge/call_id"]
                        self.assertRegex(cid, r"^[a-f0-9]{32}$")
                        self.assertNotIn(cid, ids)
                        ids[cid] = (
                            role,
                            tool,
                            target,
                            "returned" if permitted else "denied",
                        )
                        data = result["structuredContent"]
                        if permitted:
                            self.assertNotIn("error", data)
                        else:
                            self.assertEqual(data["error"], "denied")
                        return data

                    for target in ("tower", "mac"):
                        docs = (target == "tower") == (role == "codex")
                        file = marker + ".txt"
                        saved = await call(
                            "host_files",
                            target,
                            docs,
                            area="staging",
                            op="write",
                            path=file,
                            request_id=marker,
                            options={"content": sensitive},
                        )
                        if docs:
                            self.assertIn("sha256", saved)
                        row = await call(
                            "host_files",
                            target,
                            docs,
                            area="staging",
                            op="read",
                            path=file,
                        )
                        if docs:
                            self.assertEqual(row["content"], sensitive)
                        session = await call(
                            "host_session", target, not docs, op="list"
                        )
                        if not docs:
                            self.assertEqual(session["sessions"], [])
                        word = await call(
                            "document",
                            target,
                            docs,
                            area="staging",
                            op="create",
                            format="docx",
                            destination=marker + ".docx",
                            options={
                                "markdown": sensitive,
                                "request_id": marker + "-doc",
                            },
                        )
                        folder = state / ("host_" + role + "_" + target)
                        self.assertEqual((folder / (marker + ".docx")).exists(), docs)
                        if docs:
                            self.assertIn("sha256", word)
                            data = await call(
                                "document",
                                target,
                                True,
                                area="staging",
                                op="read",
                                format="docx",
                                path=marker + ".docx",
                            )
                            self.assertIn(sensitive, json.dumps(data))
                        else:
                            self.assertFalse((folder / file).exists())

            with closing(sqlite3.connect(state / "activity.sqlite")) as db:
                rows = db.execute(
                    "SELECT call_id,role,tool,target,status FROM calls"
                ).fetchall()
                self.assertEqual(len(rows), 18)
                self.assertEqual({row[0]: row[1:] for row in rows}, ids)
                for tool in ("host_files", "document", "host_session"):
                    self.assertEqual(
                        {row[-1] for row in rows if row[2] == tool},
                        {"returned", "denied"},
                    )
                self.assertEqual(
                    db.execute(
                        "SELECT count(request_ref) FROM calls WHERE tool='document'"
                    ).fetchone()[0],
                    4,
                )
            for db in state.glob("*.sqlite*"):
                raw = db.read_bytes()
                for text in (
                    marker,
                    sensitive,
                    cloud,
                    local["Authorization"].split()[1],
                ):
                    self.assertFalse(text.encode() in raw, db.name)
