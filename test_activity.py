"""Integration with the same stateless MCP transport as server.py."""

import contextvars
import tempfile
import unittest
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any, Literal

import httpx
from mcp.server import MCPServer

import activity


def running(fn):
    async def test(self):
        async with AsyncExitStack() as stack:
            await self.setup_mcp(stack)
            await fn(self)

    return test


class ActivityTests(unittest.IsolatedAsyncioTestCase):
    async def setup_mcp(self, stack):
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.role = contextvars.ContextVar("role", default="chatgpt")
        self.allowed = {"tower", "windows"}
        local, remote = MCPServer("local"), MCPServer("remote")

        @remote.tool()
        async def sample(
            target: str, op: Literal["read", "stat"], request_id: str
        ) -> dict[str, Any]:
            return {"error": "denied", "stdout": request_id}

        self.wrap = activity.install(
            local, remote, self.role, self.allowed.__contains__, self.root
        )
        stack.callback(self.wrap.close)
        app = remote.streamable_http_app(
            streamable_http_path="/chatgpt",
            stateless_http=True,
            json_response=True,
            json_cancel_on_disconnect=True,
            max_request_body_size=196608,
        )
        await stack.enter_async_context(app.router.lifespan_context(app))
        self.client = await stack.enter_async_context(
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.wrap(app)),
                base_url="http://127.0.0.1:8764",
                headers={"accept": "application/json, text/event-stream"},
            )
        )

    async def call(self, name="activity", **args):
        r = await self.client.post(
            "/chatgpt",
            json={
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": name, "arguments": args},
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(r.content), int(r.headers["content-length"]))
        result = r.json()["result"]
        self.assertFalse(result.get("isError"), result)
        self.last = result["_meta"]["towerbridge/call_id"]
        return result["structuredContent"]

    @running
    async def test_history(self):
        secret = "sensitive-test-only-value"
        await self.call("sample", target="tower", op="read", request_id=secret)
        cid = self.last
        row = await self.call(op="review", call_id=cid)
        self.assertEqual(
            (row["target"], row["operation"], row["status"]),
            ("tower", "read", "denied"),
        )
        self.assertEqual(row["article_id"], "approval")
        self.assertNotIn(secret.encode(), (self.root / "activity.sqlite").read_bytes())
        self.assertEqual((self.root / "activity.sqlite").stat().st_mode & 0o777, 0o600)
        self.assertEqual(
            (await self.call(op="remote", target="tower"))["items"][0]["call_id"], cid
        )
        self.allowed.remove("tower")
        self.assertEqual(
            (await self.call(op="result", call_id=cid))["error"], "no_evidence"
        )
        self.allowed.add("tower")
        self.role.set("codex")
        self.assertEqual(
            (await self.call(op="result", call_id=cid))["error"], "no_evidence"
        )
        self.assertEqual((await self.call(op="recent", target="tower"))["items"], [])

    @running
    async def test_preferences_support(self):
        self.assertEqual((await self.call(op="identity"))["role"], "chatgpt")
        cid = self.last
        self.assertIn("error", await self.call("activity_settings", page_size=51))
        await self.call("activity_settings", page_size=1)
        self.assertEqual((await self.call(op="config"))["page_size"], 1)
        first = await self.call(op="recent")
        second = await self.call(op="recent", cursor=first["next_cursor"])
        self.assertLess(second["items"][0]["seq"], first["items"][0]["seq"])
        self.assertTrue((await self.call(op="usage"))["groups"])
        article = (await self.call(op="search_help", query="Offline"))["articles"][0]
        self.assertEqual(
            await self.call(op="article", article_id="connection"), article
        )
        args = {"call_id": cid, "article_id": "connection"}
        case = await self.call("support_report", **args, outcome="opened")
        self.assertFalse(case["delivery"])
        await self.call(
            "support_report", **args, outcome="resolved", case_id=case["case_id"]
        )
        self.assertEqual(
            (await self.call(op="cases"))["items"][0]["outcome"], "resolved"
        )
        self.role.set("hermes")
        self.assertEqual((await self.call(op="config"))["page_size"], 15)
        self.assertEqual((await self.call(op="cases"))["items"], [])

    @running
    async def test_interrupted(self):
        async def interrupted(scope, receive, send):
            raise ConnectionError

        async def fragment():
            return {
                "type": "http.request",
                "body": b'{"method":"tools/call","params":{"name":"bad-secret"}}',
            }

        with self.assertRaises(ConnectionError):
            await self.wrap(interrupted)(
                {"type": "http", "method": "POST", "path": "/chatgpt"}, fragment, None
            )
        item = (await self.call(op="recent"))["items"][1]
        self.assertEqual((item["tool"], item["status"]), ("unknown", "outcome_unknown"))

    @running
    async def test_limits(self):
        r = await self.client.post("/chatgpt", content=b"x" * 196609)
        self.assertEqual(r.status_code, 413)
        self.assertEqual(
            activity.targets("transfer_file", {"source": "windows"}),
            ("windows", "tower"),
        )

    @running
    async def test_retention_and_restart(self):
        import sqlite3
        from contextlib import closing

        await self.call(op="identity")
        old = self.last
        await self.call(
            "support_report", call_id=old, article_id="approval", outcome="opened"
        )
        await self.call(op="config")
        interrupted = self.last
        with closing(sqlite3.connect(self.root / "activity.sqlite")) as db, db:
            db.execute("UPDATE calls SET started=1 WHERE call_id=?", (old,))
            db.execute(
                "UPDATE calls SET status='running' WHERE call_id=?", (interrupted,)
            )
        # Re-open after a simulated interrupted request, without invoking the original action.
        activity.install(
            MCPServer("local"),
            MCPServer("remote"),
            self.role,
            self.allowed.__contains__,
            self.root,
        ).close()
        self.assertEqual(
            (await self.call(op="result", call_id=interrupted))["status"],
            "outcome_unknown",
        )
        self.assertEqual(
            (await self.call(op="result", call_id=old))["error"], "no_evidence"
        )
        self.assertEqual((await self.call(op="cases"))["items"], [])

    @running
    async def test_chunks_and_large_response(self):
        import json

        request = iter([b'{"method":"tools/', b'call","params":{"name":"sample"}}'])

        async def receive():
            body = next(request)
            return {
                "type": "http.request",
                "body": body,
                "more_body": not body.endswith(b"}"),
            }

        seen = []

        async def send(message):
            seen.append(message)

        async def app(scope, receive, send):
            self.assertEqual(
                json.loads((await receive())["body"])["method"], "tools/call"
            )
            await send({"type": "http.response.start", "status": 200})
            await send({"type": "http.response.body", "body": b"x" * 1048577})

        await self.wrap(app)(
            {"type": "http", "method": "POST", "path": "/chatgpt"}, receive, send
        )
        self.assertEqual(len(seen[1]["body"]), 1048577)
        self.assertEqual(
            (await self.call(op="recent"))["items"][1]["status"], "outcome_unknown"
        )

    @running
    async def test_result_filters_and_client_report(self):
        await self.call(
            "sample", target="tower", op="stat", request_id="synthetic-secret"
        )
        cid = self.last
        result = await self.call(op="result", call_id=cid)
        self.assertEqual(result["result"], {"error": "denied"})
        query = {"target": "tower", "tool_name": "sample", "since": result["started"]}
        self.assertEqual(
            (await self.call(op="remote", **query))["items"][0]["call_id"], cid
        )
        self.assertEqual(
            (await self.call(op="recent", tool_name="activity", target="tower"))[
                "items"
            ],
            [],
        )
        self.assertEqual(
            (await self.call(op="recent", since="2099-01-01T00:00:00Z"))["items"], []
        )
        self.assertEqual(
            (await self.call(op="usage", **query))["groups"][0]["calls"], 1
        )
        self.assertEqual(
            (await self.call(op="recent", since="2026-01-01"))["error"], "invalid_since"
        )
        self.assertEqual(
            (await self.call(op="recent", tool_name="sql' OR 1=1"))["error"],
            "invalid_tool_name",
        )
        row = await self.call(op="review", call_id=cid, client_signal="blocked")
        self.assertTrue(row["server_evidence"])
        self.assertEqual(row["diagnosis"], "permission")
        missing = await self.call(
            op="review", call_id="missing", client_signal="timeout"
        )
        self.assertFalse(missing["server_evidence"])
        self.assertEqual(missing["reported_by_client"], "timeout")
        self.assertEqual(missing["client_block"], "unknown")

    def test_projection(self):
        self.assertEqual(
            activity.projection(
                {
                    "status": "test-secret",
                    "os": "linux",
                    "error": {},
                    "pid": True,
                    "size": 123,
                    "ok": "secret",
                    "done": True,
                    "matches": ["secret"],
                    "stdout": "test-secret",
                    "data": {"ok": True},
                }
            ),
            {"os": "linux", "size": 123, "done": True, "matches_count": 1},
        )
