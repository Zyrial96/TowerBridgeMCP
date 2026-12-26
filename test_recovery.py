"""Reopen the real staging store after loss of the server process at publication."""

import asyncio
import contextvars
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import host
from ledger import Ledger

NAME = "sample.txt"
RID = "test-request-001"
BASE = b"before\n"
ADDED = b"after\n"


class Catalog:
    def __init__(self):
        self.tools = {}

    def tool(self, **kw):
        def register(fn):
            self.tools[fn.__name__] = fn
            return fn

        return register


def start(state, role="codex", cleanup=None):
    api = Catalog()
    principal = contextvars.ContextVar("principal", default=role)
    _, close = host.install(
        api,
        Catalog(),
        principal,
        lambda target: target == "tower",
        {"tower": {"roles": ["codex", "chatgpt"]}},
        state.parent,
        state,
        {},
    )
    if cleanup:
        cleanup(close)
    return api.tools


def append(tools, request_id=RID, content=ADDED):
    return tools["host_files"](
        "tower",
        "staging",
        "append",
        NAME,
        {"sha256": hashlib.sha256(BASE).hexdigest(), "content": content.decode()},
        request_id,
    )


def disconnect_after_save(_, actor, ref, result):
    if ref == RID and result.get("sha256") == hashlib.sha256(BASE + ADDED).hexdigest():
        os._exit(47)
    raise AssertionError("fault boundary not reached")


class Restart(unittest.IsolatedAsyncioTestCase):
    def start(self, role="codex"):
        return start(self.state, role, self.addCleanup)

    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name).resolve() / "state"
        self.state.mkdir(mode=0o700)
        tools = self.start()
        row = await tools["host_files"](
            "tower",
            "staging",
            "write",
            NAME,
            {"content": BASE.decode()},
            "initial-write",
        )
        self.assertIn("sha256", row)
        self.path = self.state / "host_codex_tower" / NAME

    async def test_disconnect(self):
        result = await asyncio.to_thread(
            subprocess.run,
            [sys.executable, __file__, "crash", str(self.state)],
            check=False,
            timeout=12,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 47, result.stderr.decode()[-400:])
        self.assertEqual(self.path.read_bytes(), BASE + ADDED)
        written = self.path.stat().st_ino
        tools = self.start()
        status = tools["write_status"]

        async def reconcile(path=NAME):
            return await status("tower", "files", RID, "reconcile", "staging", path)

        self.assertEqual(
            (await status("tower", "files", RID))["status"], "outcome_unknown"
        )
        self.assertTrue((await append(tools, "different-id"))["blocked"])
        self.assertEqual((await append(tools))["previous"], "outcome_unknown")
        self.assertEqual(
            (await append(tools, content=b"different"))["error"], "request_conflict"
        )
        self.assertEqual(
            (await reconcile("other.txt"))["error"], "no_matching_evidence"
        )
        self.assertEqual(
            (await self.start("chatgpt")["write_status"]("tower", "files", RID))[
                "error"
            ],
            "unknown_request",
        )
        self.assertEqual((await status("mac", "files", RID))["error"], "denied")
        self.assertEqual(
            (await status("tower", "documents", RID))["error"], "unknown_request"
        )
        self.assertTrue((await reconcile())["verified"])
        self.assertEqual((await append(tools))["previous"], "complete")
        self.assertEqual(
            (await self.start()["write_status"]("tower", "files", RID))["status"],
            "complete",
        )
        self.assertEqual(self.path.read_bytes(), BASE + ADDED)
        self.assertEqual(self.path.stat().st_ino, written)

    async def test_mismatch_and_absence_remain_blocked(self):
        with patch.object(Ledger, "done", side_effect=TimeoutError):
            self.assertEqual((await append(self.start()))["error"], "outcome_unknown")
        tools = self.start()
        for replacement in (b"foreign\n", None):
            if replacement is None:
                self.path.unlink()
            else:
                self.path.write_bytes(replacement)
            row = await tools["write_status"](
                "tower", "files", RID, "reconcile", "staging", NAME
            )
            self.assertTrue(row["blocked"])
            self.assertFalse(row["verified"])
            self.assertFalse(row["retry"])
            self.assertEqual((await append(tools))["previous"], "outcome_unknown")
            self.assertEqual(
                self.path.read_bytes() if self.path.exists() else None, replacement
            )

    async def test_ack_loss_after_commit(self):
        tools = self.start()
        await append(tools)
        again = self.start()
        self.assertEqual(
            (await again["write_status"]("tower", "files", RID))["status"], "complete"
        )
        self.assertEqual((await append(again))["error"], "duplicate")
        self.assertEqual(self.path.read_bytes(), BASE + ADDED)

    async def test_document_id_required(self):
        tools = self.start()
        result = await tools["document"](
            "tower",
            "staging",
            "create",
            "docx",
            destination="draft.docx",
            options={"markdown": "synthetic"},
        )
        self.assertEqual(result.structured_content["error"], "request_id")


if __name__ == "__main__" and sys.argv[1:2] == ["crash"]:
    with patch.object(Ledger, "done", disconnect_after_save):
        asyncio.run(append(start(Path(sys.argv[2]))))
