import asyncio
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from hostfiles import FileError
from transfers import Transfers
from ledger import Ledger
from url_read import fetch


class Controls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Ledger(self.root)
        self.addCleanup(self.store.db.close)

    def test_unknown_restart(self):
        self.assertIsNone(
            self.store.begin("chatgpt_tower", "id", ["private-synthetic"])
        )
        db = Ledger(self.root)
        self.addCleanup(db.db.close)
        self.assertEqual(
            db.begin("chatgpt_tower", "id", ["private-synthetic"])["previous"],
            "outcome_unknown",
        )
        self.assertEqual(
            db.begin("chatgpt_tower", "id", ["new"])["error"], "request_conflict"
        )
        self.assertIsNone(db.begin("chatgpt_mac", "id", ["new"]))
        self.assertNotIn(
            b"private-synthetic", (self.root / "requests.sqlite").read_bytes()
        )

    def test_existing_unresolved_request_stays_blocked(self):
        payload = ["write", "example"]
        fingerprint = hashlib.sha256(json.dumps(payload).encode()).hexdigest()
        with self.store.db:
            self.store.db.execute(
                "INSERT INTO requests(actor,id,ts,hash,status) VALUES(?,?,?,?,?)",
                ("actor", "preupgrade", 1, fingerprint, "outcome_unknown"),
            )
        prior = self.store.begin("actor", "preupgrade", payload)
        self.assertEqual(
            prior, {"error": "duplicate", "previous": "outcome_unknown", "retry": False}
        )
        self.assertEqual(
            self.store.begin("actor", "preupgrade", ["other"])["error"],
            "request_conflict",
        )

    def test_url(self):
        key = "host_chatgpt_tower"
        url = "http://127.0.0.1/"
        with self.assertRaises(FileError):
            fetch(self.root, key, url)
        (self.root / "urls.json").write_text(json.dumps({key: [url]}))
        with patch("socket.create_connection") as dial:
            with self.assertRaises(FileError):
                fetch(self.root, key, url)
            dial.assert_not_called()

    def test_failure_does_not_repeat(self):
        class Fake:
            def __init__(self, key):
                self.key = key
                self.writes = 0

            async def call(self, op, path, **kw):
                if op == "stat":
                    return {"sha256": "abc", "size": 1}
                if op == "get":
                    return {"data": "YQ==", "size": 1}
                if op == "put":
                    self.writes += 1
                    raise TimeoutError

        a, b = Fake("a"), Fake("b")
        copies = Transfers(self.store.db)

        def run(op, path="p"):
            return asyncio.run(copies.run(a, b, path, "q", "request", op, 1, False))

        with self.assertRaises(TimeoutError):
            run("start")
        self.assertEqual(run("resume")["status"], "outcome_unknown")
        self.assertEqual(b.writes, 1)
        with self.assertRaises(FileError):
            run("resume", "other")

    def test_case_collision(self):
        class Directory:
            async def call(self, *args):
                return {"names": ["Test", "test"], "directories": []}

        with self.assertRaises(FileError):
            asyncio.run(Transfers(self.store.db).manifest(Directory(), "d"))
