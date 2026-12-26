import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import vmmaint as m


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo = self.root / "hermes-agent"
        self.repo.mkdir()
        state = patch.multiple(m, HOME=self.root, REPO=self.repo)
        state.start()
        self.addCleanup(state.stop)

    def test_refuse_mutation(self):
        for op in ("restart_gateway", "update", "repair_dependencies", "run"):
            with self.assertRaises(ValueError):
                m.handle(op, {})

    def test_gateway_state(self):
        with patch.object(m, "_probe") as probe:
            probe.return_value.gateway.return_value = {
                "service": "active",
                "state": "stale",
            }
            self.assertFalse(m.handle("health", {})["ok"])

    def test_cache_identity_and_age(self):
        commit = "a" * 40
        (self.repo / "install-stamp.json").write_text(
            json.dumps({"baseVersion": "1.0.8", "commit": commit})
        )
        path = self.root / "source-checks" / ("b" * 16 + ".json")
        path.parent.mkdir()
        entry = {
            "ts": time.time(),
            "identity": {"root": str(self.repo), "head": commit},
            "status": {
                "supported": True,
                "updateAvailable": True,
                "sourceVersion": "1.1.0",
            },
        }
        probe = Mock()
        probe.updates.return_value = {"source": "local_git_tags"}
        path.write_text(json.dumps(entry))
        self.assertEqual(m.updates(probe)["target"], "1.1.0")
        for changed in (
            dict(entry, ts=0),
            dict(entry, identity={"root": str(self.repo), "head": "b" * 40}),
        ):
            path.write_text(json.dumps(changed))
            self.assertIsNone(m.updates(probe)["available"])

    def test_validation_never_executes(self):
        root = self.root / "scripts"
        root.mkdir()
        (root / "a.py").write_text("raise RuntimeError()")
        (root / "b.py").write_text("def bad(:\n    pass")
        (root / "c.sh").write_text("exit 123")
        result = m.handle("validate_scripts", {"limit": 1})
        self.assertTrue(result["ok"])
        self.assertEqual(result["next_offset"], 1)
        result = m.handle("validate_scripts", {"offset": 1})
        self.assertEqual(result["failed"], [{"file": "b.py", "line": 1}])

    def test_symlink_refused(self):
        (self.root / "config.yaml").symlink_to(self.repo)
        with self.assertRaises(OSError):
            m._read(self.root / "config.yaml")

    def test_database_no_creation(self):
        db = self.root / "state.db"
        with m.closing(sqlite3.connect(db)) as conn:
            conn.execute("CREATE TABLE sample(id INTEGER)")
        original = db.read_bytes()
        checks = m.handle("database_health", {})["checks"]
        self.assertEqual(checks["state.db"], "quick_check_ok")
        self.assertEqual(checks["cron/notepad.db"], "unavailable")
        self.assertFalse((self.root / "cron").exists())
        self.assertEqual(original, db.read_bytes())


if __name__ == "__main__":
    unittest.main()
