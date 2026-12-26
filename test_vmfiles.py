"""No network or real Hermes data. Exercise the staging editor in a temporary HOME."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import vmfiles as files


class FilesTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.work = self.root / "maintenance/towerbridge"
        self.work.mkdir(parents=True)
        self.path = "maintenance/towerbridge/test.py"
        self.file = self.root / self.path
        (self.root / "scripts").mkdir()
        settings = patch.multiple(files, HOME=self.root, WORK=self.work)
        settings.start()
        self.addCleanup(settings.stop)

    def call(self, op, **args):
        return files.handle(op, {"path": self.path, **args})

    def test_roundtrip(self):
        sha = self.call("write", content="print('ä')\n")["sha256"]
        self.file.chmod(0o750)
        self.assertTrue(self.call("validate")["valid"])
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.call("write", content="overwrite")
        with self.assertRaisesRegex(ValueError, "match_count"):
            self.call("edit", pattern="missing", content="", sha256=sha)
        changed = self.call("edit", pattern="ä", content="ß", sha256=sha)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o750)
        self.assertEqual(self.call("stat")["sha256"], changed["sha256"])
        self.assertEqual(self.call("read", offset=7, limit=1)["content"], "ß")
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.call("append", content="x", sha256=sha)
        ref = changed["backup_id"]
        self.assertIn("+print('ß')", self.call("diff", backup_id=ref)["content"])
        self.call("restore", backup_id=ref, sha256=changed["sha256"])
        self.assertEqual(self.call("read")["sha256"], sha)
        self.call("append", content="broken(\n", sha256=sha)
        self.assertFalse(self.call("validate")["valid"])
        self.assertEqual(
            self.call("search", pattern="broken")["content"], "2: broken(\n"
        )
        self.assertEqual(
            self.call("read", start_line=2, end_line=2)["content"], "broken(\n"
        )

    def test_confined(self):
        for path in (
            "../test.py",
            "/etc/passwd",
            "scripts/.env",
            "scripts/a.key",
            "scripts/token.py",
            "maintenance/towerbridge/../test.py",
            "scripts/run.py",
            "hermes-agent/main.py",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.call("write", path=path, content="x")
        source = self.root / "scripts/run.py"
        source.write_text("pass\n")
        self.file.symlink_to(source)
        (self.work / "dir").symlink_to(source.parent)
        for path in (self.path, "maintenance/towerbridge/dir/run.py"):
            with self.assertRaises(ValueError):
                self.call("read", path=path)
        self.file.unlink()
        os.link(source, self.file)
        with self.assertRaises(ValueError):
            self.call("read")

    def test_backup_integrity(self):
        self.file.write_text("before")
        ref = self.call("backup")["backup_id"]
        (self.work.parent / ".towerbridge-backups" / ref).write_text("bad")
        with self.assertRaises(ValueError):
            self.call("restore", backup_id=ref, sha256=self.call("stat")["sha256"])
        self.assertEqual(self.file.read_text(), "before")

    def test_copy_move(self):
        (self.root / "scripts/run.py").write_text("pass\n")
        self.call("mkdir", path="maintenance/towerbridge/run")
        sha = self.call("copy", path="scripts/run.py", destination=self.path)["sha256"]
        with self.assertRaises(ValueError):
            self.call("copy", path="scripts/run.py", destination=self.path)
        dest = "maintenance/towerbridge/run/test.py"
        ref = self.call("move", destination=dest, sha256=sha)["backup_id"]
        self.assertFalse(self.file.exists())
        self.assertEqual(
            self.call("list", path="maintenance/towerbridge/run")["content"], "test.py"
        )
        self.assertEqual(self.call("restore", backup_id=ref)["sha256"], sha)

    def test_failed_replace_and_late_conflict(self):
        self.file.write_text("initial")
        sha = self.call("stat")["sha256"]
        with (
            patch.object(files.os, "replace", side_effect=OSError),
            self.assertRaises(ValueError),
        ):
            self.call("write", content="new", sha256=sha)
        self.assertEqual(list(self.work.iterdir()), [self.file])
        self.assertEqual(self.file.read_text(), "initial")
        with (
            patch.object(
                files,
                "archive",
                side_effect=lambda *args: self.file.write_text("changed"),
            ),
            self.assertRaisesRegex(ValueError, "conflict"),
        ):
            self.call("write", content="new", sha256=sha)
        self.assertEqual(self.file.read_text(), "changed")

    def test_redact_before_paging(self):
        self.file.write_text("private=example\n")
        with patch.object(
            files, "clean", side_effect=lambda s: s.replace("private=example", "***")
        ):
            self.assertEqual(self.call("read", offset=8)["content"], "")
            self.assertEqual(self.call("search", pattern="example")["content"], "")
            with self.assertRaises(ValueError):
                self.call("copy", destination="maintenance/towerbridge/copy.py")


if __name__ == "__main__":
    unittest.main()
