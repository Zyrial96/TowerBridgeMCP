"""Private temporary fixture. Does not touch actual endpoint workspaces."""

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

from endpoints import CAP, dispatch, lock


class Endpoints(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.local = self.root / "towerbridge-lab"
        self.cloud = self.root / "towerbridge-cloud"
        self.local.mkdir(mode=0o700)
        self.cloud.mkdir(mode=0o700)

    def call(self, op, mode="files", path="test-probe", **req):
        return dispatch(mode, dict(req, op=op, path=path), self.root)

    def test_scoped_roots_and_paging(self):
        for role, content in [("files", "ü" * 16384), ("cloud-files", "b" * 32768)]:
            written = self.call("write", role, text=content)
            self.assertTrue(written["ok"], written)
            self.assertEqual(
                written["sha256"], hashlib.sha256(content.encode()).hexdigest()
            )
            self.assertEqual(
                self.call("read", role, offset=0, limit=8192)["next"], 8192
            )
            self.assertTrue(self.call("read", role, limit=8192)["more"])
            end = self.call("read", role, offset=len(content) - 8192, limit=8192)
            self.assertEqual(end["text"], content[-8192:])
            self.assertFalse(end["more"])
            self.assertEqual(end["next"], len(content))
        self.assertEqual(self.call("read")["text"], "ü" * 2048)
        self.assertEqual(self.call("read", "cloud-files")["text"], "b" * 2048)
        self.assertFalse(self.call("read", "cloud-files", limit=CAP + 1)["ok"])

    def test_edit_restore(self):
        initial = self.call("write", text="initial")
        self.assertEqual(self.call("write", text="bad")["error"], "conflict")
        args = {"old": "initial", "text": "second", "sha256": initial["sha256"]}
        self.assertIn("+second", self.call("edit", preview=True, **args)["diff"])
        self.assertEqual(self.call("read")["text"], "initial")
        edited = self.call("edit", **args)
        self.assertEqual(edited["backup_sha256"], initial["sha256"])
        self.assertEqual(self.call("edit", **args)["error"], "conflict")
        restored = self.call(
            "restore", sha256=edited["sha256"], backup_sha256=initial["sha256"]
        )
        self.assertEqual(restored["sha256"], initial["sha256"])
        deleted = self.call("remove", sha256=initial["sha256"])
        self.assertEqual(self.call("read")["error"], "ENOENT")
        self.assertTrue(
            self.call("restore", backup_sha256=deleted["backup_sha256"])["ok"]
        )
        self.assertEqual(self.call("read")["text"], "initial")

    def test_copy_and_move(self):
        initial = self.call("write", text="ok")
        self.assertTrue(self.call("copy", dest="test-copy")["ok"])
        self.assertEqual(self.call("copy", dest="test-copy")["error"], "conflict")
        self.assertEqual(self.call("move", dest="test-moved")["error"], "conflict")
        self.assertTrue(
            self.call("move", dest="test-moved", sha256=initial["sha256"])["ok"]
        )
        self.assertEqual(self.call("list")["paths"], ["test-copy", "test-moved"])
        self.assertEqual(self.call("info")["error"], "ENOENT")

    def test_normal_files_and_non_destructive_rename(self):
        for role in ("files", "cloud-files"):
            path = "report.md"
            first = self.call("write", role, path, text="eins")
            self.assertTrue(first["ok"], first)
            sha = first["sha256"]
            self.assertEqual(
                self.call("append", role, path, text=" zwei")["error"], "conflict"
            )
            self.assertIn(
                "diff",
                self.call("append", role, path, text=" zwei", sha256=sha, preview=True),
            )
            appended = self.call("append", role, path, text=" zwei", sha256=sha)
            self.assertEqual(appended["backup_sha256"], sha)
            self.assertEqual(self.call("read", role, path)["text"], "eins zwei")
            self.assertEqual(
                self.call("remove", role, path, sha256=appended["sha256"])["error"],
                "test_files_only",
            )
            self.assertEqual(
                self.call(
                    "move", role, path, sha256=appended["sha256"], dest="test-out"
                )["error"],
                "test_files_only",
            )
            self.assertFalse(self.call("copy", role, path, dest="autorun.inf")["ok"])
            self.assertTrue(self.call("copy", role, path, dest="config.json")["ok"])
            self.assertEqual(
                self.call(
                    "append", role, path, text="X" * CAP, sha256=appended["sha256"]
                )["error"],
                "size",
            )
            self.assertEqual(self.call("read", role, path)["text"], "eins zwei")

    def test_safe_search(self):
        for name, value in [
            ("report.md", "\nTestcode 23\n"),
            ("alpha.txt", "Testcode 25"),
            ("test-backup.txt", "hello"),
        ]:
            self.assertTrue(self.call("write", path=name, text=value)["ok"])
        self.assertEqual(self.call("search", text="report")["paths"], ["report.md"])
        self.assertEqual(self.call("search", "cloud-files", text="report")["paths"], [])
        first = self.call("search", text="Testcode", limit=1)
        self.assertEqual(first["paths"], ["alpha.txt"])
        self.assertTrue(first["more"])
        self.assertEqual(
            self.call("search", text="Testcode", offset=first["next"])["paths"],
            ["report.md"],
        )
        self.assertEqual(
            self.call("search", text=r"^Testcode [0-9]\d$", regex=True)["paths"],
            ["alpha.txt", "report.md"],
        )
        self.assertEqual(
            self.call("search", text=r"^rep.*\.md$", regex=True)["paths"], ["report.md"]
        )
        self.assertEqual(self.call("search", text=".*")["paths"], [])
        for pattern in ("(a+)+$", r"a.*b.*c", "[", "|", r"a{3}", r"a?", "x" * 129):
            self.assertFalse(self.call("search", text=pattern, regex=True)["ok"])
        (self.local / ".hidden").write_bytes(b"fixture")
        (self.local / "known_hosts").write_bytes(b"fixture")
        self.assertEqual(self.call("search", text="fixture")["paths"], [])

    def test_forbidden(self):
        for invalid in (
            "test-../oops",
            "../.ssh",
            "test-DATA:stream",
            "test-trailing.",
            "test-\\oops",
            "authorized_keys",
            "CON",
            "aUx.txt",
            "LPT5.log",
            "NUL",
            ".hidden",
            "backup-x",
            "Desktop.INI",
            "id_rsa",
            "known_hosts",
            "dangerous.url",
            "secret.env",
            "COM1.tar.gz",
            "test-NAME:stream",
            "file.txt.",
            "file.txt ",
            "test-abc\n",
            "test-abc ",
        ):
            self.assertFalse(self.call("write", path=invalid, text="data")["ok"])
        self.assertFalse(self.call("write", text="a" * (CAP + 1))["ok"])
        self.assertFalse(self.call("write", text="a", shell="bad")["ok"])
        self.assertFalse(self.call("write", mode="diagnostics", text="x")["ok"])
        self.assertFalse(self.call("write", mode="shell", text="x")["ok"])
        self.assertFalse(self.call("processes")["ok"])
        self.assertFalse(self.call("remove", path="backup-test")["ok"])

    def test_locks_and_hardlinks(self):
        source = self.root / "source"
        source.write_bytes(b"fixture")
        os.link(source, self.local / "test-probe")
        self.assertEqual(self.call("read")["error"], "unsafe")
        with lock(self.local):
            self.assertEqual(self.call("read")["error"], "busy")

    @unittest.skipUnless(os.name == "posix", "Unix-only fixture")
    def test_links_and_permissions(self):
        (self.local / "test-probe").symlink_to(self.cloud)
        self.assertEqual(self.call("read")["error"], "unsafe")
        self.local.chmod(0o755)
        self.assertEqual(self.call("list")["error"], "unsafe")

    @unittest.skipUnless(sys.platform == "darwin", "macOS diagnostics")
    def test_mac(self):
        for op in ("summary", "disk", "processes", "services", "network"):
            row = dispatch("diagnostics", {"op": op}, self.root)
            self.assertTrue(row["ok"], row)
        self.assertFalse(
            dispatch("diagnostics", {"op": "network", "path": "/"}, self.root)["ok"]
        )


if __name__ == "__main__":
    unittest.main()
