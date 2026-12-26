"""Private temporary POSIX roots. No host configuration or network access."""

import codecs
import hashlib
import importlib.util
import os
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from hostfiles import FileError, HostFiles


@unittest.skipUnless(
    os.name == "posix" and os.geteuid() != 0, "unprivileged POSIX process required"
)
class HostFilesTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "Privat ü"
        self.root.mkdir(mode=0o700)
        self.api = HostFiles(self.root)
        self.op = self.api.operate
        self.path = "Über mich.txt"

    def test_roundtrip(self):
        data = codecs.BOM_UTF16_LE + "eins\r\nzwei\r\ndrei\r\n".encode("utf-16-le")
        sha = self.api.create_bytes(self.path, data)["sha256"]
        self.assertEqual(
            self.op("read", path=self.path, offset=-2, length=1)["content"], "zwei\r\n"
        )
        args = {
            "path": self.path,
            "pattern": "zwei",
            "content": "zwei\nmehr",
            "sha256": sha,
        }
        self.assertTrue(self.op("edit", preview=True, **args)["preview"])
        self.assertEqual(self.api.read_bytes(self.path), data)
        self.assertEqual(self.op("edit", expected=2, **args)["error"], "match_count")
        new = self.op("edit", **args)
        self.assertEqual(self.op("edit", **args)["error"], "conflict")
        self.assertIn(
            "+mehr\r\n",
            self.op("diff", path=self.path, backup_id=new["backup_id"])["content"],
        )
        self.assertEqual(
            self.op(
                "restore",
                path=self.path,
                sha256=new["sha256"],
                backup_id=new["backup_id"],
            )["sha256"],
            sha,
        )
        self.assertEqual(self.api.read_bytes(self.path), data)
        self.assertEqual(self.op("stat", path=self.path)["mode"], "0o600")

    def test_copy_move_trash(self):
        data = bytes(range(256))
        sha = self.api.create_bytes("a", data)["sha256"]
        self.op("mkdir", path="b")
        self.assertEqual(self.op("copy", path="a", destination="b/c")["sha256"], sha)
        self.assertEqual(
            self.op("move", path="a", sha256=sha, destination="b/c")["error"],
            "conflict",
        )
        self.assertEqual(
            self.op("move", path="a", sha256=sha, destination="b/d")["sha256"], sha
        )
        self.assertEqual(self.op("stat", path="a")["error"], "missing")
        ref = self.op("trash", path="b/c", sha256=sha)["backup_id"]
        self.assertEqual(
            self.op("restore", path="other", backup_id=ref)["error"], "wrong_backup"
        )
        self.assertEqual(self.op("restore", path="b/c", backup_id=ref)["sha256"], sha)
        self.assertEqual(self.api.read_bytes("b/c"), data)
        with self.assertRaises(FileExistsError):
            self.api.create_bytes("b/c", data)

    def test_archive_tamper(self):
        self.op("write", path=self.path, content="alt")
        ref = self.op("backup", path=self.path)["backup_id"]
        (self.root / ".tb-history" / ref).write_bytes(b"other")
        self.assertEqual(
            self.op("diff", path=self.path, backup_id=ref)["error"], "corrupt_backup"
        )
        self.assertEqual(self.op("read", path=".tb-history/" + ref)["error"], "path")

    def test_boundaries(self):
        other = self.root.parent / "other"
        other.write_text("outside")
        (self.root / "link").symlink_to(other)
        (self.root / "up").symlink_to(self.root.parent, target_is_directory=True)
        os.link(other, self.root / "hard")
        os.mkfifo(self.root / "pipe")
        (self.root / ".env").write_text("outside")
        for p in (
            "/etc/passwd",
            "../other",
            "a/../other",
            "link",
            "up/other",
            "hard",
            "pipe",
            ".env",
            ".TB-HISTORY/a",
            "a\\..\\b",
            "C:foo",
            ".ssh/id_rsa",
        ):
            with self.subTest(p=p):
                self.assertIn("error", self.op("read", path=p))
                self.assertIn("error", self.op("write", path=p, content="bad"))
        self.assertEqual(other.read_text(), "outside")
        self.assertFalse(self.op("search", pattern="outside", hidden=True)["results"])
        self.root.rename(self.root.parent / "new")
        self.root.mkdir(mode=0o700)
        self.assertEqual(
            self.op("write", path="new", content="bad")["error"], "root_changed"
        )
        self.root.chmod(0o755)
        with self.assertRaises(FileError):
            HostFiles(self.root)

    def test_concurrent_append(self):
        sha = self.op("write", path="a", content="A")["sha256"]

        def commit(i):
            return HostFiles(self.root).operate(
                "append", path="a", content=str(i), sha256=sha
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(commit, range(8)))
        self.assertEqual(sum("sha256" in item for item in outcomes), 1)
        self.assertEqual(len(self.api.read_bytes("a")), 2)

    def test_conflict_after_backup(self):
        sha = self.op("write", path="a", content="A")["sha256"]
        archive = self.api.archive

        def external(*args):
            ref = archive(*args)
            (self.root / "a").write_text("newer")
            return ref

        with patch.object(self.api, "archive", external):
            self.assertEqual(
                self.op("append", path="a", content="B", sha256=sha)["error"],
                "conflict",
            )
        self.assertEqual(self.api.read_bytes("a"), b"newer")

    def test_masks_before_paging(self):
        text = "a\npassword=fakevalue\n-----BEGIN PRIVATE KEY-----\nfakevalue\n-----END PRIVATE KEY-----\n"
        self.op("write", path="a", content=text)
        self.assertNotIn("fakevalue", str(self.op("read", path="a", offset=1)))
        self.assertNotIn("fakevalue", str(self.op("read", path="a", offset=-2)))
        self.assertEqual(self.op("search", pattern="fakevalue")["results"], [])
        items = self.op("read_multiple", paths=["a", "missing", "../"])["files"]
        self.assertEqual([x.get("error") for x in items], [None, "missing", "path"])

    def test_listing(self):
        self.op("mkdir", path="sub")
        for name in ("sub/text", "sub/.hidden", "visible"):
            self.op("write", path=name, content="line")
        self.assertEqual(len(self.op("list", depth=2)["entries"]), 3)
        page = self.op("list", depth=2, hidden=True, length=2)
        self.assertEqual(page["next_offset"], 2)
        self.assertEqual(
            len(self.op("list", depth=2, hidden=True, offset=2)["entries"]), 2
        )
        names = self.op("search", pattern="hid", mode="name", hidden=True)
        self.assertEqual(names["results"], [{"path": "sub/.hidden"}])

    def test_search_pages_and_cancellation(self):
        self.op("write", path=self.path, content="one\nHIT\nThree\nhit\nHit")
        page = self.op(
            "start_search",
            pattern="hit",
            glob="*.txt",
            case_sensitive=False,
            context=1,
            length=1,
        )
        sid = page["search_id"]
        self.assertEqual(page["results"][0]["before"], ["one\n"])
        self.assertEqual(page["results"][0]["after"], ["Three\n"])
        self.assertEqual(self.op("list_searches")["searches"][0]["search_id"], sid)
        self.assertEqual(
            HostFiles(self.root).operate("stop_search", search_id=sid)["error"],
            "unknown_search",
        )
        more = self.op("get_more_search_results", search_id=sid, length=1)
        self.assertEqual(more["results"][0]["line"], 4)
        self.assertEqual(self.op("stop_search", search_id=sid)["status"], "stopped")
        self.assertEqual(
            self.op("get_more_search_results", search_id=sid)["error"], "unknown_search"
        )
        self.assertEqual(
            self.op("search", pattern="hit", max_results=1)["status"], "limit"
        )
        page = self.op("start_search", pattern="hit", length=1, timeout=1)
        with patch("hostfiles.time.monotonic", return_value=time.monotonic() + 2):
            self.assertEqual(
                self.op("get_more_search_results", search_id=page["search_id"])[
                    "status"
                ],
                "timeout",
            )

    @unittest.skipUnless(importlib.util.find_spec("regex"), "optional regex engine")
    def test_regex(self):
        self.op("write", path="x", content="ab1234\nxx")
        self.assertEqual(self.op("search", pattern=r"ab\d+", regex=True)["matches"], 1)
        self.assertEqual(
            self.op("search", pattern="[", regex=True)["error"], "invalid_regex"
        )

    def test_stream(self):
        data = b"abc\n" * (2 * 1024 * 1024 + 1)
        (self.root / "big").write_bytes(data)
        item = self.op("read", path="big", length=3)
        self.assertEqual(item["next_offset"], 3)
        self.assertEqual(item["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(
            self.op("append", path="big", content="x", sha256=item["sha256"])["error"],
            "size_limit",
        )

    @unittest.skipUnless(sys.platform == "linux", "Linux xattrs")
    def test_xattrs(self):
        sha = self.op("write", path="a", content="A")["sha256"]
        os.setxattr(self.root / "a", "user.test", b"fixture")
        self.assertEqual(
            self.op("append", path="a", content="B", sha256=sha)["error"],
            "unsupported_xattr",
        )

    def test_masked_source_not_editable(self):
        sha = self.op("write", path="file.txt", content="password=fakevalue")["sha256"]
        self.assertEqual(
            self.op(
                "edit",
                path="file.txt",
                sha256=sha,
                pattern="password=",
                content="",
                preview=True,
            ),
            {"error": "protected_content"},
        )

    def test_context_end(self):
        self.op("write", path="a", content="first\nsecond\nlast")
        self.assertEqual(
            self.op("search", context=1, pattern="last")["results"][0]["before"],
            ["second\n"],
        )

    def test_search_expiration(self):
        self.op("write", path="a", content="1\n1\n1")
        sid = self.op("search", pattern="1", length=1)["search_id"]
        with patch("hostfiles.time.monotonic", return_value=time.monotonic() + 190):
            self.assertEqual(
                self.op("get_more_search_results", search_id=sid),
                {"error": "unknown_search"},
            )

    def test_no_blind_retry(self):
        sha = self.op("write", path="a", content="a")["sha256"]
        self.op("backup", path="a")
        with patch("hostfiles.os.replace", side_effect=OSError("simulated")):
            failed = self.op("append", path="a", sha256=sha, content="x")
        self.assertEqual(failed["error"], "verify_outcome")
        self.assertTrue(failed["backup_id"])
        self.assertEqual(self.api.read_bytes("a"), b"a")

    @unittest.skipUnless(sys.platform == "darwin", "Apple extended attributes")
    def test_apple_xattrs(self):
        import subprocess

        sha = self.op("write", path="a", content="A")["sha256"]
        subprocess.run(
            [
                "/usr/bin/xattr",
                "-w",
                "com.towerbridge.test",
                "fixture",
                str(self.root / "a"),
            ],
            check=True,
        )
        self.assertEqual(
            self.op("append", path="a", content="B", sha256=sha)["error"],
            "unsupported_xattr",
        )
        self.assertEqual((self.root / "a").read_bytes(), b"A")

    def test_move_verification(self):
        sha = self.op("write", path="a", content="A")["sha256"]
        publish = self.api.publish

        def damaged(fd, name, *args, **kwargs):
            publish(fd, name, *args, **kwargs)
            if name == "b":
                (self.root / "b").write_bytes(b"damaged")

        with patch.object(self.api, "publish", damaged):
            failed = self.op("move", path="a", sha256=sha, destination="b")
        self.assertEqual(failed["error"], "verify_outcome")
        self.assertEqual(self.api.read_bytes("a"), b"A")
