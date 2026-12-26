import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from lab import Lab


class LabTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lab = Lab(tmp.name)
        self.addCleanup(self.lab.close)

    def call(self, op, ok=True, **args):
        reply = self.lab.handle(dict(op=op, **args))
        self.assertEqual(reply["ok"], ok, reply.get("error"))
        return reply

    def test_atomic_transfer_and_restore(self):
        p = "test-work"
        sha = self.call("write", path=p, text="eins")["sha256"]
        before = self.call("export_text", path=p)
        self.call("import_text", False, path=p, encoded=before["encoded"], sha256=sha)
        self.call(
            "import_text",
            False,
            path="test-new",
            encoded=before["encoded"],
            sha256="wrong",
        )
        self.call("import_text", path="test-new", encoded=before["encoded"], sha256=sha)
        new = self.call("write", path=p, text="zwei", sha256=sha)
        self.assertEqual(self.call("info", path=p)["backup_sha256"], sha)
        self.call("restore", False, path=p, backup_sha256=sha, sha256=sha)
        self.call("restore", path=p, backup_sha256=sha, sha256=new["sha256"])
        self.assertEqual(self.call("read", path=p)["text"], "eins")

    def test_edit(self):
        self.call("mkdir", path="test")
        path = "test/data"
        start = self.call("write", path=path, text="rot\n")
        self.call("write", False, path=path, text="s")
        args = dict(path=path, sha256=start["sha256"], old="rot", text="blau")
        self.assertIn("+blau", self.call("edit", preview=True, **args)["diff"])
        edited = self.call("edit", **args)
        self.assertEqual(self.call("read", path=edited["backup"])["text"], "rot\n")
        self.assertEqual(self.call("edit", False, **args)["error"], "conflict")
        self.call("copy", path=path, dest="temp")
        self.call("move", path="temp", dest="neu", sha256=edited["sha256"])
        self.call("copy", False, path=path, dest="neu")
        self.assertEqual(self.call("list", path="test")["paths"], [path])
        self.assertEqual(
            self.call("search", text="^bl.u", regex=True)["paths"], ["neu", path]
        )
        self.call("remove", False, path=path, sha256="wrong")
        self.call("remove", path=path, sha256=edited["sha256"])
        self.call("info", False, path=path)

    def test_large(self):
        block = "ü" * 32768
        sha = self.call("write", path="data", text=block)["sha256"]
        for _ in range(15):
            sha = self.call("append", path="data", text=block, sha256=sha)["sha256"]
        result = self.call("read", path="data", offset=524286)
        self.assertEqual(result["text"], "üü")
        self.assertFalse(result["more"])
        self.assertEqual(result["bytes"], 1048576)
        self.call("append", False, path="data", text="a", sha256=sha)
        self.call("search", False, text="(ü+)+X", regex=True)

    def test_safety(self):
        for path in (
            "/etc/passwd",
            "../etc",
            "a//b",
            ".env",
            "backup-xx",
            "a/..",
            "a\0b",
        ):
            self.call("write", False, path=path, text="no")
        self.call("start", False, command="/bin/sh")
        self.call("start", False, command="counter", count="1;id")
        self.call("write", False, path="safe", preview="false", text="no")
        self.call("write", path="safe", text="yes")
        os.symlink(self.root / "safe", self.root / "sym")
        os.symlink(self.root, self.root / "dir")
        self.call("read", False, path="dir/safe")
        self.call("read", False, path="sym")
        os.link(self.root / "safe", self.root / "link")
        self.call("read", False, path="link")
        self.call("search", False, text="safe")

    def wait(self, task):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            reply = self.call("poll", task=task)
            if not reply["running"]:
                return reply
            time.sleep(0.02)
        self.fail("task timeout")

    def test_processes(self):
        cat = self.call("start", command="cat")["task"]
        self.call("input", task=cat, text="ä\n")
        self.call("input", task=cat, text="ß", eof=True)
        self.assertEqual(self.wait(cat)["output"], "ä\nß")
        self.assertEqual(self.call("poll", task=cat, offset=2)["output"], "ß")
        count = self.call("start", command="counter", count=2)["task"]
        final = self.wait(count)
        self.assertEqual(final["output"], "0\n1\n")
        self.assertEqual(final["exit_code"], 0)
        cat = self.call("start", command="cat", timeout=1)["task"]
        self.assertEqual(self.wait(cat)["reason"], "timeout")
        for _ in range(4):
            task = self.call("start", command="cat")["task"]
        self.call("start", False, command="cat")
        self.assertEqual(self.call("cancel", task=task)["reason"], "cancelled")
        self.call("cancel", False, task="external")

    def test_console(self):
        task = self.call("start", command="console")["task"]
        self.call("input", task=task, text="pwd\ncd /tmp\n")
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            reply = self.call("poll", task=task)
            if reply["output"].count("\n") >= 2:
                break
            time.sleep(0.02)
        tmp = os.path.realpath("/tmp")
        self.assertTrue(reply["running"])
        self.assertEqual(reply["output"], f"/\n{tmp}\n")
        self.call(
            "input",
            task=task,
            text=(
                "pwd\ncd /data\ncat /etc/passwd\npwd;id\nuname -a\n"
                "echo $(id) > /tmp/ignored\nwhoami\nid\nuname\ndate\nhelp\ncd /\nexit\n"
            ),
        )
        result = self.wait(task)
        self.assertEqual(result["exit_code"], 0)
        lines = result["output"].splitlines()
        self.assertEqual(lines[2:8], [tmp] + ["denied"] * 4 + ["$(id) > /tmp/ignored"])
        self.assertEqual(lines[8], str(os.geteuid()))
        self.assertEqual(lines[9], f"uid={os.geteuid()} gid={os.getegid()}")
        self.assertIn(os.uname().sysname, lines[10])
        self.assertRegex(lines[11], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIn("help", lines[12])
        self.assertEqual(lines[13:], ["/"])

    def test_daemon(self):
        with tempfile.TemporaryDirectory() as root:
            code = "import lab,sys; cls=lab.Lab; lab.Lab=lambda:cls(sys.argv[1]); lab.serve()"
            proc = subprocess.run(
                [sys.executable, "-B", "-c", code, root],
                input=b'bad\n{"op":"list"}\n',
                capture_output=True,
                cwd=Path(__file__).parent,
                check=True,
                timeout=5,
            )
            self.assertIn(b'"error":"invalid_json"', proc.stdout)
            self.assertIn(b'"paths":[]', proc.stdout)


if __name__ == "__main__":
    unittest.main()
