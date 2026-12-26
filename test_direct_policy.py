import os
import unittest
from unittest.mock import patch
from pathlib import Path
import tempfile
from vmcommon import clean
from vmfiles import handle
import vmfiles
from vmticket import fingerprint


class PolicyTests(unittest.TestCase):
    def test_mask(self):
        for text in [
            "Authorization: Bearer abcsecret",
            "Set-Cookie: id=abcsecret",
            "access_token=abcsecret",
            "refresh_token: abcsecret",
            "postgresql://test:abcsecret@host/db",
            "password='abcsecret'",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabcsecret\n-----END OPENSSH PRIVATE KEY-----",
            "123456789:abcsecret" + "x" * 22,
            "api_key: abcsecret",
        ]:
            self.assertNotIn("abcsecret", clean(text))
        self.assertIn(
            "line 272", clean('File "/example/test.py", line 272\nValueError: x')
        )

    def test_ticket_binds_action_and_role(self):
        with patch.object(Path, "read_text", return_value="boot"):

            def key(role="codex", tool="hermes_files", path="scripts/a.py", sha="x"):
                return fingerprint(
                    role, tool, dict(path=path, op="edit"), dict(sha256=sha)
                )

            self.assertEqual(
                len(
                    {
                        key(),
                        key(role="chatgpt"),
                        key(path="scripts/b.py"),
                        key(sha="y"),
                        key(tool="hermes_cron"),
                    }
                ),
                5,
            )

    def test_failed_replace_preserves_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            work = home / "maintenance/towerbridge"
            work.mkdir(parents=True)
            with patch.multiple(vmfiles, HOME=home, WORK=work):
                args = dict(path="maintenance/towerbridge/test.py", content="print(1)")
                sha = handle("write", args)["sha256"]
                with patch.object(os, "replace", side_effect=OSError):
                    with self.assertRaises(ValueError):
                        handle("write", dict(args, content="print(2)", sha256=sha))
                self.assertEqual(handle("read", args)["content"], "print(1)")
                self.assertEqual([p.name for p in work.iterdir()], ["test.py"])
