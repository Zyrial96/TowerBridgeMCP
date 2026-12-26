"""The public build has no operator-specific job runners."""

import unittest
from unittest.mock import patch

import vmcontrol


class PublicScope(unittest.TestCase):
    def test_no_operator_jobs(self):
        with patch.object(vmcontrol, "configure") as configure, patch.object(
            vmcontrol.subprocess, "run"
        ) as process:
            for op, config in (("run", {}), ("retry", {}), ("update", {"night_patch": True})):
                with self.subTest(op=op), self.assertRaisesRegex(ValueError, "unsupported_job_action"):
                    vmcontrol.apply("codex", op, {"job_id": "demo", "config": config})
            process.assert_not_called()
            configure.assert_not_called()

    def test_ordinary_change_still_uses_approval_path(self):
        args = {"job_id": "demo"}
        with patch.object(vmcontrol, "configure", return_value={"pending": True}) as handler:
            self.assertEqual(vmcontrol.apply("codex", "pause", args), {"pending": True})
            handler.assert_called_once_with("codex", "pause", args)
