import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import vmcron


class SchedulerEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        p = patch.object(vmcron, "HOME", home)
        p.start()
        self.addCleanup(p.stop)
        self.cron = home / "cron"
        self.output = self.cron / "output" / "demo"
        self.output.mkdir(parents=True)
        self.run = "2026-03-01_06-00-05.md"
        (self.output / self.run).write_text(
            'Traceback (most recent call last):\n  File "/demo.py", line 7\npassword=do_not_show\nModuleNotFoundError: No module named "foo"\n'
        )
        self.jobs = self.cron / "jobs.json"
        self.jobs.write_text(
            json.dumps(
                {
                    "jobs": [
                        {
                            "id": "demo",
                            "name": "Demo",
                            "script": "demo.py",
                            "enabled": False,
                            "schedule": {"kind": "cron", "expr": "0 6 * * *"},
                            "prompt": "hidden",
                        }
                    ]
                }
            )
        )
        db = sqlite3.connect(self.cron / "executions.db")
        db.execute(
            "CREATE TABLE executions(id,job_id,source,status,claimed_at,started_at,finished_at,delivery_outcome,error)"
        )
        db.execute(
            "INSERT INTO executions VALUES ('abc','demo','builtin','failed',NULL,'2026-03-01T06:00:02.03+01:00','2026-03-01T06:00:06.2+01:00','suppressed','token=do_not_show')"
        )
        db.commit()
        db.close()

    def cron_call(self, op, **kw):
        return vmcron.handle("hermes_cron", op, dict(job_id="demo", **kw))

    def test_evidence(self):
        self.assertEqual(self.cron_call("list")["total"], 1)
        result = self.cron_call("diagnose", run_id="abc")
        self.assertEqual(result["missing_module"], "foo")
        self.assertEqual(result["runs"][0]["duration_ms"], 4170)
        self.assertEqual(result["output"]["source"], self.run)
        self.assertNotIn("do_not_show", str(result))
        self.assertNotIn("hidden", str(result))
        self.assertIn("line 7", result["output"]["text"])
        self.assertEqual(self.cron_call("output", limit=4)["next_offset"], 4)

    def test_links_and_traversal(self):
        with self.assertRaises(ValueError):
            vmcron.handle("hermes_cron", "output", {"job_id": ".."})
        with self.assertRaises(ValueError):
            self.cron_call("output", run_id="../../jobs.json")
        (self.output / self.run).unlink()
        (self.output / self.run).symlink_to(self.jobs)
        with self.assertRaises(OSError):
            self.cron_call("output")

    def test_no_side_effects(self):
        before = self.jobs.read_bytes()
        ref = self.cron_call("backup")["backup_id"]
        self.assertEqual(
            self.cron_call("restore", config={"backup_id": ref}, dry_run=True)[
                "changes"
            ],
            [],
        )
        with self.assertRaises(ValueError):
            self.cron_call("validate", config={"script": "other"})
        with self.assertRaises(ValueError):
            self.cron_call("run")
        self.assertFalse(self.cron_call("retry", dry_run=True)["execution"])
        self.assertEqual(before, self.jobs.read_bytes())

    def test_trace_and_secret_search(self):
        for op in ("traceback", "search"):
            data = vmcron.handle(
                "hermes_logs", op, {"job_id": "demo", "pattern": "Traceback"}
            )
            self.assertIn("line 7", data["text"])
            self.assertNotIn("do_not_show", data["text"])
        self.assertEqual(
            vmcron.handle(
                "hermes_logs", "search", {"job_id": "demo", "pattern": "do_not_show"}
            )["matches"],
            0,
        )
