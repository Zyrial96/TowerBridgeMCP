"""Local read and one-time gate tests. No connection to any host or service."""

import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch, mock_open

import hermes_probe as probe


class ProbeTest(unittest.TestCase):
    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.root = Path(cache.name)
        self.root.chmod(0o770)
        for key in ("APPROVAL_DIR", "HOME"):
            override = patch.object(probe, key, self.root)
            override.start()
            self.addCleanup(override.stop)
        self.request = {"role": "codex", "op": "restart_gateway"}
        self.ticket = self.root / probe.ticket_name("restart_gateway", "codex")
        self.unit_state = {
            "LoadState": "loaded",
            "ActiveState": "active",
            "NeedDaemonReload": "no",
            "Transient": "no",
            "FragmentPath": "/home/hermes/.config/systemd/user/hermes-gateway.service",
            "StateChangeTimestampMonotonic": "9876543",
            "MainPID": "1234",
        }
        unit = patch.object(probe, "service_properties", return_value=self.unit_state)
        unit.start()
        self.addCleanup(unit.stop)
        boot = patch("builtins.open", mock_open(read_data="example-boot-id"))
        boot.start()
        self.addCleanup(boot.stop)

    def issue(self, contents=None):
        self.ticket.write_bytes(
            contents or probe.ticket_body(probe.plan("restart_gateway", "codex"))
        )
        self.ticket.chmod(0o640)

    def simulate_root_owned_fixture(self):
        real = os.fstat

        def ownership(fd):
            fields = list(real(fd))
            fields[4] = 0
            fields[5] = os.getgid()
            return os.stat_result(fields)

        return patch.object(probe.os, "fstat", ownership)

    @patch.object(probe.subprocess, "run")
    def test_denial(self, run):
        self.assertEqual(probe.manage(self.request), {"error": "approval_required"})
        self.issue()
        if os.getuid() != 0:
            self.assertFalse(probe.approved("restart_gateway", "codex"))
        with self.simulate_root_owned_fixture():
            self.issue(b"restart anything\n")
            self.assertFalse(probe.approved("restart_gateway", "codex"))
            self.issue()
            self.ticket.chmod(0o660)
            self.assertFalse(probe.approved("restart_gateway", "codex"))
            self.issue()
            old = time.time() - 70
            os.utime(self.ticket, (old, old))
            self.assertFalse(probe.approved("restart_gateway", "codex"))
            self.issue()
            alternate = self.root / "other"
            self.ticket.rename(alternate)
            self.ticket.symlink_to(alternate)
            self.assertFalse(probe.approved("restart_gateway", "codex"))
            self.ticket.unlink()
            os.link(alternate, self.ticket)
            self.assertFalse(probe.approved("restart_gateway", "codex"))
        run.assert_not_called()

    @patch.object(probe.subprocess, "run")
    def test_one_time(self, run):
        self.issue()
        with self.simulate_root_owned_fixture():
            self.assertTrue(probe.manage(self.request)["accepted"])
            self.assertFalse(self.ticket.exists())
            self.assertEqual(probe.manage(self.request)["error"], "approval_required")
        run.assert_called_once()
        self.assertEqual(
            run.call_args.args[0],
            [
                "/usr/bin/systemctl",
                "--user",
                "--no-block",
                "restart",
                "hermes-gateway.service",
            ],
        )

    @patch.object(probe.subprocess, "run", side_effect=OSError)
    def test_unconfirmed_restart(self, run):
        self.issue()
        with self.simulate_root_owned_fixture():
            self.assertEqual(
                probe.manage(self.request), {"error": "outcome_unknown", "retry": False}
            )
            self.assertFalse(probe.approved("restart_gateway", "codex"))
        run.assert_called_once()

    @patch.object(probe.subprocess, "run")
    def test_role_action_and_generation(self, run):
        self.issue()
        with self.simulate_root_owned_fixture():
            for wrong in ("hermes", "guest", ""):
                self.assertEqual(
                    probe.manage(dict(self.request, role=wrong))["error"], "denied"
                )
            self.assertEqual(
                probe.manage(dict(self.request, role="chatgpt"))["error"],
                "approval_required",
            )
            self.assertEqual(
                probe.manage(dict(self.request, op="stop_gateway"))["error"],
                "approval_required",
            )
            self.unit_state["MainPID"] = "4321"
            self.assertEqual(probe.manage(self.request)["error"], "approval_required")
            self.assertTrue(self.ticket.exists())
        run.assert_not_called()

    @patch.object(probe.subprocess, "run")
    def test_chatgpt_each_action(self, run):
        for op, state in (
            ("start_gateway", "inactive"),
            ("restart_gateway", "active"),
            ("stop_gateway", "active"),
            ("reset_failed_gateway", "failed"),
        ):
            self.unit_state["ActiveState"] = state
            self.ticket = self.root / probe.ticket_name(op, "chatgpt")
            self.issue(probe.ticket_body(probe.plan(op, "chatgpt")))
            with self.simulate_root_owned_fixture():
                self.assertFalse(probe.approved(op, "codex"))
                self.assertTrue(probe.manage(dict(op=op, role="chatgpt"))["accepted"])
                self.assertFalse(probe.approved(op, "chatgpt"))
            self.assertEqual(
                run.call_args.args[0][-2:], [probe.ACTIONS[op], probe.UNIT]
            )
        self.assertEqual(run.call_count, 4)

    @patch.object(probe, "issue")
    def test_root_only_plan(self, issue):
        with patch.object(probe.os, "geteuid", return_value=1000):
            with self.assertRaises(PermissionError):
                probe.admin("--plan", self.request)
        with patch.object(probe.os, "geteuid", return_value=0):
            plan = probe.admin("--plan", self.request)
            req = dict(self.request, fingerprint=plan["fingerprint"])
            self.assertEqual(
                probe.admin("--approve", dict(req, role="chatgpt"))["error"],
                "state_changed",
            )
            issue.assert_not_called()
            self.assertTrue(probe.admin("--approve", req)["approved"])
            issue.assert_called_once_with("restart_gateway", plan)
            self.unit_state["NeedDaemonReload"] = "yes"
            with self.assertRaises(ValueError):
                probe.admin("--approve", req)

    def test_gateway_state_preconditions(self):
        for op in ("start_gateway", "reset_failed_gateway"):
            with self.assertRaises(ValueError):
                probe.plan(op, "codex")
        with self.assertRaises(ValueError):
            probe.plan("restart_gateway", "hermes")

    @patch.object(probe, "gateway", return_value={"version": "1.0.8"})
    def test_version(self, gateway):
        root = self.root / "hermes-agent/.git"
        tags = root / "refs/tags"
        tags.mkdir(parents=True)
        for name in ("v1.0.8", "v2.0.0-rc3", "v2026.1.1"):
            (tags / name).touch()
        self.assertFalse(probe.updates()["newer_cached"])
        (root / "packed-refs").write_text("a" * 40 + " refs/tags/v1.0.10\n")
        result = probe.updates()
        self.assertTrue(result["newer_cached"])
        self.assertEqual(result["latest_cached"], "1.0.10")

    def test_plugin_redaction(self):
        (self.root / "plugins/first").mkdir(parents=True)
        (self.root / "plugins/ignored path").mkdir()
        (self.root / "plugins/link").symlink_to(self.root)
        (self.root / "plugin-update-checks").mkdir()
        (self.root / "plugin-update-checks/results.json").write_text(
            json.dumps(
                [{"name": "first", "reason": "private", "update_available": True}]
            )
        )
        data = probe.plugins()
        self.assertEqual(data["items"], [{"name": "first", "update": True}])
        self.assertNotIn("private", json.dumps(data))

    def test_repeated_errors(self):
        (self.root / "logs").mkdir()
        (self.root / "logs/errors.log").write_text(
            "timeout timeout private\nconnection\nconnection\n"
        )
        self.assertEqual(probe.errors()["recurring_lines"], {"connection": 2})
        self.assertNotIn("private", json.dumps(probe.errors()))
        (self.root / "cron").mkdir()
        (self.root / "cron/jobs.json").write_text(
            json.dumps(
                {
                    "jobs": [
                        {"id": "a", "failure_streak": 2},
                        {"id": "b", "failure_streak": 1},
                    ]
                }
            )
        )
        self.assertEqual(probe.cron(True)["repeated_failures"], 1)

    def fixture(self, path, sql, rows):
        path.parent.mkdir(exist_ok=True)
        db = sqlite3.connect(path)
        try:
            db.executescript(sql)
            for insert, values in rows:
                db.executemany(insert, values)
            db.commit()
        finally:
            db.close()

    def test_job_history_scoping_and_redaction(self):
        root = self.root / "cron"
        root.mkdir()
        (root / "jobs.json").write_text(
            json.dumps(
                {
                    "jobs": [
                        {
                            "id": "private-job",
                            "last_status": "error",
                            "last_error": "401 private",
                            "last_delivery_error": "telegram private",
                        },
                        {"id": "abc456789abc"},
                    ]
                }
            )
        )
        self.fixture(
            root / "executions.db",
            """
            CREATE TABLE executions(id integer, job_id text, status text, claimed_at text,started_at text,
                    finished_at text,delivery_outcome text,error text);
            CREATE INDEX idx_executions_job_claimed ON executions(job_id,claimed_at,id);""",
            [
                (
                    "INSERT INTO executions VALUES (?,?,?,?,?,?,?,?)",
                    [
                        (
                            i,
                            "private-job",
                            "failed" if i in (0, 11) else "completed",
                            f"2026-12-01T10:{i:02d}:00+00:00",
                            "2026-12-01T10:00:00+00:00",
                            "2026-12-01T10:00:13+00:00",
                            "failed",
                            "timeout private",
                        )
                        for i in range(12)
                    ],
                )
            ],
        )
        result = probe.history()
        first, missing = result["jobs"]
        self.assertEqual(first["failed"], 1)
        self.assertEqual(first["completed"], 9)
        self.assertEqual(first["categories"], {"timeout": 1})
        self.assertEqual(first["last_job_issue"], "auth")
        self.assertEqual(first["last_delivery_issue"], "delivery")
        self.assertEqual(first["seconds"], 13)
        self.assertEqual(missing["sample"], 0)
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(probe.cron(True)["jobs"][0]["id"], first["id"])

    def test_readonly_and_provider_limit(self):
        path = self.root / "usage.db"
        now = int(time.time())
        self.fixture(
            path,
            """CREATE TABLE sessions (billing_provider text,started_at integer,
            api_call_count integer,input_tokens integer,output_tokens integer,cache_read_tokens integer,
            cache_write_tokens integer,reasoning_tokens integer);
            CREATE INDEX idx_sessions_started ON sessions(started_at);""",
            [
                (
                    "INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?)",
                    [
                        ("private-provider", now - i, 1, 2, 3, 4, 5, 6)
                        for i in range(510)
                    ]
                    + [("openai", now - 90000, 1, 2, 3, 4, 5, 6)],
                )
            ],
        )
        with probe.readonly_database(path) as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("delete from sessions")
        with patch.object(probe, "DB", path):
            result = probe.providers()
        self.assertEqual(result["observed"]["unknown"]["input"], 1000)
        self.assertEqual(result["observed"]["unknown"]["reasoning"], 3000)
        self.assertNotIn("openai", result["observed"])
        self.assertTrue(result["truncated"])
        self.assertFalse(result["live_test"])
        self.assertNotIn("private", json.dumps(result))

    @patch.object(
        probe, "gateway", return_value={"push": "connected", "telegram": "connected"}
    )
    def test_delivery_separation_and_missing_db(self, gateway):
        path = self.root / "delivery.db"
        self.fixture(
            path,
            """CREATE TABLE delivery_obligations(platform text,state text,
                  updated_at real,last_error text);""",
            [
                (
                    "INSERT INTO delivery_obligations VALUES(?,?,?,?)",
                    [
                        ("telegram", "delivered", 1234, None),
                        ("unrelated", "failed", 1111, "private"),
                        ("telegram", "failed", 1235, "private 429"),
                    ],
                )
            ],
        )
        with patch.object(probe, "DB", path):
            result = probe.delivery()
            self.assertEqual(result["cron_all_channels"], {"error": "unavailable"})
            self.fixture(
                self.root / "cron/deliveries.db",
                """CREATE TABLE deliveries(status text,finished_at text,created_at text,error text);""",
                [
                    (
                        "INSERT INTO deliveries VALUES(?,?,?,?)",
                        [
                            (
                                "failed",
                                "2026-12-12T00:00:00Z",
                                None,
                                "connection private",
                            )
                        ],
                    )
                ],
            )
            result = probe.delivery()
        self.assertEqual(
            result["channels"]["telegram"]["categories"], {"rate_limit": 1}
        )
        self.assertEqual(result["channels"]["telegram"]["last_delivered"], 1234)
        self.assertEqual(result["adapters"]["push"], "connected")
        self.assertEqual(result["channels"]["push"]["sample"], 0)
        self.assertEqual(result["cron_all_channels"]["categories"], {"network": 1})
        self.assertNotIn("private", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
