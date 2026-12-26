import asyncio
import contextvars
import tempfile
import unittest
from unittest.mock import patch

from tasks import DiagnosticTasks


class Scheduler(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.role = contextvars.ContextVar("role", default="unknown")
        self.role.set("codex")
        self.access = {"tower", "hermes"}
        self.gate = asyncio.Event()
        self.gate.set()
        self.started = asyncio.Event()
        self.calls = []
        self.failure = []

        async def probe(name, op, fresh):
            self.calls.append((self.role.get(), name, op, fresh))
            self.started.set()
            await self.gate.wait()
            if self.failure:
                return {"error": self.failure.pop(0)}
            return {
                "docker": {"running": 3},
                "gateway": {"service": "active"},
                "uptime_s": 12,
                "ram_bytes": 1024,
                "free_text": "keep_out",
            }

        self.args = (self.folder.name, probe, self.role, self.access.__contains__)
        self.jobs = DiagnosticTasks(*self.args)
        await self.jobs.start()

    async def asyncTearDown(self):
        await self.jobs.close()
        self.folder.cleanup()

    async def wait(self, state, task="probe-123"):
        for _ in range(100):
            row = await self.jobs.request("poll", task)
            if row.get("state") == state:
                return row
            await asyncio.sleep(0.01)
        self.fail(str(row))

    async def test_parallel_replay(self):
        results = await asyncio.gather(
            *(self.jobs.request("start", "probe-123") for _ in range(8))
        )
        self.assertEqual(sum(r.get("duplicate", False) for r in results), 7)
        row = await self.wait("done")
        self.assertEqual(row["completed"], 1)
        self.assertEqual(
            row["last"],
            {
                "tower": {"docker.running": 3, "uptime_s": 12},
                "hermes": {"gateway.service": "active"},
            },
        )
        self.assertEqual(len(self.calls), 2)
        self.assertTrue(all(c[2:] == ("summary", True) for c in self.calls))
        self.assertTrue((await self.jobs.request("start", "probe-123"))["duplicate"])
        self.assertEqual(
            (await self.jobs.request("start", "probe-123", "tower"))["error"],
            "conflict",
        )
        self.assertNotIn("keep_out", str(list(self.jobs.db.iterdump())))

    async def test_roles(self):
        await self.jobs.request("start", "probe-123")
        await self.wait("done")
        self.role.set("hermes")
        self.assertEqual(
            (await self.jobs.request("poll", "probe-123"))["error"], "not_found"
        )
        self.assertEqual((await self.jobs.request("list"))["jobs"], [])
        self.assertEqual(
            (await self.jobs.request("cancel", "probe-123"))["error"], "not_found"
        )
        self.role.set("codex")
        self.access.remove("hermes")
        self.assertEqual(
            (await self.jobs.request("poll", "probe-123"))["error"], "denied"
        )
        self.assertEqual((await self.jobs.request("list"))["jobs"], [])
        self.role.set("guest")
        self.assertEqual((await self.jobs.request("list"))["error"], "denied")

    async def test_interruption(self):
        self.gate.clear()
        await self.jobs.request("start", "probe-123", "tower")
        await asyncio.wait_for(self.started.wait(), 1)
        self.assertEqual((await self.jobs.request("poll", "probe-123"))["attempt"], 1)
        await self.jobs.close()
        self.role.set("unknown")
        self.gate.set()
        self.jobs = DiagnosticTasks(*self.args)
        await self.jobs.start()
        self.role.set("codex")
        await self.wait("done")
        self.assertEqual(self.calls, [("codex", "tower", "summary", True)] * 2)
        await self.jobs.close()
        await self.jobs.start()
        self.assertTrue(
            (await self.jobs.request("start", "probe-123", "tower"))["duplicate"]
        )
        self.assertEqual(len(self.calls), 2)

    async def test_retry_or_stop(self):
        with patch("tasks.BACKOFF", (0.01, 0.01)):
            self.failure = ["unavailable"] * 3
            await self.jobs.request("start", "probe-123", "tower")
            row = await self.wait("failed")
            self.assertEqual(row["failures"], 1)
            self.assertEqual(len(self.calls), 3)
            self.failure = ["ssh_trust_or_auth"]
            await self.jobs.request("start", "probe-124", "tower", 60, 2)
            await self.wait("failed", "probe-124")
            self.assertEqual(len(self.calls), 4)

    async def test_cancel(self):
        self.gate.clear()
        await self.jobs.request("start", "probe-123", "tower")
        await asyncio.wait_for(self.started.wait(), 1)
        self.assertEqual(
            (await self.jobs.request("cancel", "probe-123"))["state"], "cancelled"
        )
        self.gate.set()
        await self.jobs.close()
        await self.jobs.start()
        self.assertEqual(
            (await self.jobs.request("poll", "probe-123"))["state"], "cancelled"
        )
        self.assertEqual(len(self.calls), 1)

    async def test_repeated_progress(self):
        await self.jobs.request("start", "probe-123", "tower", 60, 2)
        for _ in range(50):
            row = await self.jobs.request("poll", "probe-123")
            if row["completed"] == 1:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(row["completed"], 1)
        self.assertEqual(row["state"], "waiting")
        self.jobs.db.execute("UPDATE jobs SET due=0")
        await self.jobs.close()
        await self.jobs.start()
        self.assertEqual((await self.wait("done"))["completed"], 2)
        self.assertEqual(len(self.calls), 2)
        self.jobs.db.execute("UPDATE jobs SET updated=0")
        self.jobs._prune()
        self.assertEqual((await self.jobs.request("list"))["jobs"], [])

    async def test_fleet_history(self):
        self.role.set("chatgpt")
        self.access.update({"mac", "windows"})
        await self.jobs.request("start", "probe-123", "all")
        await self.wait("done")
        await self.jobs.close()
        await self.jobs.start()
        page = await self.jobs.request("history", "probe-123")
        data = page["samples"][0]["data"]
        self.assertEqual(data["mac"], {"ram_bytes": 1024})
        self.assertEqual(data["windows"], {"uptime_s": 12})
        self.assertEqual(len(data), 4)
        self.assertFalse(
            (await self.jobs.request("history", "probe-123", offset=1))["samples"]
        )
        self.role.set("codex")
        self.assertEqual(
            (await self.jobs.request("history", "probe-123"))["error"], "not_found"
        )
        self.jobs.db.execute("UPDATE jobs SET updated=0")
        self.jobs._prune()
        self.assertEqual(
            self.jobs.db.execute("SELECT COUNT(*) FROM samples").fetchone()[0], 0
        )

    async def test_limits(self):
        for args in [
            ("bad",),
            ("probe-123", "restart_lab"),
            ("probe-123", "tower", 1, 2),
            ("probe-123", "tower", 60, 0),
            ("probe-123", "tower", 0, True),
            ("probe-123", "tower", 0, 1, -1),
        ]:
            self.assertIn("error", await self.jobs.request("start", *args))
        for i in range(4):
            await self.jobs.request("start", f"probe-12{i}", delay=120)
        self.assertEqual(
            (await self.jobs.request("start", "probe-124"))["error"], "capacity"
        )
        self.assertEqual(self.calls, [])
        with self.assertRaises(BlockingIOError):
            await DiagnosticTasks(*self.args).start()


if __name__ == "__main__":
    unittest.main()
