"""Remote search policy, cancellation and expiry with a local adapter."""

import asyncio
import unittest

from hostfiles import FileError
from remote_search import Search


class Fake:
    def __init__(self, data):
        self.data = data

    async def call(self, operation, path, hidden=False):
        assert operation == "list"
        return {"names": [k for k in self.data if hidden or not k.startswith(".")]}

    async def read(self, area, path):
        assert area == "host"
        value = self.data[path]
        if isinstance(value, Exception):
            raise value
        return value


class SearchTests(unittest.IsolatedAsyncioTestCase):
    async def test_files(self):
        search = Search(
            Fake(
                {
                    "a.bin": b"test\x00",
                    "b.mp4": FileError("size_limit"),
                    "c.pdf": b"\xff",
                    "d.txt": b"test 1\r\ntest 2\r\ntest 3\r\n",
                    "e.env": b"test",
                }
            )
        )
        result = await search.request("start_search", "", pattern="test")
        self.assertEqual(result["skipped"], 4)
        self.assertTrue(result["truncated"])
        self.assertEqual([x["line"] for x in result["matches"]], [1, 2, 3])
        self.assertFalse(search.active)

    async def test_authorization_and_filter(self):
        search = Search(Fake({"a.TXT": b"goal 1\ngoal 2\npassword=synthetic\n"}))
        hidden = Search(
            Fake({".note": b"goal", ".permit-fake": b"goal", ".env": b"goal"})
        )
        self.assertEqual(
            (await hidden.request("start_search", "", pattern="goal"))["matches"], []
        )
        self.assertEqual(
            [
                x["path"]
                for x in (
                    await hidden.request(
                        "start_search", "", pattern="goal", hidden=True
                    )
                )["matches"]
            ],
            [".note"],
        )
        page = await search.request(
            "start_search",
            "",
            pattern="^GOAL [0-9]$",
            regex=True,
            glob="*.txt",
            case_sensitive=False,
            length=1,
            context=1,
        )
        sid = page["search_id"]
        with self.assertRaisesRegex(FileError, "cursor_mismatch"):
            await search.request("get_more_search_results", "", search_id=sid, offset=0)
        with self.assertRaisesRegex(FileError, "unknown_search"):
            await Search(search.a).request("get_more_search_results", "", search_id=sid)
        page = await search.request(
            "get_more_search_results", "", search_id=sid, offset=1
        )
        self.assertEqual(page["status"], "complete")
        self.assertEqual(
            page["matches"][0]["context"], ["goal 1", "goal 2", "[MASKED]"]
        )
        self.assertFalse(search.active)
        page = await search.request(
            "start_search", "", pattern="goal", early_termination=True
        )
        self.assertEqual(len(page["matches"]), 1)
        self.assertEqual(page["status"], "limit")
        self.assertFalse(search.active)

    async def test_denial_is_not_a_skip(self):
        search = Search(Fake({"a.txt": FileError("disabled")}))
        with self.assertRaisesRegex(FileError, "disabled"):
            await search.request("start_search", "", pattern="x")
        self.assertFalse(search.active)

    async def test_stop_inflight(self):
        waiting, release = asyncio.Event(), asyncio.Event()

        class Slow(Fake):
            async def read(self, area, path):
                waiting.set()
                await release.wait()
                return b"goal"

        search = Search(Slow({"a.txt": None}))
        task = asyncio.create_task(search.request("start_search", "", pattern="goal"))
        await asyncio.wait_for(waiting.wait(), 1)
        sid = (await search.request("list_searches", ""))["searches"][0]["search_id"]
        await search.request("stop_search", "", search_id=sid)
        release.set()
        result = await task
        self.assertEqual(result["status"], "stopped")
        self.assertEqual(result["matches"], [])
        self.assertFalse(search.active)

    async def test_idle_expiry(self):
        search = Search(Fake({"a.txt": b"goal\ngoal"}))
        await search.request("start_search", "", pattern="goal", length=1, timeout=1)
        self.assertTrue(search.active)
        await asyncio.sleep(1.05)
        self.assertFalse(search.active)
