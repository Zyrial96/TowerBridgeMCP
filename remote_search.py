"""Bounded pull-based host search. No work is queued for offline machines."""

import asyncio
import fnmatch
import secrets
import time

from hostfiles import FileError, decode, matcher, number, parts, require
from vmcommon import clean


class Search:
    def __init__(self, adapter):
        self.a = adapter
        self.active = {}

    async def scan(self, path, depth, state, match, mode, include, context):
        listing = await self.a.call(
            "list", path, **({"hidden": True} if state["hidden"] else {})
        )
        directories = set(listing.get("directories", []))
        for name in sorted(listing["names"]):
            if state["stop"]:
                return
            child = f"{path}/{name}" if path else name
            try:
                parts(child)
            except FileError:
                state["skipped"] += 1
                continue
            if name in directories:
                if depth > 1:
                    async for row in self.scan(
                        child, depth - 1, state, match, mode, include, context
                    ):
                        yield row
                continue
            if not include(name):
                continue
            if mode == "name":
                if match(name):
                    yield {"path": child}
                continue
            try:
                lines = clean(decode(await self.a.read("host", child))).splitlines()
            except (UnicodeError, FileError) as exc:
                if isinstance(exc, FileError) and str(exc) not in (
                    "binary",
                    "size_limit",
                    "not_file",
                    "conflict",
                ):
                    raise
                state["skipped"] += 1
                continue
            for i, line in enumerate(lines):
                if i % 128 == 0:
                    await asyncio.sleep(0)
                if state["stop"]:
                    return
                if match(line):
                    window = lines[max(0, i - context) : i + context + 1]
                    yield {
                        "path": child,
                        "line": i + 1,
                        "text": line[:512],
                        "truncated": len(line) > 512,
                        "context": [s[:256] for s in window],
                        "context_truncated": any(len(s) > 256 for s in window),
                    }

    def expire(self, key):
        # Release suspended generators even if a client disconnects permanently.
        state = self.active.get(key)
        if state is not None and not state["busy"]:
            self.active.pop(key)
            state["timer"].cancel()
            asyncio.create_task(state["rows"].aclose())

    async def request(
        self,
        op,
        path,
        pattern="",
        mode="content",
        glob="*",
        case_sensitive=True,
        regex=False,
        depth=8,
        context=0,
        length=20,
        timeout=20,
        max_results=1000,
        search_id=None,
        hidden=False,
        early_termination=False,
        offset=None,
    ):
        now = time.monotonic()
        for key, s in list(self.active.items()):
            if s["deadline"] <= now and not s["busy"]:
                self.expire(key)
        if op == "list_searches":
            return {
                "searches": [
                    {
                        "search_id": k,
                        "matches": s["count"],
                        "busy": s["busy"],
                        "expires_in": max(0, int(s["deadline"] - now)),
                    }
                    for k, s in self.active.items()
                ]
            }
        number(length, 1, 50)
        if op == "start_search":
            require(len(self.active) < 4, "search_limit")
            require(
                isinstance(pattern, str)
                and 0 < len(pattern) <= 256
                and mode in ("name", "content")
                and isinstance(glob, str)
                and 0 < len(glob) <= 256
                and all(
                    type(b) is bool
                    for b in (hidden, regex, case_sensitive, early_termination)
                )
            )

            if offset is not None:
                number(offset, 0, 0)
            search_id = secrets.token_hex(16)
            s = {
                "hidden": hidden,
                "deadline": now + number(timeout, 1, 120),
                "max": min(
                    number(max_results, 1, 10000), 1 if early_termination else 10000
                ),
                "count": 0,
                "busy": False,
                "skipped": 0,
                "stop": False,
            }

            def include(name):
                if case_sensitive:
                    return fnmatch.fnmatchcase(name, glob)
                return fnmatch.fnmatchcase(name.casefold(), glob.casefold())

            s["rows"] = self.scan(
                path,
                number(depth, 1, 16),
                s,
                matcher(pattern, regex, case_sensitive),
                mode,
                include,
                number(context, 0, 3),
            )
            self.active[search_id] = s
            s["timer"] = asyncio.get_running_loop().call_later(
                timeout, self.expire, search_id
            )
        require(
            isinstance(search_id, str) and search_id in self.active, "unknown_search"
        )
        s = self.active[search_id]
        if op == "stop_search":
            s["stop"] = True
            s["timer"].cancel()
            self.active.pop(search_id)
            if not s["busy"]:
                await s["rows"].aclose()
            return {"stopped": True}
        require(not s["busy"], "busy")
        if offset is not None:
            require(number(offset, 0, 10000) == s["count"], "cursor_mismatch")
        s["busy"] = True
        found = []
        status = "more"
        try:
            async with asyncio.timeout(min(18, s["deadline"] - now)):
                while len(found) < length and search_id in self.active:
                    found.append(await anext(s["rows"]))
                    s["count"] += 1
                    if s["count"] >= s["max"]:
                        status = "limit"
                        break
        except StopAsyncIteration:
            status = "complete"
        except TimeoutError:
            status = "timeout"
        except BaseException:
            status = "failed"
            raise
        finally:
            s["busy"] = False
            if s["stop"]:
                status = "stopped"
                found.clear()
            if status != "more":
                s["timer"].cancel()
                self.active.pop(search_id, None)
                await s["rows"].aclose()
        return {
            "search_id": search_id,
            "matches": found,
            "status": status,
            "next_offset": s["count"] if status == "more" else None,
            "skipped": s["skipped"],
            "truncated": status != "complete"
            or bool(s["skipped"])
            or any(
                row.get("truncated") or row.get("context_truncated") for row in found
            ),
        }
