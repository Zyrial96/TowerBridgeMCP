"""Path-bound persistent transfer records. Resumption is always an explicit request."""

import hashlib
import json
import time
import unicodedata

from hostfiles import parts, require


def key(*values):
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()[:32]


class Transfers:
    def __init__(self, db):
        self.db = db
        db.execute(
            "CREATE TABLE IF NOT EXISTS transfers(ref TEXT PRIMARY KEY, ts INTEGER, binding TEXT, state TEXT)"
        )

    async def manifest(self, a, path):
        items = []

        async def visit(folder, relative, depth):
            require(depth <= 10, "depth")
            data = await a.call("list", folder)
            names = set()
            for name in sorted(data["names"]):
                parts(name)
                label = unicodedata.normalize("NFC", name).casefold()
                require(label not in names, "case_collision")
                names.add(label)
                sub = relative + "/" + name
                directory = name in data["directories"]
                items.append([sub, directory])
                require(len(items) <= 256, "entry_limit")
                if directory:
                    await visit(folder + "/" + name, sub, depth + 1)

        await visit(path, "", 0)
        return [["", True]] + items

    async def run(self, a, b, path, destination, request_id, op, blocks, tree):
        parts(path)
        parts(destination)
        ref = key(a.key, request_id)
        binding = key(a.key, b.key, path, destination, tree)
        row = self.db.execute(
            "SELECT binding,state FROM transfers WHERE ref=?", (ref,)
        ).fetchone()

        def save():
            with self.db:
                self.db.execute(
                    "INSERT OR REPLACE INTO transfers VALUES(?,?,?,?)",
                    (ref, int(time.time()), binding, json.dumps(s)),
                )

        if row:
            require(row[0] == binding, "request_conflict")
            s = json.loads(row[1])
            if op == "status" or s["status"] in (
                "complete",
                "cancelled",
                "outcome_unknown",
                "conflict",
            ):
                return s
            require(op != "start", "resume_required")
        else:
            require(op == "start", "unknown_task")
            with self.db:
                self.db.execute(
                    "DELETE FROM transfers WHERE ts<? AND json_extract(state,'$.status') IN ('complete','cancelled')",
                    (int(time.time()) - 2592000,),
                )
                require(
                    self.db.execute("SELECT COUNT(*) FROM transfers").fetchone()[0]
                    < 5000,
                    "task_limit",
                )
            s = dict(task_id=ref, status="preparing", index=0, bytes=0, offset=0)
            save()
        if op == "cancel":
            if "sha256" in s:
                await b.call(
                    "abort",
                    destination + s.get("relative", ""),
                    id=key(ref, s["index"]),
                )
            s.update(status="cancelled")
            save()
            return s
        items = await self.manifest(a, path) if tree else [["", False]]
        fingerprint = key(items)
        require(s.get("manifest", fingerprint) == fingerprint, "tree_changed")
        s.update(manifest=fingerprint, entries=len(items), status="resume_required")
        save()
        for _ in range(blocks):
            index = s["index"]
            suffix, is_dir = items[index]
            dest = destination + suffix
            task = key(ref, index)
            if is_dir:
                s.update(status="outcome_unknown")
                save()
                await b.call("mkdir", dest)
            else:
                source = path + suffix
                if "sha256" not in s:
                    info = await a.call("stat", source)
                    require("sha256" in info, "not_file")
                    s.update(sha256=info["sha256"], size=info["size"], relative=suffix)
                    save()
                pos = s["offset"]
                if pos < s["size"] or not s.get("started"):
                    block = await a.call("get", source, offset=pos)
                    require(block["size"] == s["size"], "source_changed")
                    s.update(status="outcome_unknown")
                    save()
                    new = (
                        await b.call(
                            "put", dest, id=task, offset=pos, data=block["data"]
                        )
                    )["offset"]
                    s.update(
                        started=True,
                        bytes=s["bytes"] + new - pos,
                        offset=new,
                        status="resume_required",
                    )
                    save()
                    if new < s["size"]:
                        continue
                s.update(status="outcome_unknown")
                save()
                await b.call(
                    "finish", dest, id=task, offset=s["size"], hash=s["sha256"]
                )
                if tree:
                    for k in ("sha256", "size", "relative", "started"):
                        s.pop(k, None)
            s.update(index=index + 1, status="resume_required", offset=0)
            if s["index"] == len(items):
                s["status"] = "complete"
                save()
                break
            save()
        return s
