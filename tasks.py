"""Role-scoped, bounded scheduler for read-only summary probes on one event loop."""

import asyncio
import fcntl
import json
import math
import re
import sqlite3
import time
from pathlib import Path

TARGETS = {"core": ("tower", "hermes"), "tower": ("tower",), "hermes": ("hermes",)}
TARGETS.update(
    mac=("mac",), windows=("windows",), all=("tower", "hermes", "mac", "windows")
)
ROLES = ("codex", "hermes", "chatgpt")
ACTIVE = ("waiting", "running", "retry")
BACKOFF = (2, 8)
KEEP = 86400
MAX_ACTIVE = 4
MAX_SAVED = 32


def compact(name, data):
    """Only store explicitly selected measurements. Never persist free text."""
    fields = {
        "mac": ("ram_bytes", "disk.free_mib", "disk.total_mib", "load1"),
        "windows": ("available_mib", "total_mib", "uptime_s"),
        "tower": (
            "available_mb",
            "cache_free_gb",
            "uptime_s",
            "docker.running",
            "docker.exited",
        ),
        "hermes": (
            "system.MemAvailable_mib",
            "system.disk_available_mib",
            "gateway.restarts",
            "cron.last_errors",
            "cron.delivery_errors",
            "errors.error_markers",
            "stats.calls",
        ),
    }
    out = {}
    for path in fields[name]:
        value = data
        for key in path.split("."):
            value = value.get(key) if isinstance(value, dict) else None
        if type(value) in (float, int) and abs(value) < 1e18 and math.isfinite(value):
            out[path] = value
    gateway = data.get("gateway")
    if name == "hermes" and isinstance(gateway, dict):
        state = gateway.get("service")
        if state in ("active", "inactive", "failed", "activating", "deactivating"):
            out["gateway.service"] = state
    return out


class DiagnosticTasks:
    def __init__(self, directory, probe, principal, allowed):
        self.root = Path(directory)
        self.probe = probe
        self.principal = principal
        self.allowed = allowed
        self.db = self.lock = self.cleaner = None
        self.workers = {}

    async def start(self):
        if self.db is not None:
            return
        self.root.mkdir(mode=0o700, exist_ok=True)
        lock = (self.root / "diagnostics.lock").open("a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            path = self.root / "diagnostics.sqlite"
            self.db = sqlite3.connect(path, isolation_level=None, timeout=0.5)
            path.chmod(0o600)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                role TEXT, task TEXT, device TEXT, interval INTEGER, runs INTEGER,
                delay INTEGER, due REAL, updated REAL, state TEXT, completed INTEGER DEFAULT 0,
                attempt INTEGER DEFAULT 0, result TEXT, failures INTEGER DEFAULT 0,
                PRIMARY KEY(role,task))""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS samples (
                role TEXT, task TEXT, seq INTEGER, recorded INTEGER, result TEXT,
                PRIMARY KEY(role,task,seq))""")
            # Insert history in the same transaction that advances the job.
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS record_sample
                AFTER UPDATE OF completed ON jobs WHEN NEW.completed > OLD.completed
                BEGIN INSERT INTO samples VALUES(NEW.role,NEW.task,NEW.completed,
                    CAST(NEW.updated AS INTEGER), NEW.result); END""")
            self.db.execute("""CREATE TRIGGER IF NOT EXISTS expire_samples
                AFTER DELETE ON jobs BEGIN DELETE FROM samples
                WHERE role=OLD.role AND task=OLD.task; END""")
            self.lock = lock
            self._prune()
            for row in self.db.execute("SELECT * FROM jobs"):
                if row["state"] in ACTIVE:
                    self._launch((row["role"], row["task"]))
            self.cleaner = asyncio.create_task(self._cleanup())
        except BaseException:
            lock.close()
            if self.db is not None:
                self.db.close()
                self.db = None
            raise

    async def close(self):
        if self.db is None:
            return
        pending = [self.cleaner, *self.workers.values()]
        for worker in pending:
            worker.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        self.workers.clear()
        self.db.close()
        self.lock.close()
        self.db = None

    def _prune(self):
        self.db.execute(
            "DELETE FROM jobs WHERE state IN ('done','cancelled','failed') AND updated < ?",
            (time.time() - KEEP,),
        )

    async def _cleanup(self):
        while True:
            await asyncio.sleep(60)
            self._prune()

    def _get(self, key):
        return self.db.execute(
            "SELECT * FROM jobs WHERE role=? AND task=?", key
        ).fetchone()

    def _visible(self, device):
        return device in TARGETS and all(self.allowed(name) for name in TARGETS[device])

    def _view(self, row, detail=True):
        result = {
            k: row[k]
            for k in ("task", "device", "state", "completed", "runs", "failures")
        }
        result["updated"] = int(row["updated"])
        if row["state"] in ACTIVE:
            result["attempt"] = row["attempt"]
            if row["state"] != "running":
                result["next"] = math.ceil(row["due"])
        if detail and row["result"]:
            result["last"] = json.loads(row["result"])
        return result

    async def request(
        self, op, task="", device="core", interval=0, runs=1, delay=0, offset=0
    ):
        role = self.principal.get()
        if role not in ROLES:
            return {"error": "denied"}
        if self.db is None:
            return {"error": "not_running"}
        if op == "list":
            rows = self.db.execute(
                "SELECT * FROM jobs WHERE role=? ORDER BY updated DESC", (role,)
            )
            return {
                "jobs": [
                    self._view(r, False) for r in rows if self._visible(r["device"])
                ]
            }
        if (
            op not in ("start", "poll", "cancel", "history")
            or not isinstance(task, str)
            or not re.fullmatch(r"[a-zA-Z0-9_-]{8,64}", task)
        ):
            return {"error": "invalid"}
        key = (role, task)
        row = self._get(key)
        if op == "start":
            if not isinstance(device, str) or not self._visible(device):
                return {"error": "denied"}
            if not (
                all(type(v) is int for v in (interval, runs, delay))
                and 1 <= runs <= 168
                and 0 <= delay <= 604800
                and (
                    (runs == 1 and interval == 0)
                    or (runs > 1 and 60 <= interval <= 86400)
                )
                and delay + interval * (runs - 1) <= 2592000
            ):
                return {"error": "invalid_schedule"}
            if row:
                if (device, interval, runs, delay) != tuple(
                    row[k] for k in ("device", "interval", "runs", "delay")
                ):
                    return {"error": "conflict"}
                return dict(self._view(row), duplicate=True)
            self._prune()
            states = [
                r[0]
                for r in self.db.execute("SELECT state FROM jobs WHERE role=?", (role,))
            ]
            if (
                len(states) >= MAX_SAVED
                or sum(s in ACTIVE for s in states) >= MAX_ACTIVE
            ):
                return {"error": "capacity"}
            now = time.time()
            self.db.execute(
                """INSERT INTO jobs(role,task,device,interval,runs,delay,due,updated,state)
                VALUES (?,?,?,?,?,?,?,?,'waiting')""",
                (*key, device, interval, runs, delay, now + delay, now),
            )
            self._launch(key)
            return self._view(self._get(key))
        if not row:
            return {"error": "not_found"}
        if not self._visible(row["device"]):
            return {"error": "denied"}
        if op == "history":
            if type(offset) is not int or not 0 <= offset <= 168:
                return {"error": "invalid"}
            rows = self.db.execute(
                """SELECT seq,recorded,result FROM samples
                WHERE role=? AND task=? AND seq>? ORDER BY seq LIMIT 11""",
                (*key, offset),
            ).fetchall()
            return {
                "samples": [
                    dict(run=r["seq"], time=r["recorded"], data=json.loads(r["result"]))
                    for r in rows[:10]
                ],
                "next": rows[min(9, len(rows) - 1)]["seq"] if rows else offset,
                "more": len(rows) > 10,
            }
        if op == "cancel" and row["state"] in ACTIVE:
            self.db.execute(
                "UPDATE jobs SET state='cancelled',updated=? WHERE role=? AND task=?",
                (time.time(), *key),
            )
            worker = self.workers.get(key)
            if worker:
                worker.cancel()
            row = self._get(key)
        if not self._visible(row["device"]):
            return {"error": "denied"}
        return self._view(row)

    def _launch(self, key):
        worker = asyncio.create_task(self._worker(key))
        self.workers[key] = worker
        worker.add_done_callback(lambda _: self.workers.pop(key, None))

    async def _read(self, name):
        try:
            data = await asyncio.wait_for(
                self.probe(name, "summary", fresh=True), timeout=26
            )
            if not isinstance(data, dict):
                return {"error": "invalid"}
            if "error" in data:
                code = data["error"]
                return {
                    "error": code
                    if code in ("denied", "unsupported", "ssh_trust_or_auth")
                    else "unavailable"
                }
            return compact(name, data) or {"error": "invalid"}
        except (TimeoutError, OSError):
            return {"error": "unavailable"}
        except Exception:  # noqa: BLE001 - prevent provider exceptions leaking into persistent state
            return {"error": "invalid"}

    async def _worker(self, key):
        token = self.principal.set(key[0])
        try:
            while True:
                row = self._get(key)
                if not row or row["state"] not in ACTIVE:
                    return
                if key[0] not in ROLES or not self._visible(row["device"]):
                    self._stop(key, "denied")
                    return
                if row["due"] > time.time():
                    await asyncio.sleep(min(60, row["due"] - time.time()))
                    continue
                attempt = row["attempt"] + 1
                if attempt > len(BACKOFF) + 1:
                    self._stop(key, "interrupted")
                    return
                # Charge the attempt before the first network operation. A crash
                # may repeat a read, but cannot reset or exceed its retry budget.
                self.db.execute(
                    "UPDATE jobs SET state='running',attempt=?,updated=? WHERE role=? AND task=?",
                    (attempt, time.time(), *key),
                )
                names = TARGETS[row["device"]]
                values = await asyncio.gather(*(self._read(n) for n in names))
                if self._get(key)["state"] != "running":
                    return
                errors = [v["error"] for v in values if "error" in v]
                now = time.time()
                if (
                    errors
                    and all(e == "unavailable" for e in errors)
                    and attempt <= len(BACKOFF)
                ):
                    self.db.execute(
                        "UPDATE jobs SET state='retry',updated=?,due=? WHERE role=? AND task=?",
                        (now, now + BACKOFF[attempt - 1], *key),
                    )
                    continue
                completed = row["completed"] + 1
                failures = row["failures"] + int(bool(errors))
                final = completed >= row["runs"] or any(
                    e != "unavailable" for e in errors
                )
                state = ("failed" if failures else "done") if final else "waiting"
                self.db.execute(
                    """UPDATE jobs SET state=?,completed=?,failures=?,updated=?,due=?,
                    result=?,attempt=0 WHERE role=? AND task=?""",
                    (
                        state,
                        completed,
                        failures,
                        now,
                        now + row["interval"],
                        json.dumps(dict(zip(names, values))),
                        *key,
                    ),
                )
                if final:
                    return
        finally:
            self.principal.reset(token)

    def _stop(self, key, reason):
        self.db.execute(
            "UPDATE jobs SET state='failed',updated=?,failures=failures+1,result=? WHERE role=? AND task=?",
            (time.time(), json.dumps({"error": reason}), *key),
        )
