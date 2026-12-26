"""Read-only Hermes scheduler evidence. Never import code from the VM checkout."""

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import stat
import subprocess
from datetime import datetime

from vmcommon import HOME, clean

JOB = r"[A-Za-z0-9_-]{1,64}"
OUTPUT = r"\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d(?:[-_]\d+)?\.md"
LOGS = ("agent", "errors", "gateway", "update", "hermes-update")
ERROR = re.compile(
    r"error|exception|fail|traceback|timeout|timed out|critical|sqlite|unauthorized|fehler",
    re.IGNORECASE,
)
FIELDS = [
    "id",
    "name",
    "enabled",
    "state",
    "schedule",
    "timezone",
    "last_run_at",
    "next_run_at",
    "last_status",
    "last_error",
    "last_delivery_error",
    "failure_streak",
    "script",
    "no_agent",
    "model",
    "provider",
]
CONFIG = ("enabled", "name", "schedule")


@contextlib.contextmanager
def directory(*parts):
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(HOME, flags)
    try:
        for part in parts:
            if part in ("", ".", "..") or "/" in part:
                raise ValueError
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        yield fd
    finally:
        os.close(fd)


def read(*parts):
    with directory(*parts[:-1]) as fd:
        f = os.open(parts[-1], os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(f, "rb") as stream:
            st = os.fstat(f)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ValueError
            data = stream.read((8 << 20) + 1)
            if len(data) > 8 << 20:
                raise ValueError("source_too_large")
            return data.decode("utf-8", "replace")


def page(items, a, default=10, cap=50):
    off, limit = a.get("offset") or 0, a.get("limit") or default
    if not 0 <= off <= 10000000 or not 1 <= limit <= cap:
        raise ValueError
    return items[off : off + limit], off + limit if len(items) > off + limit else None


def runs(jid, a, run_id=None):
    """Short read-only transaction. Do not select process arguments or prompt data."""
    with directory("cron") as fd:
        for name in (
            "executions.db",
            "executions.db-wal",
            "executions.db-shm",
            "executions.db-journal",
        ):
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if st.st_nlink != 1 or not stat.S_ISREG(st.st_mode):
                raise ValueError
        directory_path = (
            f"/proc/self/fd/{fd}" if os.path.isdir("/proc/self/fd") else HOME / "cron"
        )
        with contextlib.closing(
            sqlite3.connect(
                f"file:{directory_path}/executions.db?mode=ro", uri=True, timeout=0.5
            )
        ) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            db.row_factory = sqlite3.Row
            off, limit = a.get("offset") or 0, a.get("limit") or 5
            if not 0 <= off <= 100000 or not 1 <= limit <= 50:
                raise ValueError
            rows = db.execute(
                """
                SELECT id AS run_id, source, status, claimed_at, started_at, finished_at,
                       delivery_outcome, substr(error,1,4096) AS error
                FROM executions WHERE job_id=? AND (? IS NULL OR id=?)
                ORDER BY claimed_at DESC LIMIT ? OFFSET ?
            """,
                (jid, run_id, run_id, limit + 1, off),
            ).fetchall()
            active = db.execute(
                "SELECT count(*) FROM executions WHERE job_id=? "
                "AND status IN ('claimed','running')",
                (jid,),
            ).fetchone()[0]
    records = [sanitize(dict(r)) for r in rows[:limit]]
    for record in records:
        if record.get("finished_at") and record.get("started_at"):
            with contextlib.suppress(ValueError, TypeError):
                delta = datetime.fromisoformat(
                    record["finished_at"]
                ) - datetime.fromisoformat(record["started_at"])
                record["duration_ms"] = round(delta.total_seconds() * 1000)
    return {
        "runs": records,
        "active_claims": active,
        "next_offset": off + limit if len(rows) > limit else None,
    }


def sanitize(data):
    if isinstance(data, dict):
        return {k: sanitize(v) for k, v in data.items() if v is not None}
    if isinstance(data, str):
        return clean(data)[:1200]
    if data is None or isinstance(data, (bool, float, int)):
        return data
    raise ValueError


def job_info(job):
    item = {k: job.get(k) for k in FIELDS}
    schedule = item.get("schedule")
    if isinstance(schedule, dict):
        item["schedule"] = {
            k: schedule.get(k)
            for k in ("kind", "expr", "display", "timezone", "at", "minutes")
        }
    script = item.get("script")
    if script and re.fullmatch(r"[a-zA-Z0-9_.-]+\.(?:sh|py)", script):
        item["script_path"] = str(HOME / "scripts" / script)
    item["fire_claim_present"] = bool(job.get("fire_claim"))
    return sanitize(item)


def output(jid, run):
    with directory("cron", "output", jid) as fd:
        names = sorted(n for n in os.listdir(fd) if re.fullmatch(OUTPUT, n))
    if not names:
        raise FileNotFoundError
    if not run:
        name = names[-1]
    elif re.fullmatch(OUTPUT, run):
        name = run
    else:
        rows = runs(jid, {}, run)["runs"]
        if not rows or not rows[0].get("finished_at"):
            raise ValueError("run_unavailable")
        row = rows[0]
        start, end = [
            datetime.fromisoformat(row[k]).replace(tzinfo=None)
            for k in ("started_at", "finished_at")
        ]
        candidates = [
            n
            for n in names
            if start.replace(microsecond=0)
            <= datetime.strptime(n[:19], "%Y-%m-%d_%H-%M-%S")
            <= end
        ]
        if len(candidates) != 1:
            raise ValueError("ambiguous_output")
        name = candidates[0]
    return name, read("cron", "output", jid, name)


def journal():
    result = subprocess.run(
        [
            "/usr/bin/journalctl",
            "--user",
            "--no-pager",
            "-u",
            "hermes-gateway.service",
            "-n",
            "500",
            "-o",
            "short-iso",
        ],
        capture_output=True,
        timeout=3,
        check=True,
    )
    return result.stdout.decode("utf-8", "replace")


def timestamp(line):
    m = re.match(
        r"^\[?(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[-+]\d\d:?\d\d)?)",
        line,
    )
    if m:
        return datetime.fromisoformat(m[1].replace(",", ".")).timestamp()
    return None


def logs(op, a, jid):
    if op == "list":
        with directory("logs") as fd:
            sources = [n for n in LOGS if n + ".log" in os.listdir(fd)]
        with directory("maintenance") as fd:
            sources.extend(
                "maintenance/" + n
                for n in os.listdir(fd)
                if re.fullmatch(r"[a-zA-Z0-9_-]{1,80}\.log", n)
            )
        return {"sources": sorted(sources) + ["cron", "journal"]}
    source = {"gateway": "gateway", "journal": "journal", "cron_output": "cron"}.get(op)
    source = source or a.get("source") or ("cron" if jid else "errors")
    if source == "cron" and jid:
        source, raw = output(jid, a.get("run_id"))
    elif source == "journal":
        raw = journal()
    elif source in LOGS:
        raw = read("logs", source + ".log")
    elif re.fullmatch(r"maintenance/[a-zA-Z0-9_-]{1,80}\.log", source):
        raw = read(*source.split("/"))
    else:
        raise ValueError
    # Redact complete source before splitting lines, matching or paginating.
    lines = clean(raw).splitlines(keepends=True)
    since, until = [
        datetime.fromisoformat(a[k]).timestamp() if a.get(k) else None
        for k in ("since", "until")
    ]
    pattern, level = [(a.get(k) or "").casefold() for k in ("pattern", "level")]
    if op == "search" and not pattern:
        raise ValueError
    selected = set()
    when = None
    count = 0
    for i, line in enumerate(lines):
        if since is not None or until is not None:
            current = timestamp(line)
            if current is not None:
                when = current
            if (
                when is None
                or (since is not None and when < since)
                or (until is not None and when > until)
            ):
                continue
        if pattern not in line.casefold() or level not in line.casefold():
            continue
        if op in ("errors", "summary") and not ERROR.search(line):
            continue
        if op == "traceback" and "traceback" not in line.casefold():
            continue
        count += 1
        context = 1 if op in ("errors", "search", "traceback") else 0
        after = 40 if op == "traceback" else 3 * context
        selected.update(range(max(i - context, 0), min(i + after + 1, len(lines))))
    n = a.get("lines") or (
        5 if op == "summary" else 100 if op in ("gateway", "journal", "tail") else None
    )
    if n is not None and not 1 <= n <= 10000:
        raise ValueError
    indexes = sorted(selected)
    content = "".join(lines[i] for i in (indexes[-n:] if n else indexes))
    chunk, nxt = page(content, a, 4096, 16000)
    return {
        "source": source,
        "text": chunk,
        "matches": count,
        "next_offset": nxt,
        "etag": hashlib.sha256(content.encode()).hexdigest(),
    }


def backup(job):
    # Store only fields supported for config restore; never export prompts or credentials.
    payload = json.dumps({k: job[k] for k in ("id", *CONFIG)}, sort_keys=True).encode()
    name = hashlib.sha256(payload).hexdigest() + ".json"
    with directory("cron") as fd:
        try:
            os.mkdir(".towerbridge", 0o700, dir_fd=fd)
        except FileExistsError:
            pass
    with directory("cron", ".towerbridge") as fd:
        try:
            out = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=fd,
            )
        except FileExistsError:
            pass
        else:
            with os.fdopen(out, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(fd)
    if read("cron", ".towerbridge", name).encode() != payload:
        raise ValueError
    return {"backup_id": name[:-5], "fields": list(CONFIG)}


def handle(tool, op, a):
    jid = a.get("job_id")
    if jid is not None and not re.fullmatch(JOB, jid):
        raise ValueError
    if tool == "hermes_logs":
        if op not in [
            "list",
            "read",
            "tail",
            "search",
            "errors",
            "traceback",
            "cron_output",
            "gateway",
            "journal",
            "summary",
        ]:
            raise ValueError
        return logs(op, a, jid)
    if tool != "hermes_cron":
        raise ValueError
    jobs = json.loads(read("cron", "jobs.json"))["jobs"]
    if op == "list" or (op == "status" and not jid):
        rows, nxt = page(jobs, a)
        return {
            "total": len(jobs),
            "jobs": [
                {
                    k: v
                    for k, v in job_info(j).items()
                    if k
                    in (
                        "id",
                        "name",
                        "enabled",
                        "last_status",
                        "next_run_at",
                        "failure_streak",
                        "state",
                    )
                }
                for j in rows
            ],
            "next_offset": nxt,
        }
    (job,) = [j for j in jobs if j["id"] == jid]
    if op in ("get", "status"):
        return job_info(job)
    if op in ("history", "runs"):
        return runs(jid, a, a.get("run_id"))
    if op == "output":
        return logs("cron_output", a, jid)
    if op == "diagnose":
        result = {"job": job_info(job)}
        try:
            result.update(runs(jid, a, a.get("run_id")))
        except (OSError, sqlite3.Error):
            result["history_error"] = "unavailable"
        try:
            result["output"] = logs("cron_output", {"run_id": a.get("run_id")}, jid)
            missing = re.search(
                r"No module named ['\"]([a-zA-Z0-9_.]+)", result["output"]["text"]
            )
            if missing:
                result["missing_module"] = missing[1]
        except (OSError, ValueError):
            result["output_error"] = "unavailable"
        return result
    if op == "backup":
        return backup(job)
    if op == "validate" or (
        a.get("dry_run") is True
        and op in ("run", "retry", "pause", "resume", "update", "restore")
    ):
        config = a.get("config") or {}
        if op == "restore":
            ref = config.get("backup_id", "")
            if not re.fullmatch("[0-9a-f]{64}", ref):
                raise ValueError
            payload = read("cron", ".towerbridge", ref + ".json")
            config = json.loads(payload)
            if (
                hashlib.sha256(payload.encode()).hexdigest() != ref
                or config.pop("id") != jid
            ):
                raise ValueError
        if not isinstance(config, dict) or set(config) - set(CONFIG):
            raise ValueError
        state = {**job, **config}
        if (
            type(state["enabled"]) is not bool
            or not isinstance(state["name"], str)
            or not state["name"].strip()
        ):
            raise ValueError
        schedule = state["schedule"]
        if not isinstance(schedule, dict) or schedule.get("kind") not in (
            "cron",
            "interval",
            "once",
            "at",
        ):
            raise ValueError
        if schedule["kind"] == "cron" and len(schedule.get("expr", "").split()) != 5:
            raise ValueError
        return {
            "dry_run": True,
            "validated": "structure_only",
            "changes": sorted(k for k in config if job[k] != state[k]),
            "execution": False,
            "external_effects": "unverified",
            "active_claims": runs(jid, {})["active_claims"],
        }
    raise ValueError("approval_required")
