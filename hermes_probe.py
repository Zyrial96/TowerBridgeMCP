"""Fixed Hermes diagnostics. Invoke via python3 -I -B from a trusted path."""
import collections
import datetime
import fcntl
import hashlib
import json
import os
import pwd
import re
import resource
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import tempfile
from contextlib import contextmanager
from pathlib import Path

HOME = Path("/home/hermes/.hermes")
DB = HOME / "state.db"


def restrict():
    signal.alarm(7)
    resource.setrlimit(resource.RLIMIT_AS, (160 << 20, 160 << 20))
    account = pwd.getpwnam("hermes")
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
    if os.getuid() != account.pw_uid or os.geteuid() != account.pw_uid or not os.getuid():
        raise PermissionError
    os.chdir("/")
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin", HOME=str(HOME.parent),
                      XDG_RUNTIME_DIR="/run/user/" + str(os.getuid()), LC_ALL="C")


def read(name, limit, tail=False):
    fd = os.open(HOME / name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError
        if tail:
            f.seek(max(0, info.st_size - limit))
            return f.read(limit)
        data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError
        return json.loads(data)


def choice(value, options):
    return value if value in options.split() else "unknown"


def timestamp(value):
    if isinstance(value, str):
        return int(datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
    return None


def gateway():
    p = subprocess.run(["/usr/bin/systemctl", "--user", "show", "hermes-gateway.service",
                        "-p", "ActiveState,MainPID,MemoryCurrent,NRestarts"],
                       capture_output=True, timeout=1.5, check=True, text=True)
    s = dict(line.split("=", 1) for line in p.stdout.splitlines())
    result = {"service": choice(s["ActiveState"], "active inactive failed activating deactivating"),
              "restarts": int(s["NRestarts"])}
    if s["MemoryCurrent"].isdigit():
        result["memory_mib"] = int(s["MemoryCurrent"]) // 1048576
    try:
        g = read("gateway_state.json", 1 << 20)
        if result["service"] == "active" and int(s["MainPID"]) == int(g["pid"]):
            result["state"] = choice(g.get("gateway_state"), "running starting stopping draining")
            if re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}", g.get("code_version", "")):
                result["version"] = g["code_version"]
            result["updated"] = timestamp(g["updated_at"])
            for name in ("telegram", "push"):
                state = g["platforms"].get(name, {}).get("state")
                result[name] = choice(state, "connected disconnected connecting failed error")
        else:
            result["state"] = "stale"
    except (OSError, ValueError, TypeError, KeyError):
        result["runtime_info"] = "unavailable"
    return result


def cron(detail):
    jobs = read("cron/jobs.json", 4 << 20)["jobs"]
    result = {"total": len(jobs), "enabled": sum(j.get("enabled") is True for j in jobs),
              "last_errors": sum(j.get("last_status") == "error" for j in jobs),
              "delivery_errors": sum(bool(j.get("last_delivery_error")) for j in jobs)}
    def streak(job):
        value = job.get("failure_streak")
        return value if type(value) is int and value >= 0 else 0
    result["repeated_failures"] = sum(streak(job) >= 2 for job in jobs)
    if detail:
        rows = []
        for j in jobs[:64]:
            key = job_key(j["id"])
            rows.append({"id": key, "failure_streak": streak(j), "state": choice(j.get("state"), "completed scheduled paused running"),
                         "kind": choice((j.get("schedule") or {}).get("kind"), "interval cron once at"),
                         "last": timestamp(j.get("last_run_at")), "next": timestamp(j.get("next_run_at")),
                         "result": choice(j.get("last_status"), "ok error skipped"),
                         "delivery_error": bool(j.get("last_delivery_error"))})
        result.update(jobs=rows, truncated=len(jobs) > len(rows))
    return result


def errors():
    data = read("logs/errors.log", 262144, tail=True).lower()
    categories = {}
    repeated = {}
    lines = data.splitlines()
    for pattern in (b"timeout", b"rate limit", b"connection", b"permission denied",
                    b"unauthorized", b"telegram", b"push", b"provider", b"sqlite", b"cron"):
        hits = data.count(pattern)
        if hits:
            categories[pattern.decode()] = hits
            count = sum(pattern in line for line in lines)
            if count > 1:
                repeated[pattern.decode()] = count
    return {"tail_bytes": len(data), "error_markers": data.count(b"error"),
            "keyword_counts": categories, "recurring_lines": repeated}


@contextmanager
def readonly_database(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError
    db = sqlite3.connect(path.as_uri() + "?mode=ro", timeout=0.25, uri=True)
    try:
        db.execute("pragma query_only=ON")
        db.execute("pragma trusted_schema=OFF")
        db.execute("pragma temp_store=MEMORY")
        deadline = time.monotonic() + 1.0
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 500)
        yield db
    finally:
        db.close()


def failure_group(value):
    """Fixed labels only. Messages may contain credentials, destinations or instructions."""
    if not value:
        return None
    if not isinstance(value, str):
        return "other"
    text = value[:2048].casefold()
    labels = (
        ("rate_limit", ("429", "rate limit", "too many requests", "quota exceeded")),
        ("auth", ("401", "403", "unauthorized", "forbidden", "invalid api key", "authentication")),
        ("timeout", ("timeout", "timed out", "deadline exceeded")),
        ("storage", ("disk full", "no space left", "disk quota")),
        ("network", ("connection", "dns", "network", "unreachable")),
        ("provider", ("provider", "model not found", "context length", "insufficient credit")),
        ("permission", ("permission denied", "not permitted")),
        ("cancelled", ("cancelled", "canceled", "interrupted")),
        ("delivery", ("telegram", "delivery", "push notification")),
    )
    return next((name for name, terms in labels if any(t in text for t in terms)), "other")


def record_time(value):
    try:
        if type(value) in (float, int):
            return int(value) if 0 < value < 100_000_000_000 else None
        return timestamp(value)
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def job_key(identifier):
    key = str(identifier)
    return key if re.fullmatch("[0-9a-f]{12}", key) else hashlib.sha256(key.encode()).hexdigest()[:12]


def history():
    """Latest retained runs per current job without loading prompts or output files."""
    jobs = read("cron/jobs.json", 4 << 20)["jobs"]
    rows = []
    with readonly_database(HOME / "cron/executions.db") as db:
        for j in jobs[:32]:
            raw = j.get("id")
            if not isinstance(raw, str) or not 1 <= len(raw) <= 128:
                continue
            events = db.execute(
                """SELECT status,claimed_at,started_at,finished_at,delivery_outcome,substr(error,1,2048)
                   FROM executions INDEXED BY idx_executions_job_claimed
                   WHERE job_id=? ORDER BY claimed_at DESC,id DESC LIMIT 10""", (raw,)).fetchall()
            row = {"id": job_key(raw), "sample": len(events)}
            if events:
                state, claimed, started, finished, delivery, _ = events[0]
                row["latest"] = record_time(claimed)
                row["status"] = choice(state, "completed failed running skipped claimed cancelled")
                row["delivery"] = choice(delivery, "delivered failed suppressed pending skipped")
                start, end = record_time(started), record_time(finished)
                if start and end and end >= start:
                    row["seconds"] = end - start
                row["completed"] = sum(event[0] == "completed" for event in events)
                issues = [e for e in events if e[0] == "failed"]
                row["failed"] = len(issues)
                if issues:
                    row["last_failure"] = record_time(issues[0][1])
                    row["categories"] = dict(collections.Counter(
                        failure_group(e[5]) or "unknown" for e in issues))
                row["delivery_failed"] = sum(event[4] == "failed" for event in events)
            if j.get("last_delivery_error"):
                row["last_delivery_issue"] = failure_group(j["last_delivery_error"])
            if j.get("last_status") == "error":
                row["last_job_issue"] = failure_group(j.get("last_error")) or "unknown"
            rows.append(row)
    return {"jobs": rows, "total": len(jobs), "truncated": len(jobs) > len(rows),
            "limit_per_job": 10}


PROVIDERS = "openai-codex openai google anthropic openrouter local"


def providers():
    """Observed activity only, with no external test requests or billing details."""
    cutoff = int(time.time()) - 86400
    with readonly_database(DB) as db:
        rows = db.execute(
            """SELECT billing_provider,started_at,api_call_count,input_tokens,output_tokens,
                      cache_read_tokens,cache_write_tokens,reasoning_tokens
               FROM sessions INDEXED BY idx_sessions_started
               WHERE started_at >= ? ORDER BY started_at DESC LIMIT 501""", (cutoff,)).fetchall()
    grouped = {}
    for provider, started, *counts in rows[:500]:
        name = choice(provider, PROVIDERS)
        bucket = grouped.setdefault(name, {"sessions": 0, "last_session_start": record_time(started)})
        bucket["sessions"] += 1
        for key, n in zip(("calls","input","output","cache_read","cache_write","reasoning"), counts):
            bucket[key] = bucket.get(key, 0) + (n if type(n) is int and n >= 0 else 0)
    return {"since": cutoff, "sessions": min(len(rows), 500),
            "truncated": len(rows) > 500, "observed": grouped, "live_test": False}


def delivery_counts(rows):
    states = collections.Counter()
    issues = collections.Counter()
    latest = None
    last_success = None
    last_failed = None
    for status, updated, error in rows:
        key = choice(status, "pending delivered failed queued sending suppressed skipped")
        states[key] += 1
        when = record_time(updated)
        if when:
            latest = max(latest or when, when)
        if key == "delivered" and when:
            last_success = max(last_success or when, when)
        if key == "failed":
            if when:
                last_failed = max(last_failed or when, when)
            issues[failure_group(error) or "unknown"] += 1
    return {"sample": len(rows), "states": states, "latest_update": latest,
            "last_delivered": last_success, "last_failed": last_failed, "categories": issues}


def delivery():
    """Separate channel events, cron records and adapter connection state."""
    result = {}
    try:
        g = gateway()
        result["adapters"] = {key: g.get(key, "unknown") for key in ("telegram", "push")}
    except (OSError, ValueError, subprocess.SubprocessError):
        result["adapters"] = {"error": "unavailable"}
    try:
        with readonly_database(DB) as db:
            rows = db.execute(
                """SELECT platform,state,updated_at,substr(last_error,1,2048)
                   FROM delivery_obligations ORDER BY rowid DESC LIMIT 500""").fetchall()
        result["channels"] = {channel: delivery_counts([r[1:] for r in rows if r[0] == channel])
                              for channel in ("telegram", "push")}
        result["obligations_scanned"] = len(rows)
    except (OSError, ValueError, sqlite3.Error):
        result["channels"] = {"error": "unavailable"}
    try:
        with readonly_database(HOME / "cron/deliveries.db") as db:
            rows = db.execute(
                """SELECT status,coalesce(finished_at,created_at),substr(error,1,2048)
                   FROM deliveries ORDER BY rowid DESC LIMIT 250""").fetchall()
        result["cron_all_channels"] = delivery_counts(rows)
    except (OSError, ValueError, sqlite3.Error):
        result["cron_all_channels"] = {"error": "unavailable"}
    return result


def usage():
    with readonly_database(DB) as db:
        rows = db.execute("""SELECT billing_provider, api_call_count, input_tokens, output_tokens
            FROM sessions INDEXED BY idx_sessions_started
            WHERE started_at >= ? ORDER BY started_at DESC LIMIT 501""",
                          (time.time() - 86400,)).fetchall()
        providers = collections.Counter()
        for row in rows[:500]:
            providers[choice(row[0], PROVIDERS)] += 1
        deliveries = collections.Counter()
        for platform, state in db.execute("""SELECT platform,state FROM delivery_obligations
                ORDER BY rowid DESC LIMIT 100"""):
            if platform in ("telegram", "push"):
                deliveries[platform + "_" + choice(state, "pending delivered failed queued")] += 1
        return {"db_query": "ok", "db_mib": DB.stat().st_size // 1048576,
                "sessions_started_24h": min(500, len(rows)), "truncated": len(rows) > 500,
                "providers": providers, "delivery_last_100": deliveries,
                **{name: sum(int(row[i] or 0) for row in rows[:500])
                   for i, name in enumerate(("calls", "input_tokens", "output_tokens"), 1)}}


def system():
    disk = shutil.disk_usage("/")
    memory = Path("/proc/meminfo").read_text().splitlines()
    return {"disk_available_mib": disk.free // 1048576, "disk_total_mib": disk.total // 1048576,
            "load1": round(os.getloadavg()[0], 2), "uptime_s": int(float(
                Path("/proc/uptime").read_text().split()[0])),
            **{line.split(":")[0] + "_mib": int(line.split()[1]) // 1024
               for line in memory if line.startswith(("MemTotal:", "MemAvailable:"))}}


def processes():
    result=subprocess.run(["/usr/bin/ps","-eo","pid,pcpu,rss,comm","--sort=-pcpu"],
                          check=True,stdout=subprocess.PIPE,timeout=2)
    return {"rows":result.stdout.decode(errors="replace").splitlines()[:26],"untrusted":True}

def network():
    return {"interfaces": {p.name:(p/"operstate").read_text().strip()
                           for p in list(Path("/sys/class/net").iterdir())[:24]}}

def plugins():
    """Summarize installed directories and the scheduler's cached checks only."""
    indexed = {}
    stamp = None
    try:
        records = read("plugin-update-checks/results.json", 1 << 20)
        indexed = {r["name"]: r for r in records if isinstance(r, dict)
                   and isinstance(r.get("name"), str)}
        stamp = int((HOME / "plugin-update-checks/results.json").stat().st_mtime)
    except (OSError, ValueError, TypeError):
        pass
    with os.scandir(HOME / "plugins") as entries:
        installed = sorted(e.name for e in entries if e.is_dir(follow_symlinks=False)
                           and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", e.name))
    rows = []
    for name in installed[:64]:
        meta = indexed.get(name, {})
        available = meta.get("update_available")
        row = {"name": name, "update": available if isinstance(available, bool) else None}
        manifest = HOME / "plugins" / name / "plugin.yaml"
        if not manifest.is_symlink() and manifest.is_file():
            row["manifest"] = True
        if meta.get("needs_fixing"):
            row["issue"] = True
        rows.append(row)
    return {"count": len(installed), "checked_at": stamp,
            "truncated": len(installed) > len(rows), "items": rows, "untrusted": True}


def version_number(tag):
    # This checkout also contains unrelated v2026.* calendar tags.
    if isinstance(tag, str) and re.fullmatch(r"v?[0-9]{1,2}(?:\.[0-9]{1,5}){2}", tag):
        return tuple(map(int, tag.lstrip("v").split(".")))
    return None


def updates():
    root = HOME / "hermes-agent/.git"
    current = gateway().get("version")
    running = version_number(current)
    candidates = []
    tags = root / "refs/tags"
    if tags.is_dir():
        with os.scandir(tags) as entries:
            for entry in entries:
                if entry.is_file(follow_symlinks=False):
                    candidates.append(version_number(entry.name))
    try:
        refs = read("hermes-agent/.git/packed-refs", 2 << 20, tail=True)
        for tag in re.findall(rb"^[0-9a-f]{40,64} refs/tags/(v[0-9.]+)$", refs, re.M):
            candidates.append(version_number(tag.decode("ascii")))
    except FileNotFoundError:
        pass
    latest = max(filter(None, candidates), default=None)
    fetched = root / "FETCH_HEAD"
    return {"running": current, "source": "local_git_tags",
            "latest_cached": ".".join(map(str, latest)) if latest else None,
            "fetch_time": int(fetched.stat().st_mtime) if fetched.is_file() else None,
            "newer_cached": latest > running if running and latest else None}


def packages():
    path = Path("/var/lib/update-notifier/updates-available")
    result = {"source": "ubuntu_update_notifier", "reboot_required": Path("/run/reboot-required").exists()}
    try:
        with path.open("rb") as stream:
            text = stream.read(16384).decode("utf-8", "replace")
            result["checked_at"] = int(os.fstat(stream.fileno()).st_mtime)
    except OSError:
        result["cache"] = "unavailable"
        return result
    for name, pattern in [
        ("upgradable", r"(?:Aktualisierungen? (?:kann|können) sofort|updates? can be applied immediately)"),
        ("security", r"(?:dieser Aktualisierungen .*Sicherheitsaktualisierung|of these updates? (?:is|are) .*security updates?)"),
    ]:
        match = re.search(r"^([0-9]{1,6}) " + pattern, text, re.M | re.I)
        result[name] = int(match[1]) if match else None
    return result


def package_plan():
    """Only mark candidates in a local libapt cache. Never fetch, commit or install."""
    import apt_pkg

    apt_pkg.init()
    cache = apt_pkg.Cache(None)
    changes = apt_pkg.DepCache(cache)
    if not changes.upgrade(False):
        return {"error": "solver_failed"}
    names = sorted(pkg.name for pkg in cache.packages if changes.marked_upgrade(pkg)
                   and re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,80}", pkg.name))
    return {"simulation": True, "source": "local_apt_cache",
            "installs_or_upgrades": changes.inst_count, "removals": changes.del_count,
            "broken": changes.broken_count, "download_bytes": changes.deb_size,
            "disk_delta_bytes": changes.usr_size, "upgrades": names[:48],
            "truncated": len(names) > 48, "untrusted": True}


APPROVAL_DIR = Path("/run/towerbridge-approvals")
UNIT = "hermes-gateway.service"
ROLES = ("codex", "chatgpt")
ACTIONS = {"restart_gateway": "restart", "start_gateway": "start",
           "stop_gateway": "stop", "reset_failed_gateway": "reset-failed"}


def service_properties():
    """Use the ordinary Hermes user bus even in the administrator's planning command."""
    user = pwd.getpwnam("hermes")
    if user.pw_uid == 0 or user.pw_gid == 0:
        raise PermissionError
    drop = {}
    if os.geteuid() == 0:
        drop = {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": []}
    fields = ("LoadState,ActiveState,SubState,MainPID,NRestarts,InvocationID,UnitFileState,"
              "StateChangeTimestampMonotonic,NeedDaemonReload,Transient,FragmentPath,DropInPaths")
    status = subprocess.run(
        ["/usr/bin/systemctl", "--user", "show", UNIT, "-p", fields],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=2, check=True, text=True,
        cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": user.pw_dir,
                      "XDG_RUNTIME_DIR": "/run/user/" + str(user.pw_uid)}, **drop)
    return dict(line.split("=", 1) for line in status.stdout.splitlines())


def service():
    state = service_properties()
    return {"unit": UNIT, "loaded": state.get("LoadState") == "loaded",
            "state": choice(state.get("ActiveState"), "active inactive failed activating deactivating"),
            "substate": choice(state.get("SubState"), "running dead failed exited auto-restart stop-sigterm"),
            "enabled": choice(state.get("UnitFileState"), "enabled disabled static masked"),
            "restarts": int(state["NRestarts"]), "pid": int(state["MainPID"]),
            "reload_needed": state.get("NeedDaemonReload") != "no"}


def plan(op, role):
    if role not in ROLES:
        raise ValueError
    action = ACTIONS[op]
    state = service_properties()
    expected = {"start": ("inactive", "failed"), "restart": ("active",),
                "stop": ("active",), "reset-failed": ("failed",)}
    if (state["LoadState"] != "loaded" or state["NeedDaemonReload"] != "no"
            or state["Transient"] != "no" or state["ActiveState"] not in expected[action]
            or state["FragmentPath"] != "/home/hermes/.config/systemd/user/" + UNIT
            or not state["StateChangeTimestampMonotonic"].isdigit()):
        raise ValueError("state_changed")
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
        boot = f.read(64).strip()
    fingerprint = hashlib.sha256(json.dumps([boot, UNIT, op, role, state],
                                            sort_keys=True).encode()).hexdigest()
    return {"role": role, "action": action, "unit": UNIT,
            "state": state["ActiveState"], "pid": int(state["MainPID"]),
            "fingerprint": fingerprint}


def ticket_name(op, role):
    if role not in ROLES:
        raise ValueError
    return role + "-" + ACTIONS[op] + "-hermes-gateway"


def ticket_body(details):
    return json.dumps(details, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def open_folder(gid):
    fd = os.open(APPROVAL_DIR, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    d = os.fstat(fd)
    if d.st_uid != 0 or d.st_gid != gid or stat.S_IMODE(d.st_mode) != 0o770:
        os.close(fd)
        raise PermissionError
    return fd


def issue(op, details):
    """Administrator-only, no replacement of live tickets. Publish after all writes."""
    if os.geteuid() != 0:
        raise PermissionError
    gid = pwd.getpwnam("hermes").pw_gid
    if not gid:
        raise PermissionError
    try:
        APPROVAL_DIR.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        os.chown(APPROVAL_DIR, 0, gid)
        os.chmod(APPROVAL_DIR, 0o770)
    folder = open_folder(gid)
    try:
        name = ticket_name(op, details["role"])
        try:
            existing = os.stat(name, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if (not stat.S_ISREG(existing.st_mode) or existing.st_uid != 0
                    or existing.st_gid != gid or stat.S_IMODE(existing.st_mode) != 0o640
                    or existing.st_nlink != 1 or time.time() - existing.st_mtime <= 60):
                raise FileExistsError
            os.unlink(name, dir_fd=folder)
        with tempfile.NamedTemporaryFile(dir=APPROVAL_DIR.parent, prefix=".tb-gateway-") as tmp:
            tmp.write(ticket_body(details))
            tmp.flush()
            os.fchown(tmp.fileno(), 0, gid)
            os.fchmod(tmp.fileno(), 0o640)
            os.link(tmp.name, name, dst_dir_fd=folder, follow_symlinks=False)
    finally:
        os.close(folder)


def admin(mode, request):
    if os.geteuid() != 0 or mode not in ("--plan", "--approve"):
        raise PermissionError
    op = request["op"]
    details = plan(op, request["role"])
    if mode == "--plan" and set(request) == {"op", "role"}:
        return details
    if (mode != "--approve" or set(request) != {"op", "role", "fingerprint"}
            or request["fingerprint"] != details["fingerprint"]):
        return {"error": "state_changed"}
    issue(op, details)
    return {"approved": True, "ttl_sec": 60}


def approved(op, role):
    """Verify exact role, unit, action, machine boot and service generation, then consume."""
    try:
        folder = open_folder(os.getgid())
        try:
            name = ticket_name(op, role)
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
            with os.fdopen(fd, "rb") as ticket:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                st = os.fstat(fd)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != os.getgid()
                        or stat.S_IMODE(st.st_mode) != 0o640 or st.st_nlink != 1
                        or not 0 <= time.time() - st.st_mtime <= 60
                        or ticket.read(1024) != ticket_body(plan(op, role))
                        or not 0 <= time.time() - st.st_mtime <= 60):
                    return False
                os.unlink(name, dir_fd=folder)
                return os.fstat(fd).st_nlink == 0
        finally:
            os.close(folder)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return False


def manage(request):
    if set(request) != {"role", "op"} or request.get("role") not in ROLES:
        return {"error": "denied"}
    op = request["op"]
    if op not in ACTIONS or not approved(op, request["role"]):
        return {"error": "approval_required"}
    try:
        subprocess.run(["/usr/bin/systemctl", "--user", "--no-block",
                        ACTIONS[op], UNIT], timeout=3, check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return {"error": "outcome_unknown", "retry": False}
    return {"accepted": True, "unit": UNIT, "action": ACTIONS[op]}


def main():
    if len(sys.argv) != 1:
        if len(sys.argv) != 2 or os.geteuid() != 0:
            raise PermissionError
        signal.alarm(6)
        request = json.loads(sys.stdin.buffer.readline(256))
        print(json.dumps(admin(sys.argv[1], request), separators=(",", ":")))
        return
    restrict()
    request = json.loads(sys.stdin.buffer.readline(128))
    if type(request) is not dict:
        raise ValueError
    op = request["op"]
    if op in ACTIONS:
        print(json.dumps(manage(request), separators=(",", ":")))
        return
    if set(request) != {"op"}:
        raise ValueError
    checks = {"system": system, "gateway": gateway, "errors": errors,
              "cron": lambda: cron(op == "cron"), "stats": usage}
    extra = {"network": network, "processes": processes, "plugins": plugins,
             "updates": updates, "packages": packages, "package_plan": package_plan,
             "service": service, "history": history, "providers": providers,
             "delivery": delivery}
    if op in extra:
        checks = extra
    elif op not in ("summary", "cron", "errors", "stats"):
        raise ValueError
    result = {}
    for name, check in checks.items():
        if op in ("summary", name):
            try:
                result[name] = check()
            except Exception:
                result[name] = {"error": "unavailable"}
    encoded = json.dumps(result, separators=(",", ":"), allow_nan=False)
    if len(encoded) > 16000:
        raise ValueError
    print(encoded)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print('{"error":"invalid_or_unavailable"}')
        sys.exit(1)
