"""Fixed SSH endpoint. No client-controlled argv outside the sandbox."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fcntl
import hashlib
import json
import os
import re
import resource
import sqlite3
import time

import vmcron
import vmfiles
import vmjobs
import vmmaint
from vmcommon import HOME, WORK
from vmjobs import STATE

READ = {
    "hermes_exec": {"status", "poll"},
    "hermes_files": set(["list", "stat", "read", "search", "diff", "validate"]),
    "hermes_logs": set(
        [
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
        ]
    ),
    "hermes_process": set(["list", "get", "status", "resources", "wait"]),
    "hermes_cron": set(
        ["list", "get", "status", "history", "runs", "output", "diagnose", "validate"]
    ),
    "hermes_maintenance": set(
        [
            "health",
            "version",
            "check_updates",
            "update_plan",
            "dependencies",
            "validate_config",
            "validate_scripts",
            "disk_usage",
            "database_health",
            "gateway_status",
        ]
    ),
}
CHANGE = {
    "hermes_exec": {"run", "start", "cancel"},
    "hermes_files": set(
        ["write", "edit", "append", "mkdir", "copy", "move", "backup", "restore"]
    ),
    "hermes_logs": set(),
    "hermes_process": {"terminate", "cancel"},
    "hermes_cron": set(
        ["run", "retry", "pause", "resume", "update", "backup", "restore"]
    ),
    "hermes_maintenance": {"backup", "rollback"},
}


def dispatch(role, tool, op, a):
    if tool in ("hermes_exec", "hermes_process"):
        return vmjobs.handle(role, op, a)
    if tool == "hermes_files":
        if op in ("edit", "write", "restore", "append") and a.get(
            "path", ""
        ).startswith("scripts/"):
            import vmticket

            before = vmfiles.handle("stat", a)
            if a.get("sha256") != before["sha256"]:
                raise ValueError("conflict")
            approval, blocked = vmticket.authorize(role, tool, a, before)
            if blocked:
                return blocked
            return dict(vmfiles._handle(op, a, approved=True), approval=approval)
        return vmfiles.handle(op, a)
    if tool == "hermes_maintenance":
        return vmmaint.handle(op, a)
    if (
        tool == "hermes_cron"
        and op in CHANGE[tool] - {"backup"}
        and not a.get("dry_run", True)
    ):
        import vmcontrol

        return vmcontrol.apply(role, op, a)
    return vmcron.handle(tool, op, a)


def execute(req):
    role, tool, a = req["role"], req["tool"], req["args"]
    op = a["op"]
    if (
        role not in ("codex", "chatgpt")
        or tool not in READ
        or op not in READ[tool] | CHANGE[tool]
    ):
        raise ValueError("denied")
    for key in ("job_id", "run_id", "source"):
        if not a.get(key):
            a.pop(key, None)
    rid = a.get("request_id", "")
    mutate = op in CHANGE[tool] and not (
        tool == "hermes_cron" and op != "backup" and a.get("dry_run") is True
    )
    if (rid or mutate) and not re.fullmatch("[a-zA-Z0-9_-]{8,64}", rid):
        raise ValueError("request_id")
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        vmjobs.purge()
        db = sqlite3.connect(STATE / "requests.db", isolation_level=None)
        db.execute(
            "create table if not exists ledger(role text,id text,digest text,result text,created real,primary key(role,id))"
        )
        digest = hashlib.sha256(json.dumps(req, sort_keys=True).encode()).hexdigest()
        row = db.execute(
            "select digest,result from ledger where role=? and id=?", (role, rid)
        ).fetchone()
        lookup = tool == "hermes_exec" and op == "status" and not a.get("task_id")
        if lookup or (row and mutate):
            if not row:
                raise ValueError("unknown_request")
            if not lookup and row[0] != digest:
                raise ValueError("request_conflict")
            if not row[1]:
                for metadata in STATE.glob("*/meta"):
                    meta = json.loads(metadata.read_text())
                    if meta["role"] == role and meta["request_id"] == rid:
                        return vmjobs.status(role, metadata.parent.name, a)
                return dict(ok=False, error="outcome_unknown", retry=False)
            result = json.loads(row[1])
            if lookup and result.get("task_id"):
                return vmjobs.status(role, result["task_id"], a)
            return dict(result, replayed=True)
        if mutate:
            if __import__("shutil").disk_usage(STATE).free < (2 << 30):
                raise ValueError("capacity")
            db.execute(
                "insert into ledger values(?,?,?,null,?)",
                (role, rid, digest, time.time()),
            )
        try:
            result = dispatch(role, tool, op, a)
            result.setdefault("ok", "error" not in result)
        except ValueError as e:
            code = str(e)
            result = dict(
                ok=False,
                error=code
                if re.fullmatch("[a-z_]{2,40}", code)
                else "invalid_or_denied",
            )
        except Exception:
            result = dict(
                ok=False,
                error="outcome_unknown" if mutate else "unavailable",
                retry=False,
            )
        if (
            mutate
            and result.get("error") == "approval_required"
            and result.get("fingerprint")
        ):
            # No side effect has started. The identical, approved request may now proceed.
            db.execute("delete from ledger where role=? and id=?", (role, rid))
            return result
        if mutate:
            saved = {
                k: v
                for k, v in result.items()
                if k
                in (
                    "ok",
                    "error",
                    "task_id",
                    "backup_id",
                    "sha256",
                    "status",
                    "exit_code",
                    "retry",
                    "approval",
                )
            }
            db.execute(
                "update ledger set result=? where role=? and id=?",
                (json.dumps(saved), role, rid),
            )
    if op in ("wait", "run") and result.get("task_id"):
        deadline = time.monotonic() + min(25, max(0, a.get("timeout", 5)) + 1)
        while result["status"] == "running" and time.monotonic() < deadline:
            time.sleep(0.15)
            result = vmjobs.status(role, result["task_id"], a)
    return result


def main():
    os.umask(0o077)
    if os.getuid() != vmjobs.USER.pw_uid or os.geteuid() != os.getuid():
        raise PermissionError
    os.chdir("/")
    os.environ.clear()
    os.environ.update(
        HOME=str(HOME.parent),
        USER="hermes",
        PATH="/usr/bin:/bin",
        LANG="C.UTF-8",
        XDG_RUNTIME_DIR="/run/user/" + str(os.getuid()),
    )
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (15, 16))
    STATE.mkdir(mode=0o700, exist_ok=True)
    WORK.mkdir(mode=0o700, exist_ok=True)
    if any(
        p.resolve() != p or p.stat().st_uid != os.getuid() or p.stat().st_mode & 0o077
        for p in (STATE, WORK)
    ):
        raise PermissionError
    raw = sys.stdin.buffer.readline(98305)
    if len(raw) > 98304:
        raise ValueError
    result = execute(json.loads(raw))
    out = json.dumps(result, ensure_ascii=False)
    if len(out.encode()) > 98304:
        raise ValueError
    print(out)


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        known = {
            "request_conflict",
            "request_id",
            "unknown_request",
            "unknown_task",
            "denied",
            "task_id",
        }
        print(
            json.dumps(
                dict(
                    ok=False,
                    error=str(exc) if str(exc) in known else "invalid_request",
                    retry=False,
                )
            )
        )
    except Exception:
        print('{"ok":false,"error":"invalid_or_unavailable","retry":false}')
