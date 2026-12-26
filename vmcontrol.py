"""Only reviewed configuration changes, no host-specific job execution."""

import json
import re
import subprocess

import vmcron
import vmticket
from vmcommon import HOME


def apply(role, op, a):
    jid = a["job_id"]
    if not re.fullmatch(vmcron.JOB, jid) or jid.startswith("-"):
        raise ValueError("job_id")
    if op in ("pause", "resume", "restore", "update") and not (
        a.get("config") or {}
    ).get("night_patch"):
        return configure(role, op, a)
    raise ValueError("unsupported_job_action")


def configure(role, op, a):
    jid = a["job_id"]
    job = vmcron.handle("hermes_cron", "get", a)
    if job["fire_claim_present"] or vmcron.runs(jid, {})["active_claims"]:
        raise ValueError("busy")
    config = a.get("config") or {}
    preview = vmcron.handle("hermes_cron", op, {**a, "dry_run": True})
    if op == "restore":
        config = json.loads(
            vmcron.read("cron", ".towerbridge", config["backup_id"] + ".json")
        )
        config = {k: config[k] for k in preview["changes"]}
    args = ["cron", op, jid]
    if op in ("restore", "update"):
        if set(config) == {"enabled"}:
            args = ["cron", "resume" if config["enabled"] else "pause", jid]
        else:
            if not config or set(config) - {"name", "schedule"}:
                raise ValueError("single_change_required")
            args = ["cron", "edit", jid]
            if "name" in config:
                args += ["--name=" + config["name"]]
            if "schedule" in config:
                if config["schedule"]["kind"] != "cron":
                    raise ValueError("cron_only")
                args += ["--schedule=" + config["schedule"]["expr"]]
    fingerprint, blocked = vmticket.authorize(role, "hermes_cron", a, job)
    if blocked:
        return blocked
    backup = vmcron.handle("hermes_cron", "backup", a)
    p = subprocess.run(
        [str(HOME.parent / ".local/bin/hermes"), *args], capture_output=True, timeout=25
    )
    return dict(
        ok=p.returncode == 0,
        exit_code=p.returncode,
        approval=fingerprint,
        backup_id=backup["backup_id"],
        job=vmcron.handle("hermes_cron", "get", a),
    )
