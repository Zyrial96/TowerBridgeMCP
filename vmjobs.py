"""One private systemd cgroup per job. Metadata never enters the namespace."""

import sys
import json
import pwd
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vmcommon import HOME, WORK, clean

STATE = HOME.parent / ".local/state/towerbridge-maint"
USER = pwd.getpwnam("hermes")


def unit(task):
    return "tbm-" + task + ".service"


def system(*args):
    return subprocess.run(
        [args[0], "--user", *args[1:]],
        capture_output=True,
        text=True,
        timeout=6,
        check=True,
    ).stdout


def save(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    tmp.replace(path)


def launch(role, a, request_id):
    timeout = a.get("timeout", 30)
    cmd = a["command"]
    cwd = a.get("cwd", ".")
    if (
        not cmd
        or len(cmd) > 16384
        or not 1 <= timeout <= 600
        or not re.fullmatch(r"[\w./-]{1,200}", cwd)
        or ".." in cwd
        or cwd.startswith("/")
    ):
        raise ValueError("parameters")
    if sum(1 for _ in STATE.glob("*/meta")) >= 100:
        raise ValueError("capacity")
    if (
        len(
            system(
                "systemctl",
                "list-units",
                "--no-legend",
                "--state=running,activating",
                "tbm-*.service",
            ).splitlines()
        )
        >= 3
    ):
        raise ValueError("busy")
    task = uuid.uuid4().hex
    d = STATE / task
    d.mkdir(mode=0o700)
    save(
        d / "meta",
        dict(role=role, request_id=request_id, created=time.time(), timeout=timeout),
    )
    (d / "input").write_text(cmd + "\n")
    system(
        "systemd-run",
        "--quiet",
        "--collect",
        "--unit=" + unit(task),
        "-p",
        "TasksMax=32",
        "-p",
        "MemoryMax=256M",
        "-p",
        "MemorySwapMax=0",
        "-p",
        "CPUQuota=75%",
        "-p",
        "LimitFSIZE=1048576",
        "-p",
        "KillMode=control-group",
        "-p",
        "TimeoutStopSec=2",
        "-p",
        f"RuntimeMaxSec={timeout + 8}",
        "-p",
        "NoNewPrivileges=yes",
        "/usr/bin/python3",
        "-IB",
        str(Path(__file__).resolve()),
        task,
        cwd,
    )
    return task


def worker(task, cwd):
    d = STATE / task
    start = time.monotonic()
    meta = json.loads((d / "meta").read_text())
    # No host /proc, /etc, /run, system bus, credentials, writable bind or network.
    home = str(HOME.parent)
    args = [
        "/usr/bin/bwrap",
        "--unshare-user",
        "--unshare-all",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--uid",
        str(USER.pw_uid),
        "--gid",
        str(USER.pw_gid),
        "--cap-drop",
        "ALL",
        "--setenv",
        "HOME",
        home,
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--tmpfs",
        "/tmp",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]
    for name in ("bin", "lib", "lib64"):
        args += [
            "--ro-bind",
            "/usr/" + name,
            "/usr/" + name,
            "--symlink",
            "usr/" + name,
            "/" + name,
        ]
    # Match the running gateway interpreter without exposing its entire environment.
    # Only import vetted library directories from the active site-packages.
    try:
        from vmmaint import _site

        site, version = _site()
        runtime = (site.parents[2] / "bin/python").resolve(strict=True).parents[1]
        if runtime.parent != HOME / "tools" or not runtime.name.startswith(
            "python-" + version + "."
        ):
            raise ValueError("unrecognized_runtime")
        args += [
            "--ro-bind",
            str(runtime),
            "/opt/runtime",
            "--setenv",
            "PATH",
            "/opt/runtime/bin:/usr/bin:/bin",
            "--setenv",
            "PYTHONPATH",
            "/opt/packages",
        ]
        for package in (
            "yaml",
            "requests",
            "urllib3",
            "charset_normalizer",
            "idna",
            "certifi",
            "packaging",
            "dateutil",
            "pydantic",
            "pydantic_core",
            "typing_extensions.py",
            "annotated_types",
            "typing_inspection",
        ):
            path = site / package
            if path.exists() and path.resolve() == path:
                args += ["--ro-bind", str(path), "/opt/packages/" + package]
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    args += [
        "--ro-bind",
        str(WORK),
        home,
        "--chdir",
        home + "/" + cwd,
        "/bin/bash",
        "--noprofile",
        "--norc",
        "-s",
    ]
    result = {"exit_code": None, "status": "failed"}
    try:
        with (
            (d / "input").open() as inp,
            (d / "stdout").open("wb") as out,
            (d / "stderr").open("wb") as err,
        ):
            p = subprocess.Popen(
                args, stdin=inp, stdout=out, stderr=err, start_new_session=True
            )
            (d / "input").unlink()
            save(d / "pid", p.pid)
            try:
                code = p.wait(timeout=meta["timeout"])
                result.update(
                    exit_code=code, status="finished" if code == 0 else "failed"
                )
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                result.update(exit_code=124, status="timeout")
    finally:
        save(
            d / "result",
            dict(result, duration_ms=int(1000 * (time.monotonic() - start))),
        )


def status(role, task, a):
    if not re.fullmatch("[a-f0-9]{32}", task):
        raise ValueError("task_id")
    d = STATE / task
    if not (d / "meta").exists():
        raise ValueError("unknown_task")
    meta = json.loads((d / "meta").read_text())
    if meta["role"] != role:
        raise ValueError("denied")
    row = dict(
        task_id=task,
        user="hermes",
        host="hermes",
        status="running",
        duration_ms=int(1000 * (time.time() - meta["created"])),
        exit_code=None,
    )
    if (d / "result").exists():
        row.update(json.loads((d / "result").read_text()))
    else:
        props = system(
            "systemctl",
            "show",
            unit(task),
            "-p",
            "ActiveState,CPUUsageNSec,MemoryCurrent,TasksCurrent",
        )
        data = dict(s.split("=", 1) for s in props.splitlines())
        if data["ActiveState"] not in ("active", "activating", "deactivating"):
            row["status"] = "interrupted"
        else:
            row.update(
                resources=data, overdue=row["duration_ms"] > 1000 * meta["timeout"]
            )
            if data.get("CPUUsageNSec", "").isdigit():
                row["cpu_percent_avg"] = round(
                    int(data["CPUUsageNSec"]) / max(row["duration_ms"], 1) / 10000, 2
                )
            if data.get("MemoryCurrent", "").isdigit():
                row["rss_cgroup_bytes"] = int(data["MemoryCurrent"])
            if (d / "pid").exists():
                pid = int((d / "pid").read_text())
                try:
                    if unit(task) in Path(f"/proc/{pid}/cgroup").read_text():
                        row.update(pid=pid, name="bwrap")
                except FileNotFoundError:
                    pass
    if a is not None:
        off, limit = a.get("offset", 0), min(8192, a.get("limit", 4096))
        if off < 0 or limit < 1:
            raise ValueError("page")
        more = False
        for key in ("stdout", "stderr"):
            path = d / key
            value = clean(path.read_text(errors="replace")) if path.exists() else ""
            row[key] = value[off : off + limit]
            more |= len(value) > off + limit
        row.update(truncated=more, next_offset=off + limit if more else None)
    row["ok"] = row["status"] in ("running", "finished")
    return row


def handle(role, op, a):
    task = a.get("task_id", "")
    if op == "list":
        rows = []
        for path in STATE.glob("*/meta"):
            if json.loads(path.read_text())["role"] == role:
                rows.append(status(role, path.parent.name, None))
        offset = a.get("offset", 0)
        return dict(tasks=rows[offset : offset + min(50, a.get("limit", 20))])
    if op in ("start", "run"):
        task = launch(role, a, a["request_id"])
    row = status(role, task, a)
    if op in ("terminate", "cancel") and row["status"] == "running":
        system("systemctl", "stop", unit(task))
        d = STATE / task
        if not (d / "result").exists():
            save(
                d / "result",
                dict(
                    status="cancelled", exit_code=None, duration_ms=row["duration_ms"]
                ),
            )
        row = status(role, task, a)
        row["ok"] = row["status"] == "cancelled"
    return row


def purge():
    for path in STATE.glob("*/meta"):
        if time.time() - path.stat().st_mtime > 86400 and re.fullmatch(
            "[0-9a-f]{32}", path.parent.name
        ):
            shutil.rmtree(path.parent)


if __name__ == "__main__":
    import sys

    worker(*sys.argv[1:])
