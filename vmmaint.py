"""Read-only Hermes checks. Never import or execute the inspected checkout."""

import ast
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import time
from contextlib import closing
from email.parser import BytesHeaderParser
from pathlib import Path

from vmcommon import HOME, clean

REPO = HOME / "hermes-agent"


def _probe():
    spec = importlib.util.spec_from_file_location(
        "tbprobe", "/usr/local/lib/towerbridge/probe.py"
    )
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    return probe


def _read(path, cap=2 << 20):
    """Walk relative names by directory descriptor; never follow links."""
    parts = path.relative_to(HOME).parts
    if not parts or ".." in parts:
        raise ValueError("path")
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    fd = os.open(HOME, flags | os.O_DIRECTORY)
    try:
        for i, part in enumerate(parts):
            nxt = os.open(
                part,
                flags if i == len(parts) - 1 else flags | os.O_DIRECTORY,
                dir_fd=fd,
            )
            os.close(fd)
            fd = nxt
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(cap + 1)
        if len(data) > cap:
            raise ValueError("too_large")
        return data
    finally:
        os.close(fd)


def version():
    result = {"method": "git" if (REPO / ".git").is_dir() else "unknown"}
    try:
        stamp = json.loads(_read(REPO / "install-stamp.json"))
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", str(stamp.get("baseVersion"))):
            result["installed"] = stamp["baseVersion"]
        if re.fullmatch("[0-9a-f]{40,64}", str(stamp.get("commit"))):
            result["commit"] = stamp["commit"][:12]
    except (OSError, ValueError):
        pass
    return result


def updates(probe):
    result = {**version(), "live_fetch": False}
    # Hermes' source-check cache can be newer than the checkout's Git tags.
    for path in sorted((HOME / "source-checks").glob("*.json"))[:32]:
        if not re.fullmatch(r"[a-f0-9]{16}\.json", path.name):
            continue
        try:
            item = json.loads(_read(path))
            ident, status, stamp = item["identity"], item["status"], int(item["ts"])
            if (
                ident["root"] == str(REPO)
                and result.get("commit")
                and ident["head"][:12] == result["commit"]
                and 0 <= time.time() - stamp <= 86400
                and status["supported"] is True
                and not status.get("error")
                and isinstance(status["updateAvailable"], bool)
                and re.fullmatch(r"\d+(?:\.\d+){1,3}", status["sourceVersion"])
            ):
                return dict(
                    result,
                    source="hermes_source_cache",
                    checked_at=stamp,
                    available=status["updateAvailable"],
                    target=status["sourceVersion"],
                    rollback=status.get("rollback") is True,
                )
        except (OSError, KeyError, ValueError, TypeError):
            continue
    return dict(result, available=None, **probe.updates())


def gateway():
    try:
        result = _probe().gateway()
        result["ok"] = (
            result.get("service") == "active" and result.get("state") == "running"
        )
        return result
    except (OSError, ValueError, subprocess.SubprocessError, KeyError):
        return {"ok": False, "error": "gateway_unavailable"}


def disk():
    total, _, free = shutil.disk_usage(HOME)
    return {
        "free_mib": free >> 20,
        "total_mib": total >> 20,
        "warning": free < total / 10,
    }


def config():
    import yaml

    try:
        doc = yaml.safe_load(_read(HOME / "config.yaml"))
        return {"ok": isinstance(doc, dict), "check": "yaml_mapping"}
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        return {
            "ok": False,
            "error": "invalid_yaml",
            "line": mark.line + 1 if mark else None,
        }


def scripts(a):
    path = a.get("path")
    if path:
        import vmfiles

        return vmfiles.handle("validate", a)
    root = HOME / "scripts"
    if root.resolve() != root:
        raise ValueError("path")
    files = sorted(p for p in root.iterdir() if p.suffix in (".py", ".sh", ".bash"))
    offset, limit = (
        max(0, int(a.get("offset") or 0)),
        min(50, max(1, int(a.get("limit") or 20))),
    )
    failures = []
    batch = files[offset : offset + limit]
    for p in batch:
        try:
            src = _read(p)
            if p.suffix == ".py":
                compile(ast.parse(src), "<script>", "exec", dont_inherit=True)
            elif subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-n"],
                check=False,
                input=src,
                env={},
                capture_output=True,
                timeout=1,
            ).returncode:
                raise SyntaxError()
        except (
            ValueError,
            SyntaxError,
            OSError,
            subprocess.SubprocessError,
            RecursionError,
        ) as exc:
            failures.append(
                {"file": clean(p.name), "line": getattr(exc, "lineno", None)}
            )
    end = offset + len(batch)
    return {
        "ok": not failures,
        "checked": len(batch),
        "total": len(files),
        "failed": failures,
        "next_offset": end if end < len(files) else None,
    }


def databases():
    checks = {}
    for name in (
        "state.db",
        "cron/executions.db",
        "cron/deliveries.db",
        "cron/notepad.db",
    ):
        path = HOME / name
        try:
            if path.resolve() != path or not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError("path")
            if any(
                Path(str(path) + suffix).is_symlink()
                for suffix in ("-wal", "-shm", "-journal")
            ):
                raise ValueError("path")
            with closing(
                sqlite3.connect(path.as_uri() + "?mode=ro", timeout=0.2, uri=True)
            ) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                end = time.monotonic() + 0.6
                db.set_progress_handler(
                    lambda end=end: int(time.monotonic() > end), 1000
                )
                if path.stat().st_size > 32 << 20:
                    db.execute("SELECT COUNT(*) FROM sqlite_schema").fetchone()
                    checks[name] = "schema_read_only"
                else:
                    checks[name] = (
                        "quick_check_ok"
                        if db.execute("PRAGMA quick_check(1)").fetchone() == ("ok",)
                        else "failed"
                    )
        except (sqlite3.Error, OSError, ValueError):
            checks[name] = "unavailable"
    return {
        "ok": all(v in ("quick_check_ok", "schema_read_only") for v in checks.values()),
        "checks": checks,
    }


def _site():
    # The repository's venv symlink can point to an obsolete staging release.
    pid = int(
        subprocess.check_output(
            [
                "/usr/bin/systemctl",
                "--user",
                "show",
                "hermes-gateway.service",
                "-p",
                "MainPID",
                "--value",
            ],
            timeout=2,
            stderr=subprocess.DEVNULL,
        )
    )
    pattern = (
        re.escape(str(HOME))
        + r"/installs/[a-f0-9]+/environments/[a-f0-9]+/venv/lib/python(3\.\d+)/site-packages/"
    )
    with open(f"/proc/{pid}/maps") as f:
        match = re.search(pattern, f.read(2 << 20))
    if not match:
        raise ValueError("no_environment")
    site = Path(match.group())
    if site.resolve() != site:
        raise ValueError("path")
    return site, match.group(1)


def python_deps():
    import tomllib

    from packaging.requirements import Requirement
    from packaging.specifiers import SpecifierSet
    from packaging.utils import canonicalize_name

    site, py = _site()
    installed, deps = {}, []
    for path in sorted(site.glob("*.dist-info/METADATA"))[:512]:
        meta = BytesHeaderParser().parsebytes(_read(path))
        installed[canonicalize_name(meta["Name"])] = meta["Version"]
        deps.extend(meta.get_all("Requires-Dist", []))
    conflicts = set()
    for raw in deps:
        req = Requirement(raw)
        if req.marker and not req.marker.evaluate({"python_version": py, "extra": ""}):
            continue
        name = canonicalize_name(req.name)
        if name not in installed or not req.specifier.contains(
            installed[name], prereleases=True
        ):
            conflicts.add(clean(name[:80]))
    project = tomllib.loads(_read(REPO / "pyproject.toml").decode())["project"]
    lock = tomllib.loads(_read(REPO / "uv.lock").decode())
    matched = SpecifierSet(lock["requires-python"]) == SpecifierSet(
        project["requires-python"]
    ) and any(
        pkg["name"] == project["name"] and pkg.get("version") == project["version"]
        for pkg in lock["package"]
    )
    return {
        "ok": bool(installed) and not conflicts and matched,
        "python": py,
        "installed": len(installed),
        "conflicts": sorted(conflicts)[:20],
        "uv_project_version_match": matched,
    }


def node_deps():
    import yaml

    lock = yaml.safe_load(_read(REPO / "pnpm-lock.yaml").split(b"\npackages:\n")[0])
    result = {}
    for sub in (".", "web"):
        manifest = json.loads(_read(REPO / sub / "package.json"))
        importer = lock["importers"][sub]
        mismatch, missing = 0, 0
        for group in ("dependencies", "devDependencies", "optionalDependencies"):
            declared = manifest.get(group, {})
            locked = importer.get(group, {})
            mismatch += len(set(locked) ^ set(declared))
            for name in declared.keys() & locked.keys():
                mismatch += locked[name].get("specifier") != declared[name]
                if (
                    group == "dependencies"
                    and re.fullmatch(r"(?:@[\w-]+/)?[\w.-]+", name)
                    and not name.startswith(".")
                ):
                    dep = REPO / sub / "node_modules" / name
                    missing += not (
                        dep.resolve().is_relative_to(REPO)
                        and (dep / "package.json").is_file()
                    )
        result[sub] = {"specifier_differences": mismatch, "missing_runtime": missing}
    return {"ok": all(not any(row.values()) for row in result.values()), "pnpm": result}


def handle(op, a):
    if op in ("backup", "rollback"):
        import vmfiles

        return vmfiles.handle("backup" if op == "backup" else "restore", a)
    if op == "version":
        return version()
    if op == "gateway_status":
        return gateway()
    if op == "disk_usage":
        return disk()
    if op == "health":
        g = gateway()
        return {"ok": g["ok"], "gateway": g, "disk": disk(), **version()}
    if op == "database_health":
        return databases()
    if op == "validate_config":
        return config()
    if op == "validate_scripts":
        return scripts(a)
    if op == "dependencies":
        import yaml

        result = {}
        for key, check in (("python", python_deps), ("node", node_deps)):
            try:
                result[key] = check()
            except (
                ValueError,
                KeyError,
                TypeError,
                OSError,
                ImportError,
                AttributeError,
                subprocess.SubprocessError,
                yaml.YAMLError,
            ):
                result[key] = {"ok": False, "error": "check_unavailable"}
        return {"ok": all(v["ok"] for v in result.values()), **result}
    if op in ("check_updates", "update_plan"):
        probe = _probe()
        result = updates(probe)
        if op == "update_plan":
            result.update(
                gateway=gateway(),
                disk=disk(),
                cron=probe.cron(False),
                automatic_update=False,
                requires=[
                    "approval",
                    "verified_backup",
                    "snapshot_job_states",
                    "drain_jobs",
                    "update",
                    "check_dependencies",
                    "test_gateway",
                    "rollback_on_failure",
                    "restore_job_states",
                ],
            )
        return result
    raise ValueError("unsupported")
