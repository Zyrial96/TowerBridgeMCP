"""Fixed macOS probes and dedicated, flat Mac/Windows text workspaces."""

import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

CAP = 32768
MAX_FRAME = 196608
MAX_FILES = 128
FILE_PATTERN = re.compile(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,79}")
DISPOSABLE = re.compile(r"test-[a-zA-Z0-9_.-]{1,75}")
RESERVED = re.compile(
    r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9]|authorized_keys2?|known_hosts2?|"
    r"sshd?_config|id_rsa|id_ed25519|id_dsa|id_ecdsa|"
    r"endpoints|credentials|passwd|shadow)(?:\..*)?",
    re.ASCII | re.IGNORECASE,
)
FILE_OPS = {
    "list": ("offset", "limit"),
    "search": ("offset", "limit", "text", "regex"),
    "info": (),
    "read": ("offset", "limit"),
    "write": ("text", "sha256", "preview", "offset", "limit"),
    "append": ("text", "sha256", "preview", "offset", "limit"),
    "edit": ("text", "old", "sha256", "preview", "offset", "limit"),
    "copy": ("dest", "sha256"),
    "move": ("dest", "sha256"),
    "remove": ("sha256",),
    "restore": ("sha256", "backup_sha256"),
}


def check(condition, reason="invalid"):
    if not condition:
        raise ValueError(reason)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def visible(value):
    return (
        isinstance(value, str)
        and bool(FILE_PATTERN.fullmatch(value))
        and not value.endswith(".")
        and not RESERVED.fullmatch(value)
        and value.lower()
        not in (
            "config",
            "environment",
            "rc",
            "desktop.ini",
            "thumbs.db",
            "autorun.inf",
            "ntuser.dat",
        )
        and not value.lower().startswith(("backup-", "ssh_host_"))
        and not value.lower().endswith((".env", ".url", ".lnk", ".scf", ".pif"))
    )


def filename(value):
    check(visible(value), "path")
    return value


def matcher(req):
    needle = req["text"]
    check(isinstance(needle, str) and 0 < len(needle.encode()) <= 128)
    check(type(req.get("regex", False)) is bool)
    if not req.get("regex"):
        return lambda text: needle in text

    # Fixed-width expressions with at most one intervening wildcard. Never
    # feed user quantifiers, grouping, backreferences or alternatives to re.
    parts = needle.split(".*")
    check(
        len(parts) <= 2 and not any(c in part for part in parts for c in "()|*+?{}"),
        "regex",
    )
    try:
        expressions = [re.compile(part) for part in parts]
    except (re.error, OverflowError):
        raise ValueError("regex") from None

    def matches(text):
        for line in text.split("\n"):
            first = expressions[0].search(line)
            if first and (
                len(expressions) == 1 or expressions[1].search(line, first.end())
            ):
                return True
        return False

    return matches


def browse(req, entries, root):
    matches = matcher(req) if req["op"] == "search" else None
    deadline = time.monotonic() + 1.5
    names = []
    for name in sorted(entries):
        if not visible(name):
            continue
        check(time.monotonic() < deadline, "timeout")
        path = root / name
        check_regular(path.lstat())
        if not matches or matches(name) or matches(read(path).decode()):
            names.append(name)
    chunk, pos, more = page(names, req, 32, 64)
    return {"paths": chunk, "next": pos, "more": more, "untrusted": True}


def physical(attrs):
    """No Windows junctions, symbolic links or NTFS cloud placeholders."""
    return not (
        getattr(attrs, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def check_regular(attrs):
    check(
        stat.S_ISREG(attrs.st_mode) and attrs.st_nlink == 1 and physical(attrs),
        "unsafe",
    )
    check(attrs.st_size <= CAP, "size")


def private_root(root):
    check(root.is_absolute(), "unsafe")
    for folder in (*reversed(root.parents), root):
        attrs = folder.lstat()
        check(stat.S_ISDIR(attrs.st_mode) and physical(attrs), "unsafe")
    if os.name == "posix":
        check(
            attrs.st_uid == os.geteuid() and stat.S_IMODE(attrs.st_mode) == 0o700,
            "unsafe",
        )


@contextmanager
def lock(root):
    private_root(root)
    if os.name == "nt":
        import msvcrt

        target = root / ".lock"
        try:
            check_regular(target.lstat())
        except FileNotFoundError:
            pass
        with target.open("a+b") as handle:
            check_regular(os.fstat(handle.fileno()))
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                raise ValueError("busy") from None
            yield
    else:
        import fcntl

        fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_NB | fcntl.LOCK_EX)
            except BlockingIOError:
                raise ValueError("busy") from None
            yield
        finally:
            os.close(fd)


def read(path):
    check_regular(path.lstat())
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        check_regular(os.fstat(stream.fileno()))
        data = stream.read(CAP + 1)
    check(len(data) <= CAP, "size")
    data.decode("utf-8")
    return data


def write(path, data, replace=False):
    """Publish complete bytes. A new file may never replace an existing target."""
    check(len(data) <= CAP, "size")
    with tempfile.NamedTemporaryFile(
        dir=path.parent, delete=False, prefix=".new-"
    ) as stream:
        temp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        if replace:
            os.replace(temp, path)
        else:
            os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def page(items, req, default=2048, maximum=CAP):
    pos, length = req.get("offset", 0), req.get("limit", default)
    check(type(pos) is int and 0 <= pos <= 4 * CAP)
    check(type(length) is int and 0 < length <= maximum)
    end = min(pos + length, len(items))
    return items[pos:end], end, end < len(items)


def backup(path):
    return path.parent / (".previous-" + digest(path.name.encode()))


def files(req, root):
    op = req["op"]
    check(op in FILE_OPS, "unsupported")
    check(set(req) <= {"op", "path", *FILE_OPS[op]}, "invalid")
    check(type(req.get("preview", False)) is bool)
    with lock(root):
        entries = set()
        for item in root.iterdir():
            entries.add(item.name)
            check(len(entries) <= MAX_FILES + 1, "capacity")
        if op in ("list", "search"):
            return browse(req, entries, root)
        path = root / filename(req["path"])
        if op in ("remove", "move"):
            check(DISPOSABLE.fullmatch(path.name), "test_files_only")
        prev = backup(path)
        # Exact spellings only, even when the underlying volume ignores case.
        current = read(path) if path.name in entries else None
        if current is None:
            check(not os.path.lexists(path), "conflict")
        previous = read(prev) if prev.name in entries else None
        if current is None and op not in ("write", "restore", "info"):
            return {"ok": False, "error": "ENOENT"}
        sha = digest(current) if current is not None else None
        result = {"sha256": sha, "bytes": len(current or b"")}
        if previous is not None:
            result["backup_sha256"] = digest(previous)
        if op == "info":
            if current is None:
                return dict(ok=False, error="ENOENT", **result)
            return result
        if op == "read":
            chunk, pos, more = page(current.decode(), req)
            return dict(result, text=chunk, next=pos, more=more, untrusted=True)
        if op != "copy" or "sha256" in req:
            check(req.get("sha256") == sha, "conflict")
        count = len(entries - {".lock"})
        if op in ("copy", "move"):
            dest = root / filename(req["dest"])
            check(not os.path.lexists(dest), "conflict")
            check(count < MAX_FILES, "capacity")
            write(dest, current)
            if op == "move":
                path.unlink()
            return {"path": dest.name, "sha256": sha, "bytes": len(current)}
        if op == "remove":
            check(count < MAX_FILES or previous is not None, "capacity")
            write(prev, current, True)
            path.unlink()
            return {"removed": path.name, "backup_sha256": sha}
        if op == "restore":
            check(
                previous is not None and req.get("backup_sha256") == digest(previous),
                "conflict",
            )
            data = previous
        else:
            text = req["text"]
            check(isinstance(text, str) and len(text.encode()) <= CAP, "size")
            before = (current or b"").decode()
            if op == "append":
                text = before + text
            elif op == "edit":
                old = req["old"]
                check(
                    isinstance(old, str) and old and before.count(old) == 1, "ambiguous"
                )
                text = before.replace(old, text, 1)
            data = text.encode()
            check(len(data) <= CAP, "size")
            if req.get("preview"):
                # Single literal hunk, linear work even for adversarial repeated lines.
                diff = (
                    "--- before\n+++ after\n"
                    + "".join("-" + s + "\n" for s in before.splitlines())
                    + "".join("+" + s + "\n" for s in text.splitlines())
                )
                chunk, pos, more = page(diff, req)
                return {
                    "diff": chunk,
                    "next": pos,
                    "more": more,
                    "sha256": digest(data),
                    "untrusted": True,
                }
        if current == data:
            return dict(result, unchanged=True)
        check(
            count < MAX_FILES or (current is not None and previous is not None),
            "capacity",
        )
        result = {"sha256": digest(data), "bytes": len(data)}
        if current is not None:
            write(prev, current, True)
            result["backup_sha256"] = sha
        write(path, data, current is not None)
        return result


def fixed(*argv):
    return (
        subprocess.check_output(
            argv,
            timeout=3,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
        )
        .decode(errors="replace")
        .strip()
    )


def disk():
    info = shutil.disk_usage("/")
    return {"total_mib": info.total // 1048576, "free_mib": info.free // 1048576}


def diagnostics(req):
    check(sys.platform == "darwin" and set(req) == {"op"}, "unsupported")
    op = req["op"]
    if op == "summary":
        return {
            "os": "macOS",
            "version": fixed("/usr/bin/sw_vers", "-productVersion"),
            "ram_bytes": int(fixed("/usr/sbin/sysctl", "-n", "hw.memsize")),
            "load1": round(os.getloadavg()[0], 2),
            "disk": disk(),
        }
    if op == "disk":
        return disk()
    if op == "processes":
        rows = []
        for line in fixed("/bin/ps", "-axo", "pid=,pcpu=,rss=,comm=").splitlines():
            match = re.fullmatch(r"\s*(\d+)\s+([0-9.]+)\s+(\d+)\s+(.+)", line)
            if match:
                pid, cpu, rss, cmd = match.groups()
                rows.append(
                    {
                        "pid": int(pid),
                        "cpu": float(cpu),
                        "rss_kib": int(rss),
                        "name": Path(cmd).name[:64],
                    }
                )
        return {
            "rows": sorted(rows, key=lambda r: r["rss_kib"], reverse=True)[:20],
            "untrusted": True,
        }
    if op == "network":
        result = {}
        for line in fixed("/sbin/ifconfig", "-a").splitlines():
            match = re.match(r"^([a-z0-9]{1,24}): flags=\d+<([^>]*)>", line)
            if match and len(result) < 48:
                result[match.group(1)] = (
                    "up" if "UP" in match.group(2).split(",") else "down"
                )
        return {"interfaces": result}
    if op == "services":
        names = (
            "com.openssh.sshd",
            "com.apple.mDNSResponder",
            "com.apple.configd",
            "com.apple.timed",
            "com.apple.cups.cupsd",
        )
        result = {}
        for name in names:
            try:
                raw = fixed("/bin/launchctl", "print", "system/" + name)
                state = re.search(r"^\s*state = ([a-z ]{1,32})$", raw, re.MULTILINE)
                result[name] = state.group(1) if state else "loaded"
            except subprocess.CalledProcessError:
                result[name] = "unavailable"
        return {"services": result}
    raise ValueError("unsupported")


def dispatch(mode, req, root):
    try:
        check(isinstance(req, dict) and mode in ("files", "cloud-files", "diagnostics"))
        if mode == "diagnostics":
            data = diagnostics(req)
        else:
            directory = (
                "towerbridge-cloud" if mode == "cloud-files" else "towerbridge-lab"
            )
            data = files(req, root / directory)
        return {"ok": True, **data}
    except (OSError, subprocess.SubprocessError):
        return {"ok": False, "error": "io"}
    except (TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
        return {"ok": False, "error": "invalid"}
    except ValueError as exc:
        value = str(exc)
        return {
            "ok": False,
            "error": value if re.fullmatch("[a-z_]{1,24}", value) else "invalid",
        }


def main():
    if hasattr(signal, "alarm"):
        signal.alarm(9)
    else:
        import threading

        watchdog = threading.Timer(9, os._exit, args=(1,))
        watchdog.daemon = True
        watchdog.start()
    try:
        line = sys.stdin.buffer.readline(MAX_FRAME + 1)
        check(line.endswith(b"\n") and len(line) <= MAX_FRAME)
        (mode,) = sys.argv[1:]
        data = dispatch(mode, json.loads(line.decode()), Path.home() / ".ssh")
    except (ValueError, TypeError, RecursionError):
        data = {"ok": False, "error": "invalid"}
    print(json.dumps(data, separators=(",", ":"), ensure_ascii=True))


if __name__ == "__main__":
    main()
