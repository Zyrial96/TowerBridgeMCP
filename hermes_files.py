"""One JSON line per forced SSH command. Confined to the dedicated Hermes workspace."""

import errno
import json
import os
import pwd
import re
import resource
import signal
import stat
import sys
import time
from pathlib import Path

# Python -I excludes the script directory. Both modules are installed read-only.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab import DIR, Workspace, check, digest, page, string, components

ROOT = Path("/home/hermes/.local/share/towerbridge-lab")
LIMIT = 1024 * 1024
MAX_FRAME = 1500000
FIELDS = {
    "info": (),
    "export_text": (),
    "import_text": ("encoded", "sha256"),
    "restore": ("sha256", "backup_sha256"),
    "list": ("offset", "limit"),
    "mkdir": (),
    "search": ("offset", "limit", "text", "regex"),
    "append": ("text", "sha256", "preview", "offset", "limit"),
    "read": ("offset", "limit"),
    "write": ("text", "sha256", "preview", "offset", "limit"),
    "edit": ("old", "text", "sha256", "preview", "offset", "limit"),
    "copy": ("dest", "sha256"),
    "move": ("dest", "sha256"),
    "remove": ("sha256",),
}


def restrict():
    signal.alarm(7)
    resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))
    account = pwd.getpwnam("hermes")
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
    check(
        account.pw_uid > 0 and os.getuid() == os.geteuid() == account.pw_uid, "denied"
    )
    os.environ.clear()
    os.umask(0o077)


def enter(root):
    """Pin each component, refusing symlinks even above the dedicated directory."""
    check(root.is_absolute(), "path")
    fd = os.open("/", DIR)
    try:
        for component in root.parts[1:]:
            child = os.open(component, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        attrs = os.fstat(fd)
        check(
            attrs.st_uid == os.getuid() and stat.S_IMODE(attrs.st_mode) == 0o700,
            "denied",
        )
        os.fchdir(fd)
    finally:
        os.close(fd)


def filename(name):
    components(name)
    check(not name.startswith("backup-"), "reserved")


class TestFiles(Workspace):
    def read(self, name):
        data = super().read(name)
        check(len(data) <= LIMIT, "size")
        data.decode("utf-8")
        return data

    def request(self, req):
        check(isinstance(req, dict))
        op = req["op"]
        check(op in FIELDS and set(req) <= {"op", "path", *FIELDS[op]}, "operation")
        name = req.get("path", "")
        if op in ("list", "search"):
            check(type(req.get("regex", False)) is bool)
            return self.run(req)
        if op in ("info", "read", "copy") and name.startswith("backup-"):
            components(name)
        else:
            filename(name)
        if op == "remove":
            check(re.fullmatch(r"test-[a-zA-Z0-9_.-]{1,75}", name), "test_files_only")
        if op in ("copy", "move"):
            filename(req["dest"])
        if op == "read":
            data = self.read(name)
            text, cursor, more = page(data.decode(), req, 2048, 32768)
            return dict(
                text=text,
                next=cursor,
                more=more,
                bytes=len(data),
                sha256=digest(data),
                untrusted=True,
            )
        if op in ("write", "edit", "append"):
            check(type(req.get("preview", False)) is bool)
            replacement = string(req["text"], LIMIT).encode()
            if op == "append":
                check(len(self.read(name)) + len(replacement) <= LIMIT, "size")
            if op == "edit":
                old = string(req["old"], LIMIT).encode()
                check(
                    len(self.read(name)) - len(old) + len(replacement) <= LIMIT, "size"
                )
        return self.run(req)


def dispatch(req):
    # Workspace takes a nonblocking exclusive flock on the directory. Wait only
    # before dispatch. Once started, never replay a request with uncertain result.
    deadline = time.monotonic() + 2
    while True:
        try:
            files = TestFiles(".")
            break
        except BlockingIOError:
            check(time.monotonic() < deadline, "busy")
            time.sleep(0.025)
    try:
        return dict(ok=True, **files.request(req))
    finally:
        os.close(files.root)


def main():
    try:
        restrict()
        enter(
            ROOT.with_name("towerbridge-cloud") if sys.argv[1:] == ["cloud"] else ROOT
        )
        line = sys.stdin.buffer.readline(MAX_FRAME + 1)
        check(len(line) <= MAX_FRAME and line.endswith(b"\n"), "frame")
        return dispatch(json.loads(line.decode()))
    except TimeoutError:
        return dict(ok=False, error="timeout")
    except OSError as exc:
        return dict(ok=False, error=errno.errorcode.get(exc.errno, "io"))
    except (TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        return dict(ok=False, error="invalid")
    except ValueError as exc:
        code = str(exc)
        return dict(
            ok=False, error=code if re.fullmatch("[a-z_]{1,24}", code) else "invalid"
        )


if __name__ == "__main__":
    print(json.dumps(main(), separators=(",", ":"), ensure_ascii=True))
