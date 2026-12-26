"""VM approval verifier. Issuance is local root only, outside the MCP process."""

import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path

TICKETS = Path("/run/towerbridge-approvals")


def fingerprint(role, tool, args, state):
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    raw = json.dumps([boot, "hermes", role, tool, args, state], sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()


def authorize(role, tool, args, state):
    from vmjobs import STATE

    key = fingerprint(role, tool, args, state)
    target = TICKETS / ("maint-" + key)
    try:
        folder = TICKETS.lstat()
        if (
            not stat.S_ISDIR(folder.st_mode)
            or folder.st_uid != 0
            or folder.st_mode & 0o022
        ):
            raise ValueError("invalid_directory")
        fd = os.open(target, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid
                or info.st_nlink != 1
                or info.st_mode & 0o022
                or not 0 <= time.time() - info.st_mtime < 60
                or stream.read(65) != key.encode()
            ):
                raise ValueError("invalid_ticket")
            (STATE / ("used-" + key)).touch(mode=0o600, exist_ok=False)
        return key, None
    except (PermissionError, FileNotFoundError):
        return None, dict(ok=False, error="approval_required", fingerprint=key)


if __name__ == "__main__":
    import sys, pwd

    if (
        os.getuid() != 0
        or len(sys.argv) != 2
        or not re.fullmatch("[a-f0-9]{64}", sys.argv[1])
    ):
        raise SystemExit(2)
    gid = pwd.getpwnam("hermes").pw_gid
    if not TICKETS.exists():
        TICKETS.mkdir(mode=0o750)
        os.chown(TICKETS, 0, gid)
    info = TICKETS.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid
        or info.st_gid != gid
        or info.st_mode & 0o022
    ):
        raise SystemExit(3)
    key = sys.argv[1]
    with (TICKETS / ("maint-" + key)).open("xb") as f:
        os.fchown(f.fileno(), 0, gid)
        os.fchmod(f.fileno(), 0o640)
        f.write(key.encode())
