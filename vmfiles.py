"""VM-side UTF-8 staging editor. The broker serializes mutations."""

import difflib
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
from contextlib import contextmanager
from pathlib import Path

from vmcommon import HOME, WORK, clean

ROOTS = {"scripts", "maintenance", "hermes-agent"}
MAX_BYTES = 2 * 1024 * 1024
DIR_FLAGS = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
BLOCK = re.compile(
    r"credential|secret|password|token|keyring|keystore|cookie|oauth|"
    r"^(?:auth|id_ed25519|id_rsa|venv|node_modules|__pycache__)(?:$|[._-])",
    re.IGNORECASE,
)
EXT = {
    ".py",
    ".sh",
    ".bash",
    ".md",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".js",
    ".ts",
}


def permitted(name):
    return bool(
        isinstance(name, str)
        and re.fullmatch(r"[\w-][\w .-]{0,127}", name)
        and not BLOCK.search(name)
    )


def parts_for(path, write=False):
    if not isinstance(path, str) or len(path) > 512:
        raise ValueError("path")
    parts = path.split("/")
    if not all(map(permitted, parts)):
        raise ValueError("path")
    if parts[0] not in ROOTS and "/".join(parts[:2]) != "cron/output":
        raise ValueError("scope")
    work = WORK.relative_to(HOME).parts
    if write and (tuple(parts[: len(work)]) != work or len(parts) <= len(work)):
        raise ValueError("staging_only")
    return parts


@contextmanager
def directory(parts):
    # Anchor every lookup in a pinned directory, including HOME itself.
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in (*HOME.parts[1:], *parts):
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def snapshot(fd, name, maximum=MAX_BYTES):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("unsafe_file")
        data = stream.read(maximum + 1)
        if len(data) > maximum or b"\x00" in data:
            raise ValueError("size_or_encoding")
        return data, info


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(fd, name, old):
    data, info = snapshot(fd, name)
    if (
        data != old[0]
        or not os.path.samestat(info, old[1])
        or info.st_ctime_ns != old[1].st_ctime_ns
    ):
        raise ValueError("conflict")


def commit(fd, name, data, old=None, metadata=None, maximum=MAX_BYTES):
    if len(data) > maximum or b"\0" in data:
        raise ValueError("size_or_encoding")
    tmp = ".tb-" + secrets.token_hex(16)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
    file_fd = os.open(tmp, flags, 0o600, dir_fd=fd)
    try:
        with os.fdopen(file_fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            if metadata:
                uid, gid, mode = metadata
                if uid != os.geteuid() or mode & ~0o777:
                    raise ValueError("unsafe_owner_mode")
                os.fchown(stream.fileno(), uid, gid)
                os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if old is not None:
            verify(fd, name, old)
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
            tmp = None
        else:
            # Atomically refuse to overwrite a name created during the request.
            os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os.fsync(fd)
    finally:
        if tmp is not None:
            os.unlink(tmp, dir_fd=fd)


def metadata(info):
    return [info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]


def archive(path, old, ref=None):
    base = WORK.parent.relative_to(HOME).parts
    vault = ".towerbridge-backups"
    with directory(base) as fd:
        try:
            os.mkdir(vault, 0o700, dir_fd=fd)
        except FileExistsError:
            pass
    with directory((*base, vault)) as fd:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("vault")
        maximum = MAX_BYTES + 8192  # allow JSON path and mode header
        if ref is None:
            data, info = old
            header = json.dumps([path, metadata(info)]).encode()
            blob = header + b"\n" + data
            key = digest(blob)
            try:
                commit(fd, key, blob, maximum=maximum)
            except FileExistsError:
                if snapshot(fd, key, maximum)[0] != blob:
                    raise ValueError("corrupt_backup")
            return key
        if not re.fullmatch("[a-f0-9]{64}", ref):
            raise ValueError("backup_id")
        blob = snapshot(fd, ref, maximum)[0]
        if digest(blob) != ref:
            raise ValueError("corrupt_backup")
        header, data = blob.split(b"\n", 1)
        saved, meta = json.loads(header)
        if saved != path:
            raise ValueError("wrong_backup")
        return data, meta


def page(a, text):
    start = int(a.get("offset") or 0)
    limit = min(int(a.get("limit") or 4096), 8192)
    if start < 0 or limit < 1:
        raise ValueError("page")
    stop = start + limit
    return {
        "content": text[start:stop],
        "truncated": stop < len(text),
        "next_offset": stop if stop < len(text) else None,
    }


def difference(before, after):
    left, right = clean(before).splitlines(True), clean(after).splitlines(True)
    if max(len(left), len(right)) > 5000:
        return "diff_too_large"
    return "".join(difflib.unified_diff(left, right, "before", "after", n=2))


def validate(ext, text):
    try:
        if ext == ".py":
            compile(text, "<script>", "exec", dont_inherit=True)
        elif ext == ".json":
            json.loads(text)
        elif ext in {".sh", ".bash"}:
            result = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-n"],
                check=False,
                input=text.encode(),
                env={},
                timeout=3,
                cwd="/",
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return {"valid": result.returncode == 0, "exit_code": result.returncode}
        else:
            raise ValueError("unsupported_type")
    except (SyntaxError, json.JSONDecodeError) as err:
        return {"valid": False, "line": err.lineno, "error_type": type(err).__name__}
    return {"valid": True}


def handle(op, a):
    try:
        return _handle(op, a)
    except FileNotFoundError:
        raise ValueError("not_found") from None
    except FileExistsError:
        raise ValueError("exists") from None
    except (UnicodeError, OSError, subprocess.TimeoutExpired):
        raise ValueError("unsafe_or_unavailable") from None


def _handle(op, a, approved=False):
    path = a.get("path")
    changing = op in {"mkdir", "move", "write", "edit", "append", "restore"}
    parts = parts_for(path, changing and not approved)
    name = parts[-1]
    ext = Path(name).suffix.lower()
    if op == "list":
        with directory(parts) as fd:
            names = []
            with os.scandir(fd) as entries:
                for i, entry in enumerate(entries):
                    if i >= 10000:
                        raise ValueError("directory_too_large")
                    if not permitted(entry.name):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        names.append(entry.name + "/")
                    elif (
                        entry.is_file(follow_symlinks=False)
                        and Path(entry.name).suffix.lower() in EXT
                    ):
                        names.append(entry.name)
            return page(a, clean("\n".join(sorted(names))))
    with directory(parts[:-1]) as fd:
        if op == "mkdir":
            os.mkdir(name, 0o700, dir_fd=fd)
            os.fsync(fd)
            return {"created": True}
        if ext not in EXT:
            raise ValueError("extension")
        try:
            old = snapshot(fd, name)
        except FileNotFoundError:
            if op not in {"write", "restore"} or a.get("sha256"):
                raise
            old = None
        data = old[0] if old else b""
        text = data.decode()
        sha = digest(data)
        meta = metadata(old[1]) if old else None
        if op == "stat":
            return {
                "size": len(data),
                "sha256": sha,
                "mode": oct(meta[2]),
                "uid": meta[0],
                "gid": meta[1],
            }
        if op in {"read", "search"}:
            # Redact complete input before applying even a one-character window.
            visible = clean(text)
            first, last = int(a.get("start_line") or 1), a.get("end_line")
            if first < 1 or (last is not None and last < first):
                raise ValueError("line_range")
            if op == "search" or first != 1 or last:
                lines = visible.splitlines(True)[first - 1 : last]
                if op == "search":
                    pattern = a.get("pattern")
                    if not pattern:
                        raise ValueError("pattern")
                    lines = [
                        f"{i}: {line}"
                        for i, line in enumerate(lines, first)
                        if pattern in line
                    ]
                visible = "".join(lines)
            return dict(sha256=sha, **page(a, visible))
        if op == "validate":
            return dict(sha256=sha, **validate(ext, text))
        if op == "backup":
            return {"sha256": sha, "backup_id": archive(path, old)}
        if op in {"restore", "diff"}:
            if not a.get("backup_id"):
                raise ValueError("backup_id")
            previous, restored_meta = archive(path, old, a["backup_id"])
            if op == "diff":
                return dict(sha256=sha, **page(a, difference(previous.decode(), text)))
        if changing and old and sha != a.get("sha256"):
            raise ValueError("conflict")
        if op in {"move", "copy"}:
            dest = parts_for(a.get("destination"), True)
            if Path(dest[-1]).suffix.lower() not in EXT or clean(text) != text:
                raise ValueError("restricted_copy")
            ref = archive(path, old) if op == "move" else None
            with directory(dest[:-1]) as target:
                verify(fd, name, old)
                commit(target, dest[-1], data, metadata=meta if op == "move" else None)
                if op == "move":
                    verify(fd, name, old)
                    os.unlink(name, dir_fd=fd)
                    os.fsync(fd)
            return {"sha256": sha, "backup_id": ref}
        if op == "restore":
            updated, meta = previous.decode(), restored_meta
        elif op in {"edit", "append", "write"}:
            updated = a.get("content")
            if not isinstance(updated, str):
                raise ValueError("content")
            if op == "edit":
                pattern = a.get("pattern")
                if not pattern or text.count(pattern) != 1:
                    raise ValueError("match_count")
                updated = text.replace(pattern, updated, 1)
            elif op == "append":
                updated = text + updated
        else:
            raise ValueError("operation")
        if approved and (
            not old
            or ext not in (".py", ".sh", ".bash")
            or not validate(ext, updated)["valid"]
        ):
            raise ValueError("syntax_or_scope")
        delta = difference(text, updated)
        ref = archive(path, old) if old else None
        commit(fd, name, updated.encode(), old, meta)
        return {
            "sha256": digest(updated.encode()),
            "backup_id": ref,
            "diff": delta[:2048],
            "truncated": len(delta) > 2048,
        }
