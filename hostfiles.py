"""Private, non-executable POSIX data roots. One instance per principal and target."""

import codecs
import ctypes
import difflib
import errno
import fnmatch
import hashlib
import io
import json
import os
import re
import secrets
import stat
import sys
import threading
import time
import unicodedata
from collections import deque
from contextlib import contextmanager
from pathlib import Path

if os.name == "posix":
    import fcntl

    from vmcommon import clean

MAX_BYTES = 8 * 1024 * 1024
MAX_STREAM = 128 * 1024 * 1024
MAX_LINE = 4096
MAX_REPLY = 32768
VAULT = ".tb-history"
PROTECTED = re.compile(
    r"password|credential|secret|cookie|token|keychain|keyring|keystore|auth|"
    r"^\.(?:tb|disabled|permit|partial|backup|undo)(?:$|[-._])|(?:^|[._-])(?:env|pem|key|p12|pfx|ssh|gnupg|git|aws|netrc|npmrc|docker|"
    r"id_rsa|id_ed25519|bashrc|profile|zshrc|zshenv|kube|config|plist|service|launchagents)(?:$|[._-])"
)


class FileError(Exception):
    pass


def require(ok, code="invalid_arguments"):
    if not ok:
        raise FileError(code)


def number(n, low, high):
    require(type(n) is int and low <= n <= high)
    return n


def parts(path):
    require(isinstance(path, str) and 0 < len(path) <= 1024, "path")
    names = path.split("/")
    require(len(names) <= 24, "path")
    for name in names:
        key = unicodedata.normalize("NFKC", name).casefold()
        require(
            key.strip(" .")
            and key == key.strip()
            and not any(c in key for c in "/\\:")
            and name.isprintable()
            and len(name.encode()) <= 255
            and not PROTECTED.search(key)
            and clean(name) == name,
            "path",
        )
    return names


def metadata_safe(fd):
    # Reject extended permissions we cannot reproduce on replacement.
    if sys.platform == "darwin":
        lib = ctypes.CDLL(None, use_errno=True)
        lib.acl_get_fd_np.restype = ctypes.c_void_p
        acl = lib.acl_get_fd_np(fd, 256)  # ACL_TYPE_EXTENDED
        if acl:
            lib.acl_free(ctypes.c_void_p(acl))
            raise FileError("unsupported_acl")
        require(ctypes.get_errno() == errno.ENOENT, "unsupported_acl")
        buf = ctypes.create_string_buffer(4096)
        count = lib.flistxattr(fd, buf, len(buf), 0)
        require(
            count >= 0
            and set(buf.raw[:count].split(b"\0")) <= {b"", b"com.apple.provenance"},
            "unsupported_xattr",
        )
    else:
        require(hasattr(os, "listxattr") and not os.listxattr(fd), "unsupported_xattr")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stamp(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size


def encoding(data):
    for bom, codec in (
        (codecs.BOM_UTF8, "utf-8"),
        (codecs.BOM_UTF16_LE, "utf-16-le"),
        (codecs.BOM_UTF16_BE, "utf-16-be"),
    ):
        if data.startswith(bom):
            return bom, codec
    return b"", "utf-8"


def decode(data):
    bom, codec = encoding(data)
    text = data[len(bom) :].decode(codec)
    require("\0" not in text, "binary")
    return text


def lines(stream, deadline=None):
    bom, codec = encoding(stream.read(4))
    stream.seek(len(bom))
    private = False
    with io.TextIOWrapper(stream, encoding=codec, newline="") as reader:
        while True:
            if deadline is not None:
                require(time.monotonic() < deadline, "timeout")
            line = reader.readline(MAX_LINE + 1)
            if not line:
                break
            require(len(line) <= MAX_LINE, "line_limit")
            require("\0" not in line, "binary")
            if "-----BEGIN " in line and "PRIVATE KEY-----" in line:
                private = True
            if private:
                yield "[MASKED]\n"
                if "-----END " in line and "PRIVATE KEY-----" in line:
                    private = False
            else:
                yield clean(line)


def difference(before, after):
    require(max(len(before), len(after)) <= 512 * 1024, "diff_limit")
    a, b = decode(before).splitlines(True), decode(after).splitlines(True)
    require(
        max(len(a), len(b)) <= 3000 and all(len(s) <= MAX_LINE for s in a + b),
        "diff_limit",
    )
    diff = "".join(
        difflib.unified_diff(
            clean("".join(a)).splitlines(True),
            clean("".join(b)).splitlines(True),
            "before",
            "after",
        )
    )
    return {"content": diff[:MAX_REPLY], "truncated": len(diff) > MAX_REPLY}


def info_dict(path, info):
    return {
        "path": path,
        "type": "directory" if stat.S_ISDIR(info.st_mode) else "file",
        "size": info.st_size,
        "mode": oct(stat.S_IMODE(info.st_mode)),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mtime_ns": info.st_mtime_ns,
        "ctime_ns": info.st_ctime_ns,
    }


class HostFiles:
    def __init__(self, root: Path):
        require(os.name == "posix" and os.geteuid() != 0, "account")
        require(
            root.anchor == "/" and len(root.parts) > 1 and ".." not in root.parts,
            "root",
        )
        self.root = root
        self.searches = {}
        self.lock = threading.RLock()
        with self.directory([]) as fd:
            self.identity = stamp(os.fstat(fd))[:2]

    def check(self, info, directory=False):
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o7000, "owner")
        if directory:
            require(
                stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077, "directory"
            )
        else:
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1
                and not info.st_mode & 0o133,
                "unsafe_file",
            )
        if hasattr(self, "identity"):
            require(info.st_dev == self.identity[0], "mount")

    @contextmanager
    def directory(self, names):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open("/", flags)
        try:
            for index, name in enumerate((*self.root.parts[1:], *names), start=1):
                child = os.open(name, flags, dir_fd=fd)
                os.close(fd)
                fd = child
                if index >= len(self.root.parts) - 1:
                    info = os.fstat(fd)
                    self.check(info, True)
                    metadata_safe(fd)
                    if index == len(self.root.parts) - 1 and hasattr(self, "identity"):
                        require(stamp(info)[:2] == self.identity, "root_changed")
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def opened(self, fd, name, cap=MAX_STREAM):
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        self.check(before)
        with os.fdopen(
            os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb"
        ) as stream:
            info = os.fstat(stream.fileno())
            self.check(info)
            require(stamp(info) == stamp(before), "conflict")
            require(info.st_size <= cap, "size_limit")
            metadata_safe(stream.fileno())
            yield stream, info
            require(
                stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stamp(info),
                "conflict",
            )

    def snapshot(self, fd, name, cap=MAX_BYTES):
        with self.opened(fd, name, cap) as (stream, info):
            data = stream.read(cap + 1)
            require(len(data) <= cap, "size_limit")
            return data, info

    def read_bytes(self, path):
        *dirs, name = parts(path)
        with self.directory(dirs) as fd:
            return self.snapshot(fd, name)[0]

    def create_bytes(self, path, data):
        *dirs, name = parts(path)
        require(isinstance(data, bytes) and len(data) <= MAX_BYTES, "size_limit")
        with self.directory([]) as root, self.directory(dirs) as fd:
            fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.publish(fd, name, data)
        return {"sha256": digest(data), "size": len(data)}

    def publish(self, fd, name, data, old=None, mode=0o600, gid=None):
        tmp = ".tb-" + secrets.token_hex(16)
        descriptor = os.open(
            tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd
        )
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                if gid is not None and os.fstat(descriptor).st_gid != gid:
                    os.fchown(descriptor, -1, gid)
                os.fchmod(descriptor, mode)
                metadata_safe(descriptor)
                os.fsync(descriptor)
            if old:
                require(
                    stamp(os.stat(name, dir_fd=fd, follow_symlinks=False))
                    == stamp(old),
                    "conflict",
                )
                os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
                tmp = None
            else:
                os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            if tmp:
                os.unlink(tmp, dir_fd=fd)
        os.fsync(fd)

    def archive(self, root, path, data, info):
        try:
            os.mkdir(VAULT, 0o700, dir_fd=root)
        except FileExistsError:
            pass
        blob = (
            json.dumps([path, stat.S_IMODE(info.st_mode), info.st_gid]).encode()
            + b"\n"
            + data
        )
        ref = digest(blob)
        with self.directory([VAULT]) as vault:
            try:
                os.stat(ref, dir_fd=vault, follow_symlinks=False)
            except FileNotFoundError:
                total = len(blob)
                with os.scandir(vault) as items:
                    for index, item in enumerate(items):
                        total += item.stat(follow_symlinks=False).st_size
                        require(
                            index < 1023 and total <= 256 * 1024 * 1024, "backup_limit"
                        )
            try:
                self.publish(vault, ref, blob)
            except FileExistsError:
                pass
            require(self.snapshot(vault, ref, MAX_BYTES + 16384)[0] == blob, "backup")
        return ref

    def recover(self, path, ref):
        require(isinstance(ref, str) and re.fullmatch("[a-f0-9]{64}", ref), "backup_id")
        with self.directory([VAULT]) as vault:
            blob, _ = self.snapshot(vault, ref, MAX_BYTES + 16384)
        require(digest(blob) == ref, "corrupt_backup")
        header, data = blob.split(b"\n", 1)
        saved, mode, gid = json.loads(header)
        require(
            saved == path and len(data) <= MAX_BYTES and mode & ~0o644 == 0,
            "wrong_backup",
        )
        return data, mode, gid

    def mutate(
        self,
        op,
        fd,
        name,
        path,
        *,
        sha256=None,
        content="",
        pattern=None,
        expected=1,
        backup_id=None,
        destination=None,
        preview=False,
        before_publish=None,
    ):
        require(type(preview) is bool and isinstance(content, str))
        with self.directory([]) as root:
            fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                old, info = self.snapshot(fd, name)
            except FileNotFoundError:
                require(op in ("write", "restore") and sha256 is None, "conflict")
                old, info = b"", None
            if info and op not in ("backup", "diff", "copy"):
                require(sha256 == digest(old), "conflict")
            mode, gid = (
                (stat.S_IMODE(info.st_mode), info.st_gid) if info else (0o600, None)
            )
            if op == "backup":
                require(not preview)
                return {
                    "backup_id": self.archive(root, path, old, info),
                    "sha256": digest(old),
                }
            if op == "diff":
                before = (
                    self.read_bytes(destination)
                    if destination
                    else self.recover(path, backup_id)[0]
                )
                return difference(before, old)
            if op in ("copy", "move", "trash"):
                require(not preview)
                ref = self.archive(root, path, old, info) if op != "copy" else None
                if op != "trash":
                    *dirs, other = parts(destination)
                    with self.directory(dirs) as dest:
                        try:
                            self.publish(dest, other, old, mode=mode, gid=gid)
                            require(
                                self.snapshot(dest, other)[0] == old,
                                "destination_mismatch",
                            )
                        except FileExistsError:
                            raise
                        except (FileError, OSError):
                            return {
                                "error": "verify_outcome",
                                "backup_id": ref,
                                "source_preserved": True,
                            }
                if op != "copy":
                    try:
                        require(
                            stamp(os.stat(name, dir_fd=fd, follow_symlinks=False))
                            == stamp(info),
                            "conflict",
                        )
                        os.unlink(name, dir_fd=fd)
                        os.fsync(fd)
                    except (OSError, FileError):
                        return {
                            "error": "verify_source",
                            "backup_id": ref,
                            "destination_created": op == "move",
                        }
                return {"backup_id": ref, "sha256": digest(old)}
            if op == "restore":
                data, mode, gid = self.recover(path, backup_id)
            else:
                bom, codec = encoding(old)
                text = decode(old)
                if old:
                    # Do not let an edit remove masking markers or expose a match oracle.
                    require(
                        all(
                            len(line) <= MAX_LINE and clean(line) == line
                            for line in io.StringIO(text, newline="")
                        ),
                        "protected_content",
                    )
                if "\r\n" in text and "\n" not in text.replace("\r\n", ""):
                    content = content.replace("\r\n", "\n").replace("\n", "\r\n")
                if op == "edit":
                    require(pattern and isinstance(pattern, str))
                    require(
                        text.count(pattern) == number(expected, 1, 10000), "match_count"
                    )
                    require(
                        len(text) + expected * (len(content) - len(pattern))
                        <= MAX_BYTES,
                        "size_limit",
                    )
                    content = text.replace(pattern, content)
                elif op == "append":
                    content = text + content
                data = bom + content.encode(codec)
                require("\x00" not in content, "binary")
            require(len(data) <= MAX_BYTES, "size_limit")
            if preview:
                return {"preview": True, "sha256": digest(old), **difference(old, data)}
            if before_publish:
                before_publish(path, digest(data))
            ref = self.archive(root, path, old, info) if info else None
            try:
                self.publish(fd, name, data, info, mode, gid)
            except OSError as exc:
                if isinstance(exc, FileExistsError):
                    raise
                return {"error": "verify_outcome", "backup_id": ref}
            return {"sha256": digest(data), "size": len(data), "backup_id": ref}

    def read(self, fd, name, *, offset=0, length=100):
        number(offset, -1000, MAX_STREAM)
        number(length, 1, 500)
        with self.opened(fd, name) as (stream, info):
            bom, codec = encoding(stream.peek(4)[:4])
            h = hashlib.sha256()
            count = 0
            for block in iter(lambda: stream.read(65536), b""):
                count += len(block)
                require(count <= MAX_STREAM, "size_limit")
                h.update(block)
            stream.seek(0)
            iterator = lines(stream, time.monotonic() + 5)
            if offset < 0:
                tail = deque(enumerate(iterator), maxlen=-offset)
                source = iter(tail)
            else:
                source = enumerate(iterator)
            result = []
            size = 0
            cursor = None
            for index, line in source:
                if index < offset:
                    continue
                size += len(line.encode())
                if size > MAX_REPLY or len(result) >= length:
                    cursor = index
                    break
                result.append(line)
            return {
                "content": "".join(result),
                "sha256": h.hexdigest(),
                "encoding": codec,
                "bom": bool(bom),
                "next_offset": cursor,
                "truncated": cursor is not None,
                "size": info.st_size,
            }

    def walk(self, path, hidden, depth, deadline, state):
        require(type(hidden) is bool)
        number(depth, 1, 16)
        stack = [([] if path in ("", ".") else parts(path), depth)]
        scanned = 0
        while stack:
            dirs, level = stack.pop()
            with self.directory(dirs) as fd, os.scandir(fd) as entries:
                for entry in entries:
                    scanned += 1
                    if time.monotonic() > deadline or scanned > 50000:
                        raise FileError("scan_limit")
                    if entry.name.startswith(".") and not hidden:
                        continue
                    child = "/".join([*dirs, entry.name])
                    try:
                        names = parts(child)
                        info = entry.stat(follow_symlinks=False)
                        isdir = stat.S_ISDIR(info.st_mode)
                        self.check(info, isdir)
                        if isdir and level > 1:
                            stack.append((names, level - 1))
                        yield child, info
                    except (FileError, OSError):
                        state["skipped"] += 1

    def listing(self, path, *, offset=0, length=100, hidden=False, depth=1):
        number(offset, 0, 50000)
        number(length, 1, 200)
        result = {"entries": [], "skipped": 0, "truncated": False, "next_offset": None}
        try:
            for index, (child, info) in enumerate(
                self.walk(path, hidden, depth, time.monotonic() + 3, result)
            ):
                if index < offset:
                    continue
                if len(result["entries"]) == length:
                    result.update(next_offset=index, truncated=True)
                    break
                result["entries"].append(info_dict(child, info))
        except FileError as exc:
            if str(exc) != "scan_limit":
                raise
            result.update(error="scan_limit", truncated=True)
        return result

    def scan(self, state, path, match, mode, hidden, depth, glob, context):
        for child, info in self.walk(path, hidden, depth, state["deadline"], state):
            yield None
            if not (
                fnmatch.fnmatchcase(child, glob)
                or fnmatch.fnmatchcase(child.split("/")[-1], glob)
            ):
                continue
            if mode == "name":
                if match(child.split("/")[-1]):
                    yield {"path": child}
            elif stat.S_ISREG(info.st_mode):
                *dirs, name = parts(child)
                try:
                    with (
                        self.directory(dirs) as fd,
                        self.opened(fd, name) as (stream, _),
                    ):
                        window = deque(maxlen=context * 2 + 1)
                        for i, line in enumerate(lines(stream, state["deadline"]), 1):
                            if i % 64 == 0:
                                yield None
                            window.append((i, line))
                            if i > context:
                                hit = matched(window, len(window) - context - 1, match)
                                if hit:
                                    yield {"path": child, **hit}
                        for index in range(max(0, len(window) - context), len(window)):
                            hit = matched(window, index, match)
                            if hit:
                                yield {"path": child, **hit}
                except TimeoutError:
                    raise
                except FileError as exc:
                    if str(exc) == "timeout":
                        raise
                    state["skipped"] += 1
                except (UnicodeError, OSError):
                    state["skipped"] += 1

    def searches_op(
        self,
        op,
        path,
        *,
        search_id=None,
        pattern=None,
        regex=False,
        case_sensitive=True,
        mode="content",
        glob="*",
        depth=8,
        context=0,
        hidden=False,
        max_results=1000,
        timeout=30,
        length=20,
    ):
        number(length, 1, 100)
        now = time.monotonic()
        with self.lock:
            for key, entry in list(self.searches.items()):
                if entry["expires"] <= now and not entry["busy"]:
                    self.searches.pop(key)["iterator"].close()
            if op == "list_searches":
                return {
                    "searches": [
                        {
                            "search_id": key,
                            "matches": s["count"],
                            "busy": s["busy"],
                            "expires_in": max(0, int(s["expires"] - now)),
                        }
                        for key, s in self.searches.items()
                    ]
                }
            if op in ("search", "start_search"):
                require(len(self.searches) < 4, "search_limit")
                require(
                    isinstance(pattern, str)
                    and 0 < len(pattern) <= 256
                    and mode in ("name", "content")
                )
                require(isinstance(glob, str) and 0 < len(glob) <= 256)
                require(
                    all(type(arg) is bool for arg in (hidden, case_sensitive, regex))
                )
                number(context, 0, 3)
                number(depth, 1, 16)
                number(timeout, 1, 120)
                number(max_results, 1, 10000)
                match = matcher(pattern, regex, case_sensitive)
                search_id = secrets.token_hex(16)
                state = {
                    "deadline": now + timeout,
                    "expires": now + 180,
                    "count": 0,
                    "max": max_results,
                    "skipped": 0,
                    "busy": False,
                    "stopped": False,
                }
                state["iterator"] = self.scan(
                    state, path, match, mode, hidden, depth, glob, context
                )
                self.searches[search_id] = state
            else:
                require(
                    isinstance(search_id, str) and search_id in self.searches,
                    "unknown_search",
                )
                state = self.searches[search_id]
            if op == "stop_search":
                state["stopped"] = True
                if not state["busy"]:
                    self.searches.pop(search_id)["iterator"].close()
                return {
                    "search_id": search_id,
                    "status": "stopped",
                    "matches": state["count"],
                }
            require(not state["busy"], "busy")
            state["busy"] = True
        hits = []
        status = "running"
        size = 0
        try:
            while (
                len(hits) < length
                and size < MAX_REPLY
                and time.monotonic() - now < 0.25
            ):
                if state["stopped"]:
                    status = "stopped"
                    break
                if time.monotonic() >= state["deadline"]:
                    status = "timeout"
                    break
                hit = next(state["iterator"])
                if hit:
                    hits.append(hit)
                    size += len(json.dumps(hit, ensure_ascii=False).encode())
                    state["count"] += 1
                    if state["count"] == state["max"]:
                        status = "limit"
                        break
        except StopIteration:
            status = "done"
        except TimeoutError:
            status = "timeout"
        except FileError as exc:
            status = str(exc)
        except OSError:
            status = "io"
        finally:
            with self.lock:
                state["busy"] = False
                if state["stopped"]:
                    status = "stopped"
                if status != "running":
                    self.searches.pop(search_id)["iterator"].close()
        return {
            "search_id": search_id,
            "status": status,
            "results": hits,
            "matches": state["count"],
            "skipped": state["skipped"],
            "truncated": status != "done" or state["skipped"] > 0,
            "next_offset": state["count"] if status == "running" else None,
        }

    def operate(self, op, **kwargs):
        try:
            path = kwargs.pop("path", "")
            if op == "list":
                return self.listing(path, **kwargs)
            if op == "read_multiple":
                paths = kwargs.pop("paths")
                require(isinstance(paths, list) and 1 <= len(paths) <= 8)
                return {
                    "files": [
                        {"index": i, **self.operate("read", path=p, **kwargs)}
                        for i, p in enumerate(paths)
                    ]
                }
            if op in (
                "search",
                "start_search",
                "list_searches",
                "get_more_search_results",
                "stop_search",
            ):
                return self.searches_op(op, path, **kwargs)
            *dirs, name = parts(path)
            with self.directory(dirs) as fd:
                if op == "mkdir":
                    require(not kwargs)
                    os.mkdir(name, 0o700, dir_fd=fd)
                    return {"path": path}
                if op == "read":
                    return self.read(fd, name, **kwargs)
                if op == "stat":
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        self.check(info, True)
                        return info_dict(path, info)
                    with self.opened(fd, name) as (stream, info):
                        h = hashlib.sha256()
                        size = 0
                        for block in iter(lambda: stream.read(65536), b""):
                            size += len(block)
                            require(size <= MAX_STREAM, "size_limit")
                            h.update(block)
                        return {**info_dict(path, info), "sha256": h.hexdigest()}
                if op in (
                    "write",
                    "edit",
                    "append",
                    "backup",
                    "restore",
                    "diff",
                    "copy",
                    "move",
                    "trash",
                ):
                    if op in ("write", "edit", "append"):
                        require(
                            "content" in kwargs
                            and isinstance(kwargs["content"], str)
                            and len(kwargs["content"]) <= MAX_BYTES
                        )
                    return self.mutate(op, fd, name, path, **kwargs)
                return {"error": "unsupported"}
        except FileError as exc:
            return {"error": str(exc)}
        except FileNotFoundError:
            return {"error": "missing"}
        except FileExistsError:
            return {"error": "conflict"}
        except BlockingIOError:
            return {"error": "busy"}
        except PermissionError:
            return {"error": "permission"}
        except UnicodeError:
            return {"error": "encoding"}
        except OSError:
            return {"error": "io"}
        except (KeyError, ValueError, TypeError):
            return {"error": "invalid_arguments"}


def matched(window, index, match):
    n, line = window[index]
    if match(line):
        return {
            "line": n,
            "content": line,
            "before": [
                text
                for _, text in list(window)[max(0, index - window.maxlen // 2) : index]
            ],
            "after": [text for _, text in list(window)[index + 1 :]],
        }


def matcher(pattern, use_regex, case_sensitive):
    if use_regex:
        try:
            import regex
        except ImportError:
            raise FileError("regex_unavailable") from None
        # Timeout applies to matching only. Keep compile-time expansion bounded too.
        require("{" not in pattern and "(?" not in pattern, "unsupported_regex")
        try:
            compiled = regex.compile(pattern, 0 if case_sensitive else regex.I)
        except (regex.error, RecursionError, OverflowError):
            raise FileError("invalid_regex") from None
        return lambda text: compiled.search(text, timeout=0.01)
    if case_sensitive:
        return lambda text: pattern in text
    folded = pattern.casefold()
    return lambda text: folded in text.casefold()
