"""Private, single-writer text lab. Fixed cat, counter and console programs."""
import base64
import codecs
import difflib
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import time
from contextlib import contextmanager

MAX_FILE = 1024 * 1024
MAX_LINE = 128 * 1024
MAX_ITEMS = 512
MAX_TOTAL = 32 * MAX_FILE
DIR = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
COUNTER = """import time,sys
for i in range(int(sys.argv[1])):
    print(i)
    time.sleep(.1)
"""


def check(condition, message="invalid"):
    if not condition:
        raise ValueError(message)


def number(value, low=0, high=MAX_FILE):
    check(type(value) is int and low <= value <= high)
    return value


def string(value, maximum=65536):
    check(type(value) is str and len(value.encode()) <= maximum)
    return value


def digest(data):
    return hashlib.sha256(data).hexdigest()


def page(items, req, default=2048, maximum=8192):
    start = number(req.get("offset", 0), high=MAX_TOTAL)
    end = start + number(req.get("limit", default), 1, maximum)
    return items[start:end], min(end, len(items)), end < len(items)


@contextmanager
def budget():
    """Bound regex and diff work, including adversarial repetitive input."""
    def expired(*_):
        raise TimeoutError("budget")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, .4)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def components(name):
    parts = string(name, 240).split("/")
    check(len(parts) <= 8 and all(
        re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,79}", p) for p in parts
    ), "path")
    return parts


class Workspace:
    def __init__(self, path):
        self.root = os.open(path, DIR)
        try:
            fcntl.flock(self.root, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except Exception:
            os.close(self.root)
            raise

    @contextmanager
    def parent(self, name):
        parts = components(name)
        fd = os.dup(self.root)
        try:
            for part in parts[:-1]:
                child = os.open(part, DIR, dir_fd=fd)
                os.close(fd)
                fd = child
            yield fd, parts[-1]
        finally:
            os.close(fd)

    def entries(self):
        size = 0
        files = []
        def walk(fd, prefix):
            nonlocal size
            for name in sorted(os.listdir(fd)):
                rel = prefix + name
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                is_dir = stat.S_ISDIR(st.st_mode)
                check(is_dir or (stat.S_ISREG(st.st_mode) and st.st_nlink == 1), "unsafe")
                size += st.st_size if not is_dir else 0
                check(len(files) < MAX_ITEMS and size <= MAX_TOTAL, "quota")
                if name.startswith(".tmp-"):
                    files.append(None)
                    continue
                components(rel)
                files.append(rel + "/" if is_dir else rel)
                if is_dir:
                    child = os.open(name, DIR, dir_fd=fd)
                    try:
                        walk(child, rel + "/")
                    finally:
                        os.close(child)
        walk(self.root, "")
        return files, size

    def quota(self, amount=0):
        files, total = self.entries()
        check(len(files) < MAX_ITEMS and total + amount <= MAX_TOTAL, "quota")

    def read(self, name):
        with self.parent(name) as (fd, leaf):
            st = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
            check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "unsafe")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(leaf, flags, dir_fd=fd), "rb") as f:
                actual = os.fstat(f.fileno())
                check(os.path.samestat(st, actual) and actual.st_nlink == 1, "unsafe")
                data = f.read(MAX_FILE + 1)
                check(len(data) <= MAX_FILE, "size")
                return data

    def store(self, name, data, replace=False):
        with self.parent(name) as (fd, leaf):
            tmp = ".tmp-" + secrets.token_hex(12)
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
            handle = os.open(tmp, flags, 0o600, dir_fd=fd)
            try:
                with os.fdopen(handle, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                if replace:
                    os.replace(tmp, leaf, src_dir_fd=fd, dst_dir_fd=fd)
                    tmp = None
                else:
                    os.link(tmp, leaf, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            finally:
                if tmp:
                    os.unlink(tmp, dir_fd=fd)
            os.fsync(fd)

    def browse(self, req, name):
        prefix = name + "/" if name else ""
        if name:
            components(name)
        files, _ = self.entries()
        names = [x for x in files if x and x.startswith(prefix)]
        if req["op"] == "list":
            hits = [x for x in names if x != prefix and "/" not in x[len(prefix):].rstrip("/")]
        else:
            needle = string(req["text"], 128)
            check(needle)
            with budget():
                pattern = re.compile(needle if req.get("regex") else re.escape(needle))
                hits = []
                for item in names:
                    if pattern.search(item):
                        hits.append(item)
                    elif not item.endswith("/") and pattern.search(self.read(item).decode()):
                        hits.append(item)
        out, cursor, more = page(hits, req, 16, 48)
        return {"paths": out, "next": cursor, "more": more}

    def run(self, req):
        op, name = req["op"], req.get("path", "")
        if op in ("list", "search"):
            return self.browse(req, name)
        components(name)
        if name.startswith("backup-"):
            check(op in ("read", "info", "copy", "remove"), "reserved")
        if op == "export_text":
            data = self.read(name)
            data.decode("utf-8")
            return dict(encoded=base64.b64encode(data).decode("ascii"),
                        sha256=digest(data), bytes=len(data))
        if op == "import_text":
            data = base64.b64decode(req["encoded"], validate=True)
            check(len(data) <= MAX_FILE, "size")
            data.decode("utf-8")
            check(digest(data) == req["sha256"], "checksum")
            self.quota(len(data))
            self.store(name, data)
            return dict(bytes=len(data), sha256=digest(data))
        if op == "mkdir":
            self.quota()
            with self.parent(name) as (fd, leaf):
                os.mkdir(leaf, mode=0o700, dir_fd=fd)
            return {"path": name}
        try:
            current = self.read(name)
        except FileNotFoundError:
            if op != "write" or "sha256" in req:
                raise
            current = None
        if current is not None:
            sha = digest(current)
            result = {"sha256": sha, "bytes": len(current)}
            if op == "info":
                if not name.startswith("backup-"):
                    backup = "backup-" + digest(name.encode())[:32]
                    try:
                        result["backup_sha256"] = digest(self.read(backup))
                    except FileNotFoundError:
                        pass
                return result
            if op == "read":
                chunk, cursor, more = page(current.decode(), req)
                return dict(result, text=chunk, next=cursor, more=more, untrusted=True)
            if op != "copy" or "sha256" in req:
                check(req.get("sha256") == sha, "conflict")
            if op in ("move", "copy"):
                dest = req["dest"]
                components(dest)
                check(not dest.startswith("backup-"), "reserved")
                self.quota(len(current) if op == "copy" else 0)
                if op == "copy":
                    self.store(dest, current)
                else:
                    with self.parent(name) as (fd, leaf), self.parent(dest) as (to, target):
                        os.link(leaf, target, src_dir_fd=fd, dst_dir_fd=to, follow_symlinks=False)
                        os.unlink(leaf, dir_fd=fd)
                return dict(result, path=dest)
            if op == "remove":
                with self.parent(name) as (fd, leaf):
                    os.unlink(leaf, dir_fd=fd)
                return {"removed": name}
        if op == "restore":
            previous = self.read("backup-" + digest(name.encode())[:32])
            check(req.get("backup_sha256") == digest(previous), "conflict")
            text = previous.decode()
        else:
            check(op in ("write", "edit", "append"), "operation")
            text = string(req["text"])
        before = (current or b"").decode()
        if op == "edit":
            old = string(req["old"])
            check(old and before.count(old) == 1, "ambiguous")
            text = before.replace(old, text, 1)
        elif op == "append":
            text = before + text
        data = text.encode()
        check(len(data) <= MAX_FILE, "size")
        result = {"sha256": digest(data), "bytes": len(data)}
        if req.get("preview"):
            check(len(data) + len(current or b"") <= 131072, "diff_size")
            with budget():
                diff = "".join(difflib.unified_diff(
                    before.splitlines(True), text.splitlines(True), "before", "after"))
            chunk, cursor, more = page(diff, req)
            return dict(result, diff=chunk, next=cursor, more=more, untrusted=True)
        if current == data:
            return dict(result, unchanged=True)
        if current is not None:
            # One rolling backup per path. Every overwrite has a recovery point.
            backup = "backup-" + digest(name.encode())[:32]
            try:
                old_size = len(self.read(backup))
                replace = True
            except FileNotFoundError:
                old_size = 0
                replace = False
            self.quota(max(len(data), len(current)) - old_size)
            self.store(backup, current, replace)
            result["backup"] = backup
        else:
            self.quota(len(data))
        self.store(name, data, current is not None)
        return result


class Task:
    def __init__(self, req):
        self.command = req["command"]
        check(self.command in ("cat", "counter", "console"), "command")
        self.deadline = time.monotonic() + number(req.get("timeout", 30), 1, 120)
        self.finished = self.reason = None
        self.output = ""
        self.received = 0
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        argv = ["/bin/cat"]
        if self.command == "counter":
            count = number(req.get("count", 10), 1, 1000)
            argv = [sys.executable, "-I", "-S", "-u", "-c", COUNTER, str(count)]
        elif self.command == "console":
            script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "console.py")
            argv = [sys.executable, "-I", "-S", "-u", script]
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, cwd="/", env={})
        for pipe in (self.proc.stdout, self.proc.stdin):
            os.set_blocking(pipe.fileno(), False)

    def send(self, req):
        check(self.command in ("cat", "console") and not self.proc.stdin.closed, "closed")
        data = string(req.get("text", ""), 4096).encode()
        check(self.received + len(data) <= MAX_LINE, "size")
        fd = self.proc.stdin.fileno()
        check(len(data) <= os.fpathconf(fd, "PC_PIPE_BUF"), "size")
        if data:
            os.write(fd, data)
            self.received += len(data)
        if req.get("eof"):
            self.proc.stdin.close()

    def update(self, cancel=False):
        if self.finished is not None:
            return
        proc = self.proc
        if proc.poll() is None and (cancel or time.monotonic() >= self.deadline):
            self.reason = "cancelled" if cancel else "timeout"
            proc.kill()
            proc.wait(timeout=1)
        while True:
            try:
                chunk = os.read(proc.stdout.fileno(), 8192)
            except BlockingIOError:
                return
            self.output += self.decoder.decode(chunk, final=not chunk)
            if not chunk:
                proc.wait(timeout=1)
                proc.stdout.close()
                proc.stdin.close()
                self.finished = time.monotonic()
                return

    def status(self, key):
        return {"task": key, "command": self.command, "running": self.finished is None,
                "exit_code": self.proc.returncode, "reason": self.reason}


class Lab:
    def __init__(self, root="/data"):
        self.files = Workspace(root)
        self.tasks = {}

    def maintain(self):
        for key, job in list(self.tasks.items()):
            job.update()
            if job.finished is not None and time.monotonic() - job.finished >= 300:
                del self.tasks[key]

    def close(self):
        for job in self.tasks.values():
            job.update(cancel=True)
        os.close(self.files.root)

    def run(self, req):
        check(isinstance(req, dict))
        op = string(req["op"], 16)
        for flag in ("preview", "eof", "regex"):
            check(type(req.get(flag, False)) is bool)
        if req.get("preview"):
            check(op in ("write", "edit", "append"), "preview_unsupported")
        self.maintain()
        if op == "tasks":
            return {"tasks": [t.status(k) for k, t in self.tasks.items()]}
        if op == "start":
            check(sum(t.finished is None for t in self.tasks.values()) < 4, "busy")
            check(len(self.tasks) < 64, "capacity")
            key = secrets.token_hex(16)
            job = self.tasks[key] = Task(req)
            return job.status(key)
        if op in ("poll", "cancel", "input"):
            key = string(req["task"], 32)
            check(key in self.tasks, "unknown_task")
            job = self.tasks[key]
            if op == "input":
                job.send(req)
            job.update(cancel=op == "cancel")
            result = job.status(key)
            if op == "poll":
                out, cursor, more = page(job.output, req)
                result.update(output=out, next=cursor, more=more, untrusted=True)
            return result
        return self.files.run(req)

    def handle(self, req):
        try:
            return dict(ok=True, **self.run(req))
        except TimeoutError:
            return {"ok": False, "error": "timeout"}
        except OSError as exc:
            return {"ok": False, "error": errno.errorcode.get(exc.errno, "io")}
        except (KeyError, TypeError, UnicodeError, RecursionError, re.error, OverflowError):
            return {"ok": False, "error": "invalid"}
        except ValueError as exc:
            code = str(exc)
            return {"ok": False, "error": code if re.fullmatch("[a-z_]{1,24}", code) else "invalid"}


def serve():
    lab = Lab()
    pending = b""
    try:
        while True:
            lab.maintain()
            if not select.select([0], [], [], .1)[0]:
                continue
            block = os.read(0, 16384)
            if not block:
                break
            pending += block
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                try:
                    check(len(line) <= MAX_LINE)
                    answer = lab.handle(json.loads(line.decode()))
                except (ValueError, RecursionError):
                    answer = {"ok": False, "error": "invalid_json"}
                print(json.dumps(answer, separators=(",", ":")), flush=True)
            if len(pending) > MAX_LINE:
                print('{"ok":false,"error":"size"}', flush=True)
                break
    finally:
        lab.close()


if __name__ == "__main__":
    serve()
