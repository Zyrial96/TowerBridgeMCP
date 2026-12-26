"""Role-scoped staging, fixed-command host adapters and networkless document IO."""

import asyncio
import base64
import hashlib
import json
import re
import ntpath
import os
from typing import Any, Literal

import asyncssh
import device_policy
from mcp.types import ToolAnnotations, CallToolResult, ImageContent, TextContent

import transfers
import url_read
from hostfiles import FileError, HostFiles, encoding, parts
from ledger import Ledger
from remote_search import Search
from sessions import Job, Session
from vmcommon import clean

Target = Literal["tower", "hermes", "mac", "windows"]
Area = Literal["host", "staging"]
FileOp = Literal[
    "identity",
    "read_url",
    "stat",
    "list",
    "mkdir",
    "read",
    "write",
    "append",
    "edit",
    "backup",
    "restore",
    "diff",
    "copy",
    "move",
    "trash",
    "read_multiple",
    "start_search",
    "list_searches",
    "get_more_search_results",
    "stop_search",
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private_id(*args):
    return digest(json.dumps(args, sort_keys=True).encode())[:32]


def sanitize(item):
    if isinstance(item, str):
        return clean(item)
    if isinstance(item, list):
        return [sanitize(v) for v in item]
    if isinstance(item, dict):
        return {clean(k): sanitize(v) for k, v in item.items()}
    return item


class Failure(Exception):
    pass


def require(test, code):
    if not test:
        raise Failure(code)


class Adapter:
    def __init__(self, role, target, devices, config, state, pool):
        self.target = target
        self.role = role
        self.key = f"host_{role}_{target}"
        self.config = config
        self.state = state
        self.devices = devices
        self.pool = pool
        self.lock = asyncio.Lock()
        self.session = Session()
        self.job = Job()
        self.search = Search(self)
        folder = state / self.key
        folder.mkdir(mode=0o700, exist_ok=True)
        self.stage = HostFiles(folder)

    async def relative(self, path):
        # Native absolute paths are accepted only below this device's verified root.
        if not path:
            return path
        windows = self.target == "windows"
        if windows:
            path = path.replace(chr(92), "/")
        if path.startswith("/") or windows and ntpath.splitdrive(path)[0]:
            root = (
                (await self.call("identity"))["cwd"].replace(chr(92), "/").rstrip("/")
            )
            candidate, base = (path.lower(), root.lower()) if windows else (path, root)
            require(
                candidate == base or candidate.startswith(base + "/"), "outside_root"
            )
            path = path[len(root) + 1 :]
        if path:
            parts(path)
        return path

    async def call(self, op, path="", **kw):
        path = await self.relative(path)
        key = self.key
        d = self.devices[self.target]
        require((self.config / (key + ".env")).is_file(), "host_not_installed")
        require(not (self.config / (key + ".disabled")).exists(), "disabled")
        try:
            async with asyncio.timeout(12):
                c = self.pool.get(key)
                if c is None or c.is_closed():
                    c = await asyncssh.connect(
                        d["host"],
                        port=d.get("port", 22),
                        username=d["user"],
                        config=None,
                        agent_path=None,
                        known_hosts=device_policy.known_hosts(self.config, d),
                        client_keys=[str(self.config / (key + ".env"))],
                        connect_timeout=4,
                        keepalive_interval=15,
                        keepalive_count_max=2,
                    )
                    self.pool[key] = c
                result = await c.run(
                    "fixed",
                    input=json.dumps(dict(op=op, path=path, **kw)) + "\n",
                    check=True,
                )
                row = json.loads(result.stdout)
                if "error" in row:
                    raise Failure(row["error"])
                return row
        except (asyncssh.PermissionDenied, asyncssh.HostKeyNotVerifiable):
            raise Failure("ssh_trust_or_auth")
        except (asyncssh.Error, OSError, ValueError):
            raise Failure("outcome_unknown")

    async def read(self, area, path):
        if area == "staging":
            return await asyncio.to_thread(self.stage.read_bytes, path)
        info = await self.call("stat", path)
        require("sha256" in info, "not_file")
        require(info["size"] <= 16 << 20, "size_limit")
        data = bytearray()
        while len(data) < info["size"]:
            row = await self.call(
                "get",
                path,
                offset=len(data),
                length=min(info["size"] - len(data), 1 << 20),
            )
            block = base64.b64decode(row["data"], validate=True)
            require(block, "conflict")
            data.extend(block)
        require(digest(data) == info["sha256"], "conflict")
        return bytes(data)

    async def save(self, area, path, data, ref, previous=""):
        if area == "staging":
            return await asyncio.to_thread(self.stage.create_bytes, path, data)
        require(len(data) <= 16 << 20, "size_limit")
        block = 1 << 20
        for pos in range(0, max(1, len(data)), block):
            await self.call(
                "put",
                path,
                id=ref,
                offset=pos,
                data=base64.b64encode(data[pos : pos + block]).decode(),
            )
        try:
            return await self.call(
                "finish",
                path,
                id=ref,
                offset=len(data),
                hash=digest(data),
                previous=previous,
            )
        except Failure as exc:
            if str(exc) in {
                "metadata_unsupported",
                "conflict",
                "exists_or_link_unsupported",
            }:
                await self.call("abort", path, id=ref)
            raise

    async def files(self, area, op, path, opts, ref, before_publish=None):
        if op == "read_url":
            return await asyncio.to_thread(
                url_read.fetch, self.config, self.key, opts["url"]
            )
        if area == "staging":
            if op == "identity":
                return {"location": "server staging only"}
            require("before_publish" not in opts, "invalid")
            if before_publish and op in ("write", "edit", "append", "restore"):
                opts = {**opts, "before_publish": before_publish}
            return await asyncio.to_thread(self.stage.operate, op, path=path, **opts)
        if op in ("identity", "stat", "mkdir"):
            return await self.call(op, path)
        if op == "list":
            offset, length = page(opts)
            depth = opts.get("depth", 1)
            hidden = opts.get("hidden", False)
            require(type(hidden) is bool, "hidden")
            require(type(depth) == int and 1 <= depth <= 12, "depth")
            rows = []
            kinds = []
            pending = [(path, "", depth)]
            while pending and len(rows) < 4096:
                here, prefix, level = pending.pop()
                result = await self.call("list", here, hidden=hidden)
                folders = set(result["directories"])
                for name in sorted(result["names"]):
                    try:
                        parts(name)
                    except FileError:
                        continue
                    rows.append(prefix + name)
                    kinds.append("directory" if name in folders else "file")
                    if level > 1 and name in folders:
                        pending.append(
                            (
                                "/".join(filter(None, [here, name])),
                                prefix + name + "/",
                                level - 1,
                            )
                        )
            end = offset + length
            return {
                "names": sanitize(rows[offset:end]),
                "types": kinds[offset:end],
                "total": len(rows),
                "next_offset": end if end < len(rows) else None,
                "truncated": bool(pending),
                "hidden_protected": True,
                "include_hidden": hidden,
            }
        if op == "read_multiple":
            paths = opts.get("paths")
            require(isinstance(paths, list) and 1 <= len(paths) <= 32, "paths")
            results = []
            for p in paths:
                try:
                    results.append(
                        await self.files(area, "read", p, {"length": 20}, ref)
                    )
                except (Failure, FileError, ValueError, OSError):
                    results.append({"error": "read_failed"})
            return {"files": results}
        if op == "write" and not opts.get("sha256"):
            data = opts["content"].encode()
            if before_publish:
                before_publish(path, digest(data))
            return await self.save(area, path, data, ref)
        if op == "trash":
            return {
                **await self.call("trash", path, id=ref, hash=opts["sha256"]),
                "backup_id": ref,
            }
        if op == "restore":
            return await self.call(
                "restore",
                path,
                id=opts["backup_id"],
                hash=opts["sha256"],
                previous=opts.get("current_sha256", ""),
            )
        if op == "move":
            data = await self.read(area, path)
            require(digest(data) == opts["sha256"], "conflict")
            dest = opts["destination"]
            await self.save(area, dest, data, ref)
            try:
                await self.call("trash", path, id=ref, hash=digest(data))
            except Failure:
                return {"error": "copied_check_source", "retry": False}
            return {"sha256": digest(data), "backup_id": ref}
        if op == "diff":
            from hostfiles import difference

            return difference(
                await self.read(area, opts["destination"]), await self.read(area, path)
            )
        if op == "backup":
            data = await self.read(area, path)
            dest = opts.get("destination", "Backup-" + ref[:16])
            return {**await self.save(area, dest, data, ref), "destination": dest}
        require(op in ("read", "edit", "write", "append", "copy"), "staging_only")
        if op == "read" and "encoding" not in opts:
            offset, length = page(opts, True)
            try:
                row = await self.call("lines", path, offset=offset, length=length)
                row["content"] = clean(row["content"])
                return row
            except Failure as exc:
                if str(exc) not in {"legacy_codec", "line_limit"}:
                    raise
        data = await self.read(area, path)
        if op == "copy":
            return await self.save(area, opts["destination"], data, ref)
        bom, codec = encoding(data)
        if "encoding" in opts:
            require(
                not bom
                and opts["encoding"]
                in ("cp1252", "latin-1", "utf-8", "utf-16-le", "utf-16-be"),
                "encoding",
            )
            codec = opts["encoding"]
        text = data[len(bom) :].decode(codec)
        require(chr(0) not in text, "binary")
        if op == "read":
            offset, length = page(opts, True)
            rows = clean(text).splitlines(True)
            if offset < 0:
                offset = max(0, len(rows) + offset)
            body = "".join(rows[offset : offset + length])
            return {
                "content": body[:65536],
                "truncated": len(body) > 65536 or offset + length < len(rows),
                "sha256": digest(data),
                "lines": len(rows),
            }
        require(opts["sha256"] == digest(data), "conflict")
        require(clean(text) == text, "masked_source")
        replacement = opts["content"]
        if op == "edit":
            old = opts["pattern"]
            require(old and text.count(old) == opts.get("expected", 1) > 0, "count")
            replacement = text.replace(old, replacement)
        if op == "append":
            replacement = text + replacement
        if opts.get("preview"):
            return {"preview": clean(replacement)[:4096], "sha256": digest(data)}
        updated = bom + replacement.encode(codec)
        if before_publish:
            before_publish(path, digest(updated))
        return {
            **await self.save(area, path, updated, ref, digest(data)),
            "backup_id": ref,
        }


def page(opts, negative=False):
    offset, length = opts.get("offset", 0), opts.get("length", 100)
    require(
        type(offset) == type(length) == int
        and 1 <= length <= 1000
        and (negative or offset >= 0),
        "page",
    )
    return offset, length


_PDF_IMAGE = re.compile(
    r"""(?:!\[[^\]\n]*\]\((?P<markdown>[^)\n]+)\)|"""
    r"""<img\b[^>\n]*?\bsrc\s*=\s*(?P<quote>["'])(?P<html>[^"'\n]+)(?P=quote))""",
    re.IGNORECASE,
)


async def pdf_assets(adapter, area, opts):
    """Resolve each reference through the same authenticated file adapter."""
    cache, sources = {}, {}
    image_count = total = 0

    async def inline(text):
        nonlocal image_count, total
        require(isinstance(text, str) and len(text) <= 512000, "markdown_limit")
        result = []
        start = 0
        for match in _PDF_IMAGE.finditer(text):
            image_count += 1
            require(image_count <= 10, "image_limit")
            index = "markdown" if match["markdown"] else "html"
            path = match[index]
            require(len(path) <= 2048 and "://" not in path, "image_path")
            if path not in cache:
                data = await adapter.read(area, path)
                image = await convert({
                    "data": base64.b64encode(data).decode(),
                    "options": {"format": "image", "op": "read"},
                })
                require("error" not in image, "invalid_image")
                cache[path] = "data:image/png;base64," + image["metadata"]["png"]
            total += len(cache[path])
            require(total <= 8 << 20, "image_limit")
            result.extend((text[start:match.start(index)], cache[path]))
            start = match.end(index)
        return "".join(result) + text[start:]

    if "markdown" in opts:
        opts["markdown"] = await inline(opts["markdown"])
    if "operations" in opts:
        steps = opts["operations"]
        require(isinstance(steps, list) and 1 <= len(steps) <= 32, "operations")
        updated = []
        for step in steps:
            require(isinstance(step, dict), "operation")
            step = step.copy()
            if "markdown" in step:
                step["markdown"] = await inline(step["markdown"])
            if "sourcePdfPath" in step:
                key = step["sourcePdfPath"]
                require(isinstance(key, str) and 0 < len(key) <= 2048, "pdf_path")
                if key not in sources:
                    data = await adapter.read(area, key)
                    total += len(data)
                    require(total <= 16 << 20, "asset_limit")
                    sources[key] = base64.b64encode(data).decode()
            updated.append(step)
        opts["operations"] = updated
    if sources:
        opts["pdf_sources"] = sources


async def convert(request):
    async with asyncio.timeout(16):
        reader, writer = await asyncio.open_unix_connection(
            os.environ.get("TOWERBRIDGE_DOCUMENT_SOCKET", "/docs/documents"), limit=32 << 20
        )
        try:
            writer.write(json.dumps(request).encode() + b"\n")
            await writer.drain()
            return json.loads(await reader.readline())
        finally:
            writer.close()


def install(mcp, remote, principal, allowed, devices, config, state, pool):
    adapters = {}
    ledger = Ledger(state)
    copies = transfers.Transfers(ledger.db)
    transfer_lock = asyncio.Lock()
    slots = asyncio.Semaphore(4)
    converter = asyncio.Semaphore(1)

    def get(target, group):
        role = principal.get()
        require(allowed(target) and device_policy.permits(devices[target], role, group), "denied")
        if (role, target) not in adapters:
            adapters[role, target] = Adapter(role, target, devices, config, state, pool)
        return adapters[role, target]

    async def guarded(fn):
        try:
            async with asyncio.timeout(28), slots:
                return await fn()
        except (Failure, FileError) as e:
            return {"error": str(e), "retry": False}
        except (KeyError, ValueError, TypeError, AttributeError):
            return {"error": "invalid_or_unsupported"}
        except (OSError, asyncssh.Error):
            return {"error": "outcome_unknown", "retry": False}

    async def host_files(
        target: Target,
        area: Area,
        op: FileOp,
        path: str = "",
        options: dict[str, Any] | None = None,
        request_id: str = "",
    ) -> dict[str, Any]:
        """Private directory or server staging. Host accepts relative or native paths within its root. Set options.hidden=true for project dotfiles during list/start_search. Read up to 1000 lines; negative offsets count from end. options: content, sha256, pattern, expected, preview, backup_id, paths, offset, length. Search via pattern, search_id. list depth up to 12. URL policy uses options.url. Restore with backup_id and original sha256, plus current_sha256 if replacing. Changes require unique request_id."""

        async def run():
            a = get(target, "files")
            opts = options or {}
            if "search" in op and area == "host":
                return await a.search.request(op, await a.relative(path), **opts)
            mutate = op in (
                "write",
                "append",
                "edit",
                "restore",
                "mkdir",
                "move",
                "copy",
                "trash",
                "backup",
            )
            if mutate:
                require(re.fullmatch("[a-zA-Z0-9_-]{8,64}", request_id), "request_id")
            ref = private_id(a.key, area, path, request_id)
            async with a.lock:
                if mutate:
                    prior = ledger.begin(
                        a.key, request_id, [area, op, path, opts],
                        destination=(area, path),
                    )
                    if prior:
                        return prior
                def expect(destination, sha):
                    ledger.expect(a.key, request_id, area, destination, sha)

                result = await a.files(area, op, path, opts, ref, expect if mutate else None)
                if mutate:
                    ledger.done(a.key, request_id, result)
                return result

        return {
            "target": target,
            "area": area,
            "role": principal.get(),
            **await guarded(run),
        }

    async def binary_transfer(
        source: Target,
        destination: Target,
        path: str,
        destination_path: str,
        request_id: str,
        op: Literal["start", "resume", "status", "cancel"] = "start",
        blocks: int = 4,
        tree: bool = False,
    ) -> dict[str, Any]:
        """Host-to-host. tree=true for a new folder (256 entries). No overwrite. 64 KiB blocks, 1..32 per call. Same parameters and request_id for resume. Check destination stat after unknown outcome."""

        async def run():
            a, b = get(source, "files"), get(destination, "files")
            require(
                a != b
                and re.fullmatch("[a-zA-Z0-9_-]{8,64}", request_id)
                and 1 <= blocks <= 32,
                "invalid",
            )
            async with transfer_lock, b.lock:
                return await copies.run(
                    a,
                    b,
                    await a.relative(path),
                    await b.relative(destination_path),
                    request_id,
                    op,
                    blocks,
                    tree,
                )

        return {"source": source, "destination": destination, **await guarded(run)}

    async def document(
        target: Target,
        area: Area,
        op: Literal["read", "edit", "create"],
        format: Literal["pdf", "docx", "xls", "xlsx", "xlsm", "image"],
        path: str = "",
        destination: str = "",
        options: dict[str, Any] | None = None,
        insert_path: str = "",
    ) -> CallToolResult:
        """Offline conversion to new destination. Excel create options.values (2D) or sheets (name to matrix), edit with sheet, range, expected, values. DOCX edit paragraph, old_string, new_string, expected_replacements. PDF edit operations with zero-based pageIndexes or pageIndex. PDF fields, expected_fields, layout, ocr=true (language deu, eng, deu+eng), render_page=true. Excel formulas=true, calculate=true. DOCX xml=true for literal XML fragments, part for headers and footers. Changes require options.request_id. Query write_status after a disconnect. Excel also accepts Sheet!A1:B2 and content. Word XML line pages via xml=true, offset=1, length. PDF read offset/length counts pages from zero. PDF supports styled blocks, tables, SVG, local images and sourcePdfPath in insert operations. For images use read."""
        images = []

        async def run():
            a = get(target, "documents")
            require(
                op == "read"
                or (destination and path != destination and format != "image"),
                "new_destination",
            )
            async with converter, a.lock:
                data = await a.read(area, path) if op != "create" else b""
                opts = dict(options or {}, op=op, format=format)
                require(not {"insert_pdf", "pdf_sources"}.intersection(opts), "use_insert_path")
                if format == "pdf" and op in ("create", "edit"):
                    await pdf_assets(a, area, opts)
                request = {"data": base64.b64encode(data).decode(), "options": opts}
                if insert_path:
                    request["insert"] = base64.b64encode(
                        await a.read(area, insert_path)
                    ).decode()
                result = await convert(request)
                if "error" in result:
                    return {"error": result["error"]}
                meta = result["metadata"]
                if format == "image":
                    images.append(
                        ImageContent(
                            type="image", mime_type="image/png", data=meta.pop("png")
                        )
                    )
                if format == "pdf":
                    for img in meta.pop("images", []):
                        images.append(
                            ImageContent(
                                type="image", mime_type="image/png", data=img["data"]
                            )
                        )
                row = {"metadata": sanitize(meta)}
                if result["output"]:
                    require(op != "read", "unexpected_output")
                    out = base64.b64decode(result["output"], validate=True)
                    ledger.expect("document-" + a.key, opts["request_id"], area, destination, digest(out))
                    row.update(
                        await a.save(
                            area,
                            destination,
                            out,
                            private_id(a.key, destination, digest(out)),
                        )
                    )
                return row

        async def tracked():
            key = (options or {}).get("request_id")
            if op == "read":
                return await run()
            require(
                isinstance(key, str) and re.fullmatch("[a-zA-Z0-9_-]{8,64}", key),
                "request_id",
            )
            actor = "document-" + get(target, "documents").key
            prior = ledger.begin(
                actor, key, [op, format, area, path, destination, insert_path, options],
                destination=(area, destination),
            )
            if prior:
                return prior
            row = await guarded(run)
            if row.get("error") != "outcome_unknown":
                ledger.done(actor, key, row)
            return dict(row, request_id=key)

        result = {"target": target, "area": area, **await guarded(tracked)}
        return CallToolResult(
            content=[
                TextContent(type="text", text=json.dumps(result, ensure_ascii=False)),
                *images,
            ],
            is_error="error" in result,
            structured_content=result,
        )

    async def host_session(
        target: Target,
        op: Literal[
            "start",
            "send",
            "read",
            "list",
            "stop",
            "processes",
            "process_start",
            "jobs",
            "poll",
            "terminate",
            "force",
            "disconnect",
        ],
        argv: list[str] | None = None,
        env: dict[str, str] | None = None,
        approval_id: str = "",
        shell: Literal["bash", "zsh", "powershell", "cmd"] = "bash",
        directory: str = "",
        text: str = "",
        offset: int = 0,
        length: int = 4096,
    ) -> dict[str, Any]:
        """Real host PTY/ConPTY, separate from terminal. One locally issued approval per session, up to 600s. Exact approved inputs including newline. PTY merged. process_start requires local grant for exact argv, env, directory. poll/terminate/force use approval_id, never PID. processes lists OS processes; disconnect suspends this direct adapter until local reactivation."""

        async def run():
            a = get(target, "terminal")
            if op in ("start", "process_start", "disconnect") and re.fullmatch(
                "[a-f0-9]{32}", approval_id
            ):
                actor = "approved-" + a.key
                prior = ledger.begin(
                    actor, approval_id, [op, directory, shell, argv, env]
                )
                if prior:
                    return {"error": "approval_required", "retry": False}
            if op == "processes":
                return sanitize(await a.call("processes", offset=offset))
            if op == "disconnect":
                async with a.lock:
                    result = await a.call(
                        "disconnect", id=approval_id, hash=target, previous="disconnect"
                    )
                    a.session.close()
                    a.job.close()
                    conn = a.pool.pop(a.key, None)
                    if conn:
                        conn.close()
                    return result
            if op in ("process_start", "poll", "terminate", "force", "jobs"):
                return await a.job.request(
                    a, op, approval_id, directory, argv, env or {}, offset, length
                )
            return await a.session.execute(
                a, op, approval_id, shell, directory, text, offset, length
            )

        result = await guarded(run)
        if (
            op in ("start", "process_start", "disconnect")
            and re.fullmatch("[a-f0-9]{32}", approval_id)
            and "error" not in result
        ):
            ledger.done("approved-" + f"host_{principal.get()}_{target}", approval_id, result)
            result["approval"] = approval_id
        return {"target": target, "role": principal.get(), **result}

    async def write_status(
        target: Target,
        group: Literal["files", "documents", "terminal"],
        request_id: str,
        op: Literal["status", "reconcile"] = "status",
        area: Area = "host",
        path: str = "",
    ) -> dict[str, Any]:
        """Check the original request_id (or terminal approval_id). Never resends a change.
        Reconcile only an uncertain file or document against its recorded destination
        and digest. A missing file, mismatch or unavailable proof keeps it blocked."""
        async def run():
            a = get(target, group)
            require(re.fullmatch("[a-zA-Z0-9_-]{8,64}", request_id), "request_id")
            actor = {"files": "", "documents": "document-", "terminal": "approved-"}[group] + a.key
            async with a.lock:
                row = ledger.status(actor, request_id)
                if op == "status" or not row.get("blocked"):
                    return row
                if not ledger.matches(actor, request_id, area, path):
                    return dict(row, verified=False, error="no_matching_evidence")
                try:
                    current = await a.read(area, path)
                except (Failure, FileError, OSError, asyncssh.Error):
                    return dict(row, verified=False, error="outcome_unknown")
                return ledger.reconcile(actor, request_id, area, path, digest(current))
        return {"target":target, "group":group, **await guarded(run)}

    for tool in (host_files, binary_transfer, document, host_session, write_status):
        hints = ToolAnnotations(
            read_only_hint=False,
            destructive_hint=tool in (host_files, host_session),
            open_world_hint=tool in (host_files, host_session),
        )
        mcp.tool(annotations=hints)(tool)
        remote.tool(annotations=hints)(tool)

    def invalidate(targets):
        for key in list(adapters):
            if key[1] in targets:
                adapter = adapters.pop(key)
                adapter.session.close()
                adapter.job.close()

    return invalidate, ledger.db.close
