"""Authenticated, role-scoped activity summaries. Never store payloads."""

import hashlib
import json
import sqlite3
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from mcp.types import ToolAnnotations
from starlette.responses import Response

Target = Literal["tower", "hermes", "mac", "windows"]
HOSTS = ("tower", "hermes", "mac", "windows")
KEEP = 30 * 86400
CAP = 4096
HELP = {
    "connection": "Offline oder Transportfehler: list_devices(fresh=true) prüfen. Bei SSH-Vertrauensfehlern Identität unabhängig prüfen. Keine geänderten Schlüssel automatisch annehmen.",
    "approval": "Bei denied oder approval_required Rolle und Ziel prüfen. Freigabe nur lokal für die konkrete Aktion einholen. Ein fehlender Eintrag belegt keine Client-Sperre.",
    "unknown": "Unklarer Ausgang: Änderungen nicht erneut starten. Status über request_id im ursprünglichen Werkzeug und den tatsächlichen Gerätezustand prüfen.",
    "isolation": "terminal läuft im isolierten Labor. workspace ist kein beliebiger Hostpfad. Nur ausdrücklich eingerichtete Ziele und Verzeichnisse verwenden.",
}


def parsed(data):
    try:
        value = json.loads(data)
        return value if isinstance(value, dict) else {}
    except (ValueError, RecursionError):
        return {}


def obj(value):
    return value if isinstance(value, dict) else {}


def ref(value):
    if isinstance(value, str) and 0 < len(value) <= 256:
        return hashlib.sha256(value.encode("utf8", "replace")).hexdigest()[:24]
    return None


def targets(name, args):
    if name.startswith("hermes_") or (
        name == "manage" and args.get("kind") == "gateway"
    ):
        return "hermes", ""
    if name in (
        "docker",
        "inventory",
        "manage",
        "restart_lab",
        "terminal",
    ) or name.startswith("android_tv_"):
        return "tower", ""
    if name in ("activity", "activity_settings", "support_report", "unknown"):
        return "central", ""
    source = args.get(
        "source",
        args.get(
            "target", args.get("device", "tower" if name == "workspace" else "central")
        ),
    )
    dest = ""
    if name in ("transfer_file", "binary_transfer"):
        dest = args.get("destination", "auto" if name == "transfer_file" else "")
    if name == "transfer_file" and dest == "auto":
        dest = "hermes" if source == "tower" else "tower"
    return source if source in HOSTS else "central", dest if dest in HOSTS else ""


# Only known service labels and bounded typed measurements may enter the audit DB.
ERROR_CODES = {
    "denied",
    "approval_required",
    "forbidden",
    "disabled",
    "host_not_installed",
    "unavailable",
    "offline",
    "timeout",
    "ssh_trust_or_auth",
    "outcome_unknown",
    "path",
    "invalid_or_unsupported",
    "conflict",
    "not_found",
    "size_limit",
    "busy",
    "invalid_page",
    "no_evidence",
    "unknown_session",
    "force_not_approved",
    "url_not_authorized",
    "invalid",
    "output_limit",
    "request_id",
    "request_conflict",
    "duplicate",
    "unknown_request",
    "no_matching_evidence",
    "unsupported",
}
DIAGNOSIS = {
    "denied": ("permission", "approval"),
    "disabled": ("permission", "approval"),
    "force_not_approved": ("permission", "approval"),
    "url_not_authorized": ("permission", "approval"),
    "path": ("path_policy", "isolation"),
    "outcome_unknown": ("uncertain", "unknown"),
    "running": ("pending", "unknown"),
    "offline": ("offline", "connection"),
    "host_not_installed": ("configuration", "connection"),
    "unavailable": ("unavailable", "connection"),
    "ssh_trust_or_auth": ("trust_or_authentication", "connection"),
    "timeout": ("timeout", "connection"),
    "tool_error": ("tool_error", None),
    "rpc_error": ("protocol_or_validation", None),
    "returned": ("response_received", None),
}


def projection(body):
    view = {}
    exit_code = body.get("exit_code")
    if type(exit_code) is int and -(2**31) <= exit_code <= 2**32-1:
        view["exit_code"] = exit_code
    for key in ("ok", "truncated", "retry", "done", "delivery", "complete", "verified", "blocked", "can_reconcile"):
        if type(body.get(key)) is bool:
            view[key] = body[key]
    for key in (
        "size",
        "total",
        "offset",
        "next_offset",
        "pid",
        "bytes",
        "page_size",
        "max_page_size",
        "retention_days",
        "count",
        "seconds",
        "duration_ms",
    ):
        if type(body.get(key)) is int and 0 <= body[key] < 2**53:
            view[key] = body[key]
    for key, labels in {
        "os": ("windows", "linux", "darwin"),
        "type": ("file", "directory"),
        "status": (
            "running",
            "exited",
            "completed",
            "complete",
            "outcome_unknown",
            "failed",
            "cancelled",
            "resume_required",
            "disconnected",
            "done",
            "stopped",
        ),
        "error": ERROR_CODES,
    }.items():
        value = body.get(key)
        if isinstance(value, str) and value in labels:
            view[key] = value
    for key in ("names", "items", "rows", "results", "sessions", "jobs", "matches"):
        if isinstance(body.get(key), list):
            view[key + "_count"] = len(body[key])
    return view


def since_seconds(value):
    if isinstance(value, str):
        stamp = datetime.fromisoformat(value)
        if not stamp.tzinfo:
            raise ValueError
        value = int(stamp.timestamp())
    if not 0 <= value < 2**63:
        raise ValueError
    return value


def summary(data):
    result = obj(data.get("result"))
    body = obj(result.get("structuredContent"))
    code = body.get("error")
    if code in ("denied", "approval_required", "forbidden"):
        status = "denied"
    elif "error" in data or (result.get("isError") and not code):
        status = "rpc_error"
    elif code in (
        "unavailable",
        "offline",
        "timeout",
        "ssh_trust_or_auth",
        "outcome_unknown",
    ):
        status = code
    elif code or body.get("ok") is False:
        status = "tool_error"
    elif "result" in data:
        status = "returned"
    else:
        status = "outcome_unknown"
    exit_code = body.get("exit_code")
    return (
        status,
        exit_code if type(exit_code) is int and -65536 < exit_code < 65536 else None,
        ref(body.get("task_id") or body.get("task")),
        ref(body.get("backup_id") or body.get("backup")),
        ref(body.get("approval")),
        json.dumps(projection(body), separators=(",", ":")) if body else None,
    )


def install(mcp, remote, principal, allowed, state: Path):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = state / "activity.sqlite"
    if path.is_symlink():
        raise ValueError("invalid_activity_store")
    path.touch(mode=0o600, exist_ok=True)
    path.chmod(0o600)
    db = sqlite3.connect(path, timeout=0.25)
    db.row_factory = sqlite3.Row
    db.executescript("""
    PRAGMA trusted_schema=OFF;
    PRAGMA foreign_keys=ON;
    PRAGMA secure_delete=ON;
    CREATE TABLE IF NOT EXISTS calls(
        seq INTEGER PRIMARY KEY AUTOINCREMENT, call_id TEXT UNIQUE, role TEXT, started INTEGER,
        channel TEXT, tool TEXT, operation TEXT, target TEXT, destination TEXT, request_ref TEXT,
        status TEXT DEFAULT 'running', duration_ms INTEGER, exit_code INTEGER, task_ref TEXT, backup_ref TEXT);
    CREATE INDEX IF NOT EXISTS calls_started ON calls(started);
    CREATE INDEX IF NOT EXISTS calls_role ON calls(role,seq);
    CREATE TABLE IF NOT EXISTS settings(role TEXT PRIMARY KEY, page_size INTEGER CHECK(page_size BETWEEN 1 AND 50));
    CREATE TABLE IF NOT EXISTS cases(case_id TEXT PRIMARY KEY, call_id TEXT UNIQUE REFERENCES calls(call_id) ON DELETE CASCADE,
                                      article_id TEXT, outcome TEXT, updated INTEGER);
    UPDATE calls SET status='outcome_unknown' WHERE status='running';
    """)

    columns = {row["name"] for row in db.execute("PRAGMA table_info(calls)")}
    with db:
        for column in ("area", "approval_ref", "path_ref", "result_view"):
            if column not in columns:
                db.execute(f"ALTER TABLE calls ADD COLUMN {column} TEXT")

    def prune():
        db.execute("DELETE FROM calls WHERE started < ?", (int(time.time()) - KEEP,))

    with db:
        prune()

    async def activity(
        op: Literal[
            "identity",
            "config",
            "usage",
            "recent",
            "remote",
            "result",
            "review",
            "search_help",
            "article",
            "cases",
        ],
        target: Target | None = None,
        call_id: str = "",
        cursor: int = 0,
        limit: int | None = None,
        query: str = "",
        article_id: str = "",
        tool_name: str = "",
        since: int | str | None = None,
        client_signal: Literal[
            "unspecified", "blocked", "timeout", "disconnected"
        ] = "unspecified",
    ) -> dict[str, Any]:
        """Your own role: identity, config, usage, recent calls, remote (/chatgpt), result/review by call_id, local cases, search_help or article. Filter history with tool_name and since (Unix seconds or ISO 8601 with zone). Cursor is exclusive. Result includes safe fields only. Review accepts client_signal as unverified context and never repeats a call."""
        role = principal.get()
        hosts = [h for h in HOSTS if allowed(h)]
        if target is not None and target not in hosts:
            return {"error": "denied"}
        page = db.execute(
            "SELECT page_size FROM settings WHERE role=?", (role,)
        ).fetchone()
        default = page[0] if page else 15
        if op == "identity":
            return {"role": role, "identity_scope": "shared_role", "devices": hosts}
        if op == "config":
            return {
                "role": role,
                "page_size": default,
                "max_page_size": 50,
                "max_calls": CAP,
                "retention_days": 30,
                "raw_results": False,
            }
        if op == "article":
            return (
                {"article_id": article_id, "text": HELP[article_id]}
                if article_id in HELP
                else {"error": "not_found"}
            )
        if op == "search_help":
            return {
                "articles": [
                    {"article_id": k, "text": v}
                    for k, v in HELP.items()
                    if query.casefold() in (k + " " + v).casefold()
                ]
            }
        limit = default if limit is None else limit
        if not 1 <= limit <= 50 or not 0 <= cursor < 2**63:
            return {"error": "invalid_page"}
        where = "role=? AND started>=?"
        params = [role, int(time.time()) - KEEP]
        for host in HOSTS:
            if host not in hosts:
                where += " AND target!=? AND destination!=?"
                params.extend((host, host))
        if target:
            where += " AND (target=? OR destination=?)"
            params.extend((target, target))
        if tool_name:
            if (
                len(tool_name) > 100
                or not tool_name.isascii()
                or not tool_name.isidentifier()
            ):
                return {"error": "invalid_tool_name"}
            where += " AND tool=?"
            params.append(tool_name)
        if since is not None:
            try:
                params.append(since_seconds(since))
            except (ValueError, OverflowError, OSError):
                return {"error": "invalid_since"}
            where += " AND started>=?"
        if op == "remote":
            where += " AND channel='chatgpt'"
        if op == "usage":
            rows = db.execute(
                "SELECT status,count(*) AS calls,coalesce(sum(duration_ms),0) AS duration_ms FROM calls WHERE "
                + where
                + " GROUP BY status",
                params,
            )
            return {"groups": [dict(r) for r in rows], "scope": "retained"}
        if op in ("result", "review"):
            row = db.execute(
                "SELECT * FROM calls WHERE " + where + " AND call_id=?",
                params + [call_id],
            ).fetchone()
            if not row:
                response = {"error": "no_evidence", "client_block": "unknown"}
                if op == "review":
                    response.update(
                        server_evidence=False,
                        reported_by_client=client_signal,
                        next_step="check_scope_and_retention_before_retry",
                        article_id="unknown",
                    )
                return response
            result = dict(row)
            stored = result.pop("result_view")
            result["result"] = parsed(stored) if stored else None
            result["raw_result"] = False
            if op == "review":
                code = (result["result"] or {}).get("error")
                category, article = DIAGNOSIS.get(code, DIAGNOSIS[row["status"]])
                result.update(
                    article_id=article,
                    diagnosis=category,
                    server_evidence=True,
                    reported_by_client=client_signal,
                    client_block="unknown",
                )
            return result
        if cursor:
            where += " AND seq<?"
            params.append(cursor)
        join = " JOIN cases USING(call_id)" if op == "cases" else ""
        rows = [
            {k: v for k, v in dict(r).items() if k != "result_view"}
            for r in db.execute(
                "SELECT * FROM calls"
                + join
                + " WHERE "
                + where
                + " ORDER BY seq DESC LIMIT ?",
                params + [limit + 1],
            )
        ]
        return {
            "items": rows[:limit],
            "next_cursor": rows[limit - 1]["seq"] if len(rows) > limit else None,
        }

    async def activity_settings(page_size: int) -> dict[str, Any]:
        """Set only your own role's default activity page size (1–50)."""
        if not 1 <= page_size <= 50:
            return {"error": "invalid_page"}
        with db:
            db.execute(
                "INSERT OR REPLACE INTO settings VALUES(?,?)",
                (principal.get(), page_size),
            )
        return {"page_size": page_size}

    async def support_report(
        call_id: str,
        article_id: str,
        outcome: Literal["opened", "resolved", "unresolved"],
        case_id: str = "",
    ) -> dict[str, Any]:
        """Local only. Open one case per call_id or update it with matching case_id and article_id. Never sends anything."""
        if article_id not in HELP or outcome not in (
            "opened",
            "resolved",
            "unresolved",
        ):
            return {"error": "invalid"}
        if "error" in await activity("result", call_id=call_id):
            return {"error": "no_evidence"}
        with db:
            if case_id:
                updated = db.execute(
                    "UPDATE cases SET outcome=?,updated=? WHERE case_id=? AND call_id=? AND article_id=?",
                    (outcome, int(time.time()), case_id, call_id, article_id),
                )
                if not updated.rowcount:
                    return {"error": "no_evidence"}
            else:
                case_id = uuid.uuid4().hex
                if not db.execute(
                    "INSERT OR IGNORE INTO cases VALUES(?,?,?,?,?)",
                    (case_id, call_id, article_id, outcome, int(time.time())),
                ).rowcount:
                    return {"error": "case_exists"}
        return {"case_id": case_id, "outcome": outcome, "delivery": False}

    for server in (mcp, remote):
        for fn in (activity, activity_settings, support_report):
            server.tool(
                annotations=ToolAnnotations(
                    read_only_hint=fn is activity,
                    destructive_hint=False,
                    open_world_hint=False,
                )
            )(fn)

    def wrap(app):
        catalog = None

        async def middleware(scope, receive, send):
            nonlocal catalog
            if scope["type"] != "http" or scope["method"] != "POST":
                return await app(scope, receive, send)
            external = scope["path"] == "/chatgpt"
            role = principal.get()
            if role in ("unknown", "", None):
                return await Response(status_code=401)(scope, receive, send)
            if catalog is None:
                catalog = {
                    t.name: t.input_schema
                    for t in await (remote if external else mcp).list_tools()
                }
            # Bound and replay the original request once, retaining ASGI disconnects.
            raw = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                raw.extend(message.get("body", b""))
                if len(raw) > 196608:
                    return await Response(status_code=413)(scope, receive, send)
                if not message.get("more_body"):
                    break
            pending = True

            async def replay():
                nonlocal pending
                if pending:
                    pending = False
                    return {
                        "type": "http.request",
                        "body": bytes(raw),
                        "more_body": False,
                    }
                return await receive()

            req = parsed(raw)
            if req.get("method") != "tools/call":
                return await app(scope, replay, send)
            params = obj(req.get("params"))
            args = obj(params.get("arguments"))
            name = params.get("name")
            if not isinstance(name, str) or name not in catalog:
                name = "unknown"
            props = catalog.get(name, {}).get("properties", {})
            op = next(
                (
                    args[k]
                    for k in ("op", "action", "kind", "outcome")
                    if isinstance(args.get(k), str)
                    and args[k] in props.get(k, {}).get("enum", [])
                ),
                None,
            )
            target, dest = targets(name, args)
            area = None
            if name in ("host_files", "document") and args.get("area") in (
                "host",
                "staging",
            ):
                area = args["area"]
            elif name in ("terminal", "restart_lab"):
                area = "offline_lab"
            elif name in ("workspace", "transfer_file"):
                area = "workspace"
            call = uuid.uuid4().hex
            started = time.monotonic()
            try:
                with db:
                    prune()
                    db.execute(
                        "DELETE FROM calls WHERE role=? AND seq<=(SELECT seq FROM calls WHERE role=? ORDER BY seq DESC LIMIT 1 OFFSET ?)",
                        (role, role, CAP - 1),
                    )
                    db.execute(
                        "INSERT INTO calls(call_id,role,started,channel,tool,operation,target,destination,request_ref,area,path_ref,approval_ref) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            call,
                            role,
                            int(time.time()),
                            "chatgpt" if external else "local",
                            name,
                            op,
                            target,
                            dest,
                            ref(args.get("request_id") or obj(args.get("options")).get("request_id")),
                            area,
                            ref(args.get("path")),
                            ref(args.get("approval_id")),
                        ),
                    )
            except sqlite3.Error:
                return await Response(status_code=503)(scope, replay, send)
            head = None
            outcome = summary({})

            async def capture(message):
                nonlocal head, outcome
                if message["type"] == "http.response.start":
                    head = dict(message)
                    return
                if head is not None:
                    body = message.get("body", b"")
                    if not message.get("more_body") and len(body) <= 1048576:
                        data = parsed(body)
                        outcome = summary(data)
                        if isinstance(data.get("result"), dict):
                            result = data["result"]
                            result["_meta"] = {
                                **obj(result.get("_meta")),
                                "towerbridge/call_id": call,
                            }
                            body = json.dumps(
                                data, ensure_ascii=True, separators=(",", ":")
                            ).encode()
                            message = {**message, "body": body}
                            head["headers"] = [
                                (k, v)
                                for k, v in head.get("headers", [])
                                if k.lower() != b"content-length"
                            ] + [(b"content-length", str(len(body)).encode())]
                    await send(head)
                    head = None
                await send(message)

            try:
                return await app(scope, replay, capture)
            finally:
                with db:
                    db.execute(
                        "UPDATE calls SET status=?,exit_code=?,task_ref=?,backup_ref=?,approval_ref=coalesce(approval_ref,?),result_view=?,duration_ms=? WHERE call_id=?",
                        (*outcome, int(1000 * (time.monotonic() - started)), call),
                    )

        return middleware

    wrap.close = db.close
    return wrap
