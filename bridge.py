"""SSH forced-command stdio to loopback MCP. Never replay a request."""

import fcntl
import re
import select
import http.client
import json
import sys
from pathlib import Path

role = sys.argv[1]
# A separate quota keeps one client from filling all process slots.
for slot in range(5):
    handle = open(f"/tmp/{role}-{slot}.lock", "a")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except BlockingIOError:
        handle.close()
else:
    raise SystemExit(75)
token = dict(s.split() for s in Path("/config/tokens.env").read_text().splitlines())[
    role
]
headers = {
    "Authorization": "Bearer " + token,
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}
conn = http.client.HTTPConnection("127.0.0.1", 8764, timeout=40)
while line := sys.stdin.buffer.readline(196609):
    if not line.endswith(b"\n"):
        break
    try:
        req = json.loads(line)
        if not isinstance(req, dict):
            break
        if conn.sock is not None:
            if select.select([conn.sock], [], [], 0)[0]:
                conn.close()
        wire = headers.copy()
        params = req.get("params") or {}
        version = params.get("_meta", {}).get("io.modelcontextprotocol/protocolVersion")
        if version == "2026-07-28":
            wire["MCP-Protocol-Version"] = version
            method = req["method"]
            if not re.fullmatch(r"[a-zA-Z0-9_./-]{1,128}", method):
                break
            wire["MCP-Method"] = method
            if method == "tools/call" and re.fullmatch(
                r"[a-zA-Z0-9_.-]{1,128}", params["name"]
            ):
                wire["MCP-Name"] = params["name"]
        conn.request("POST", "/mcp", line, wire)
        res = conn.getresponse()
        data = res.read()
        if data and "id" in req:
            obj = json.loads(data)
            if req.get("method") == "initialize" and "result" in obj:
                headers["MCP-Protocol-Version"] = obj["result"]["protocolVersion"]
            print(json.dumps(obj, separators=(",", ":")), flush=True)
        elif "id" in req:
            raise ValueError
    except (ValueError, KeyError, OSError, http.client.HTTPException):
        conn.close()
        print(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32603, "message": "Unknown outcome"},
                }
            ),
            flush=True,
        )
        break
