"""Start the real ASGI stack on ephemeral loopback with synthetic config only."""

import json, os, secrets, socket, subprocess, sys, tempfile, time, urllib.request, urllib.error
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "state").mkdir()
    config = root / "config"
    config.mkdir()
    roles = ["codex", "observer", "hermes", "chatgpt"]
    tokens = {role: secrets.token_hex(32) for role in roles}
    (config / "tokens.env").write_text("".join(f"{r} {t}\n" for r, t in tokens.items()))
    (config / "devices.json").write_text(
        json.dumps({"hermes": dict(host="127.0.0.1", user="probe", roles=roles, ops=[], os="Ubuntu")})
    )
    (config / "maintenance.json").write_bytes(
        Path("maintenance.example.json").read_bytes()
    )
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    src = (
        Path("server.py")
        .read_text()
        .replace('"/config"', repr(str(config)))
        .replace('"/state"', repr(str(root / "state")))
        .replace("port=8764", f"port={port}")
    )
    server = subprocess.Popen([sys.executable, "-c", src])

    def request(role, method, params=None, bad=False):
        external = role == "chatgpt"
        route = "/chatgpt" if external else "/mcp"
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-TowerBridge" if external else "Authorization": "Bearer "
            + ("wrong" if bad else tokens[role]),
        }
        data = json.dumps(
            dict(jsonrpc="2.0", id=1, method=method, params=params or {})
        ).encode()
        q = urllib.request.Request(
            "http://127.0.0.1:" + str(port) + route, data=data, headers=headers
        )
        try:
            with urllib.request.urlopen(q, timeout=4) as res:
                return json.load(res)["result"]
        except urllib.error.HTTPError as e:
            return e.code

    try:
        for i in range(60):
            try:
                assert request("codex", "tools/list", bad=True) == 401
                break
            except OSError:
                time.sleep(0.1)
        for role in roles:
            listing = request(role, "tools/list")["tools"]
            names = {t["name"] for t in listing}
            expected = set(
                json.loads((config / "maintenance.json").read_text())["roles"][
                    "chatgpt"
                ]
            )
            assert (
                expected.issubset(names)
                and {
                    "workspace",
                    "terminal",
                    "health_check",
                    "list_devices",
                    "hermes_status",
                }
                <= names
            )
            r = request(role, "tools/call", dict(name="health_check", arguments={}))[
                "structuredContent"
            ]
            assert r["version"] == "0.13.0" and r["role"] == role
            assert set(r["hermes_direct"]) == (
                expected if role in ("codex", "chatgpt") else set()
            )
            if role in ("observer", "hermes"):
                r = request(
                    role,
                    "tools/call",
                    dict(
                        name="hermes_exec",
                        arguments={"op": "run", "command": "secret-command-canary"},
                    ),
                )
                assert r["structuredContent"]["error"] == "denied"
            print("PASS HTTP", role, len(names))
        assert request("chatgpt", "tools/list", bad=True) == 401
        assert (
            "secret-command-canary" not in (root / "state/maintenance.log").read_text()
        )
    finally:
        server.terminate()
        server.wait(timeout=10)
