"""Fresh deployment smoke test on a loopback socket with no real credentials."""

import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path

import httpx
import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

SOURCE = Path(__file__).resolve().parent


@contextmanager
def isolated_server(profile, role="codex", prepare=None, source=SOURCE):
    """Use a fresh config and database, never inherit an operator's credentials."""
    with tempfile.TemporaryDirectory() as place, socket.socket() as sock:
        root = Path(place).resolve()
        config = root / "config"
        state = root / "state"
        config.mkdir(mode=0o700)
        state.mkdir(mode=0o700)
        credential = secrets.token_hex(32)
        (config / "tokens.env").write_text(f"{role} {credential}\n")
        (config / "tokens.env").chmod(0o600)
        (config / "devices.json").write_text(json.dumps(profile))
        if prepare:
            prepare(config, state)
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                (
                    "import uvicorn,server,sys; uvicorn.run(server.Auth(server.app), "
                    "fd=int(sys.argv[1]), access_log=False, log_level='error', proxy_headers=False)"
                ),
                str(sock.fileno()),
            ],
            cwd=source,
            pass_fds=(sock.fileno(),),
            env={
                "PATH": os.defpath,
                "HOME": place,
                "TOWERBRIDGE_CONFIG": str(config),
                "TOWERBRIDGE_STATE": str(state),
                "TOWERBRIDGE_DOCUMENT_SOCKET": str(state / "doc"),
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )
        try:
            with httpx.Client(base_url=url, trust_env=False, timeout=1) as client:
                for _ in range(160):
                    if proc.poll() is not None:
                        raise RuntimeError("Server exited during startup")
                    try:
                        if client.get("/health").text == "ok":
                            break
                    except httpx.TransportError:
                        pass
                    time.sleep(0.05)
                else:
                    raise RuntimeError("Server failed to become ready")
                yield url, {"Authorization": "Bearer " + credential}, config, state
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


class Bootstrap(unittest.IsolatedAsyncioTestCase):
    async def test_clean_install(self):
        profile = json.loads((SOURCE / "devices.example.json").read_text())
        self.assertEqual(set(profile), {"mac", "hermes", "tower", "windows"})
        with isolated_server(profile) as (url, headers, _, state):
            async with httpx2.AsyncClient(trust_env=False, timeout=5) as client:
                self.assertEqual(
                    (await client.post(url + "/mcp", json={})).status_code, 401
                )
                self.assertEqual(
                    (
                        await client.post(url + "/chatgpt", headers=headers, json={})
                    ).status_code,
                    401,
                )
            async with (
                httpx2.AsyncClient(trust_env=False, headers=headers) as client,
                streamable_http_client(url + "/mcp", http_client=client) as streams,
                ClientSession(*streams[:2]) as session,
            ):
                discovery = await session.discover()
                self.assertIn("2026-07-28", str(discovery))
                result = await session.call_tool("health_check", {"fresh": False})
                self.assertFalse(result.is_error)
                data = result.structured_content
                self.assertEqual((data["version"], data["role"]), ("0.13.0", "codex"))
                self.assertEqual(set(data["devices"]), set(profile))
                self.assertEqual(data["hermes_direct"], [])
            self.assertTrue((state / "diagnostics.sqlite").exists())
            self.assertTrue((state / "activity.sqlite").exists())


if __name__ == "__main__":
    unittest.main()
