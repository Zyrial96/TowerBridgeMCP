"""One real, persistent HTTP client and an ephemeral SSH summary-only endpoint."""

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import asyncssh
import httpx

from test_bootstrap import SOURCE, isolated_server


def operator(config, *argv, fail=False):
    run = subprocess.run(
        [
            sys.executable,
            str(SOURCE / "pair_device.py"),
            "--config",
            str(config),
            *argv,
        ],
        text=True,
        check=False,
        capture_output=True,
        timeout=10,
    )
    if bool(run.returncode) != fail:
        raise AssertionError((argv[0], run.returncode, run.stderr))
    return run.stdout


class PairDevice(unittest.IsolatedAsyncioTestCase):
    def test_init(self):
        with tempfile.TemporaryDirectory() as place:
            config = Path(place) / "new"
            operator(config, "init")
            token = config / "tokens.env"
            self.assertEqual(token.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads((config / "devices.json").read_text()), {})
            self.assertGreaterEqual(len(token.read_text().split()[1]), 48)
            prior = token.read_bytes()
            operator(config, "init", fail=True)
            self.assertEqual(token.read_bytes(), prior)

    async def test_observer_lifecycle(self):
        host = asyncssh.generate_private_key("ssh-ed25519")
        client = asyncssh.generate_private_key("ssh-ed25519")
        reads = []

        class Endpoint(asyncssh.SSHServer):
            def public_key_auth_supported(self):
                return True

            def validate_public_key(self, username, key):
                return username == "probe" and key == client.convert_to_public()

        async def answer(process):
            if process.command != "probe":
                process.exit(1)
                return
            reads.append(json.loads(await process.stdin.readline()))
            process.stdout.write(json.dumps({"online": True}) + "\n")
            process.exit(0)

        async with asyncssh.listen(
            "127.0.0.1",
            0,
            server_factory=Endpoint,
            server_host_keys=[host],
            process_factory=answer,
        ) as listener:
            port = str(listener.get_port())
            with isolated_server({}, role="observer") as (url, headers, config, _):
                operator_key = config / "tower.env"
                client.write_private_key(operator_key)
                os.chmod(operator_key, 0o600)
                (config / "known_hosts").write_bytes(
                    f"[127.0.0.1]:{port} ".encode() + host.export_public_key()
                )
                headers["Accept"] = "application/json, text/event-stream"
                async with httpx.AsyncClient(
                    base_url=url, headers=headers, trust_env=False
                ) as http:
                    previous = []

                    async def status(fresh=False):
                        response = await http.post(
                            "/mcp",
                            json={
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "tools/call",
                                "params": {
                                    "name": "device_status",
                                    "arguments": {"device": "tower", "fresh": fresh},
                                },
                            },
                        )
                        previous.append(response.extensions["network_stream"])
                        return response.json()["result"]["structuredContent"]["data"][
                            "tower"
                        ]

                    self.assertEqual((await status())["error"], "denied")
                    operator(
                        config,
                        "propose",
                        "tower",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        port,
                        "--user",
                        "probe",
                    )
                    operator(
                        config, "approve", "tower", "--fingerprint", "wrong", fail=True
                    )
                    self.assertEqual((await status())["error"], "denied")
                    self.assertFalse(reads)
                    operator(
                        config,
                        "approve",
                        "tower",
                        "--fingerprint",
                        host.get_fingerprint(),
                    )
                    self.assertTrue((await status())["online"])
                    await asyncio.to_thread(
                        operator, config, "read", "tower", "--port", url.split(":")[-1]
                    )
                    self.assertEqual(reads, [{"op": "summary"}] * 2)
                    profile = config / "devices.json"
                    saved = json.loads(profile.read_text())
                    self.assertEqual(saved["tower"]["roles"], ["observer"])
                    self.assertEqual(saved["tower"]["ops"], ["summary"])
                    # A different pinned key must invalidate even an active connection.
                    saved["tower"]["fingerprint"] = client.get_fingerprint()
                    profile.write_text(json.dumps(saved))
                    self.assertEqual((await status())["error"], "ssh_trust_or_auth")
                    saved["tower"]["fingerprint"] = host.get_fingerprint()
                    profile.write_text(json.dumps(saved))
                    self.assertTrue((await status())["online"])
                    operator(config, "revoke", "tower")
                    self.assertEqual((await status())["error"], "denied")
                    self.assertEqual((await status(True))["error"], "denied")
                    self.assertEqual(len(reads), 3)
                    self.assertTrue(all(c is previous[0] for c in previous))

    async def test_broken_profile_fails_closed(self):
        profile = json.loads((SOURCE / "devices.example.json").read_text())
        with isolated_server(profile) as (url, headers, config, _):
            headers["Accept"] = "application/json, text/event-stream"
            async with httpx.AsyncClient(
                base_url=url, headers=headers, trust_env=False
            ) as client:

                async def visible():
                    r = await client.post(
                        "/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "health_check", "arguments": {}},
                        },
                    )
                    return r.json()["result"]["structuredContent"]["devices"]

                self.assertEqual(len(await visible()), 4)
                (config / "devices.json").write_text("{")
                self.assertEqual(await visible(), [])
                (config / "devices.json").write_text(json.dumps(profile))
                self.assertEqual(len(await visible()), 4)
