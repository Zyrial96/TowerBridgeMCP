"""Install real code and Go binaries in disposable slots and interrupt activation."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from device_policy import permits
from release_bundle import GROUPS, change, package, unpack
from test_bootstrap import SOURCE, isolated_server


def crash(root, target, trusted, archive):
    key = serialization.load_pem_public_key(Path(trusted).read_bytes())
    change(Path(root), key, target, "activate", Path(archive))
    os._exit(47)


class Update(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name).resolve()
        cls.target = "mac" if sys.platform == "darwin" else "hermes"
        cls.private = Ed25519PrivateKey.generate()
        cls.public = cls.private.public_key()
        cls.keyfile = cls.work / "trusted.pub"
        cls.keyfile.write_bytes(
            cls.public.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        cls.seed = cls.work / "devices.json"
        profiles = json.loads((SOURCE / "devices.example.json").read_text())
        profiles["tower"].pop("tools", None)
        cls.seed.write_text(json.dumps(profiles))
        cls.old = cls.work / "old.zip"
        cls.new = cls.work / "new.zip"
        for seq, archive, source in (
            (1, cls.old, Path(os.environ.get("TOWERBRIDGE_BASELINE", SOURCE))),
            (2, cls.new, SOURCE),
        ):
            agent = cls.work / ("agent-" + str(seq))
            subprocess.run(
                ["go", "build", "-trimpath", "-o", agent, "."],
                cwd=source / "agent",
                check=True,
                timeout=180,
            )
            package(source, agent, seq, cls.target, cls.private, archive)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.work)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.data = self.root / "agent-data"
        self.data.mkdir(mode=0o700)
        self.store = self.root / "versions"

    def update(self, action, archive=None, seed=None):
        return change(self.store, self.public, self.target, action, archive, seed)

    def check_runtime(self, state, sequence):
        folder = self.store / state["slot"]
        self.assertEqual(state["sequence"], sequence)
        profiles = json.loads((folder / "devices.json").read_bytes())
        old = json.loads(self.seed.read_bytes())
        self.assertEqual(set(profiles), set(old))
        for name, row in profiles.items():
            self.assertEqual(
                {k: v for k, v in row.items() if k != "tools"},
                {k: v for k, v in old[name].items() if k != "tools"},
            )
            for role in ("codex", "hermes", "chatgpt", "observer"):
                for group in GROUPS:
                    self.assertEqual(
                        permits(row, role, group), permits(old[name], role, group)
                    )
        with isolated_server(profiles, source=folder / "server") as (
            url,
            headers,
            _,
            _,
        ):
            headers["Accept"] = "application/json, text/event-stream"
            response = httpx.post(
                url + "/mcp",
                headers=headers,
                trust_env=False,
                json={
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {"name": "health_check", "arguments": {}},
                },
            )
            output = response.json()["result"]["structuredContent"]
            self.assertEqual(output["version"], "0.13.0")
            self.assertEqual(set(output["devices"]), set(old))
        result = json.loads(
            subprocess.check_output(
                [folder / "agent", self.data], input=b'{"op":"identity"}\n', timeout=10
            )
        )
        self.assertEqual(result["version"], "0.11.0")
        self.assertEqual(result["shell"], "local_grant_required")

    def test_interruption_rollback_and_retry(self):
        self.check_runtime(self.update("activate", self.old, self.seed), 1)
        baseline = self.update("accept")
        proc = subprocess.run(
            [
                sys.executable,
                __file__,
                "crash",
                self.store,
                self.target,
                self.keyfile,
                self.new,
            ],
            check=False,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 47)
        self.assertTrue(self.update("status")["trial"])
        with self.assertRaises(ValueError):
            self.update("activate", self.new)
        restored = self.update("rollback")
        self.assertEqual(restored, baseline)
        self.check_runtime(restored, 1)
        self.check_runtime(self.update("activate", self.new), 2)
        accepted = self.update("accept")
        self.assertEqual(accepted["sequence"], 2)
        self.assertFalse(accepted["trial"])
        with self.assertRaises(ValueError):
            self.update("activate", self.old)
        self.assertEqual(self.update("status"), accepted)

    def test_reject_tamper_wrong_key_and_target(self):
        with self.assertRaises(InvalidSignature):
            unpack(self.new, Ed25519PrivateKey.generate().public_key(), self.target)
        with self.assertRaises(ValueError):
            unpack(self.new, self.public, "windows")
        changed = self.root / "changed.zip"
        with zipfile.ZipFile(self.new) as src, zipfile.ZipFile(changed, "x") as dest:
            for name in src.namelist():
                dest.writestr(name, b"changed" if name == "agent" else src.read(name))
        with self.assertRaises(ValueError):
            self.update("activate", changed, self.seed)
        self.assertFalse((self.store / "activation.json").exists())

    def test_profile_drift_blocks_rollback(self):
        self.update("activate", self.old, self.seed)
        self.update("accept")
        trial = self.update("activate", self.new)
        (self.store / trial["slot"] / "devices.json").write_text("{}")
        for action in ("accept", "rollback"):
            with self.assertRaises(ValueError):
                self.update(action)


if __name__ == "__main__" and sys.argv[1:2] == ["crash"]:
    crash(*sys.argv[2:])
