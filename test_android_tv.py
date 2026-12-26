"""Simulated transports and a local process fixture, no real devices."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import android_tv as tv


class AndroidTV(unittest.TestCase):
    @patch.object(tv, "_state", return_value="device")
    @patch.object(tv, "_shell")
    def test_first_bluetooth_line(self, shell, state):
        shell.side_effect = lambda target, cmd: (
            "22: SONY TV VRC 001" if "grep -B9" in cmd else "Sony"
        )
        self.assertEqual(
            tv.status("sony")["bluetooth_remotes"], ["22: SONY TV VRC 001"]
        )

    @patch.object(tv, "_identity")
    @patch.object(tv, "_shell")
    def test_explicit_leanback_launch(self, shell, identity):
        for bad in [
            "org.other/.Main",
            "org.example.video/.Main; id",
            "org.example.video/.Main$(id)",
        ]:
            shell.return_value = bad
            self.assertEqual(
                tv.remote("sony", "launch", "org.example.video")["error"],
                "invalid_launcher",
            )
        shell.side_effect = [
            "org.example.video/.Main",
            "Status: ok",
            "ResumedActivity: org.example.video/.Main",
        ]
        self.assertTrue(tv.remote("sony", "launch", "org.example.video")["ok"])
        self.assertIn("-n org.example.video/.Main", shell.call_args_list[-2].args[1])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        paths = patch.multiple(
            tv,
            CONFIG=self.root / "android_tv.json",
            HOME=self.root / "adbhome",
            APK=self.root / "diag.apk",
            _armed={},
        )
        paths.start()
        self.addCleanup(paths.stop)
        self.write()

    def write(self, **changes):
        config = {
            "ip": "192.0.2.42",
            "model": "Sony",
            "port": 5555,
            "pair_port": 41321,
            "apps": ["org.example.video"],
        }
        config.update(changes)
        tv.CONFIG.write_text(json.dumps({"sony": config}))

    @patch.object(tv, "_adb")
    def test_denials_before_adb(self, adb):
        for result in (
            tv.connect("192.0.2.42"),
            tv.remote("sony", "shell"),
            tv.connect("sony", "tcpip"),
            tv.remote("sony", "launch", "org.example.video; id"),
            tv.remote("sony", "launch", "org.other"),
            tv.microphone_test("sony", "start", 180),
            tv.button_test("sony", True),
            tv.button_test("sony", 31),
        ):
            self.assertFalse(result["ok"])
        self.write(ip="203.0.113.8")
        self.assertEqual(tv.status("sony")["error"], "invalid_target")
        self.write(port="5555;id")
        self.assertEqual(tv.connect("sony")["error"], "invalid_port")
        self.write(key_codes=["0; rm"])
        self.assertEqual(tv.button_test("sony")["error"], "invalid_key_codes")
        adb.assert_not_called()

    @patch.object(tv, "_adb")
    def test_unauthorized_and_wrong_model(self, adb):
        adb.return_value = (0, "192.0.2.42:5555\tunauthorized")
        self.assertEqual(tv.status("sony")["adb"], "unauthorized")
        self.assertEqual(tv.remote("sony", "ok")["error"], "unauthorized")
        adb.side_effect = [(0, "192.0.2.42:5555\tdevice"), (0, "another TV")]
        self.assertEqual(tv.connect("sony", "install")["error"], "model_mismatch")
        self.assertEqual(adb.call_args.args[-1], "getprop ro.product.model")

    @patch.object(tv, "_adb")
    def test_pair_code_stdin_only(self, adb):
        secret = self.root / "android_tv_pair.env"
        secret.write_bytes(b"012345")
        secret.chmod(0o644)
        self.assertFalse(tv.connect("sony", "pair")["ok"])
        adb.assert_not_called()
        secret.chmod(0o600)
        adb.return_value = (0, "Successfully paired [private]")
        result = tv.connect("sony", "pair")
        self.assertEqual(result, {"ok": True, "paired": True})
        adb.assert_called_once_with(
            "pair", "192.0.2.42:41321", timeout=15, secret=b"012345"
        )

    @patch.object(tv, "_adb")
    def test_connect_after_restart(self, adb):
        adb.side_effect = [
            (0, ""),
            (0, "connected"),
            (0, "192.0.2.42:5555 device"),
            (0, "192.0.2.42:5555 device"),
            (0, "Sony"),
        ]
        self.assertTrue(tv.connect("sony")["ok"])
        self.assertEqual(adb.call_args_list[1].args, ("connect", "192.0.2.42:5555"))

    @patch.object(tv, "_adb")
    def test_home_fixed_operation(self, adb):
        adb.side_effect = [
            (0, "192.0.2.42:5555 device"),
            (0, "Sony"),
            (0, ""),
            (0, "mResumedActivity: ActivityRecord{0 u0 com.example.home/.Launcher t1}"),
        ]
        self.assertEqual(tv.remote("sony", "home")["foreground"], "com.example.home")
        self.assertEqual(
            adb.call_args_list[2].args,
            ("-s", "192.0.2.42:5555", "shell", "input keyevent 3"),
        )

    @patch.object(tv, "_shell")
    def test_only_allowed_edges(self, shell):
        shell.return_value = """[ 123.000000] /dev/input/event2: 0001 0246 00000001
[ 123.000001] /dev/input/event2: 0001 001e 00000001
[ 124.000001] /dev/input/event2: 0001 0246 00000002
[ 128.000001] /dev/input/event2: 0001 0246 00000000
TB_EXIT=124"""
        result = tv._events("device", 12, tv.CODES)
        self.assertEqual(
            [e["edge"] for e in result["events"]], ["down", "repeat", "up"]
        )
        self.assertEqual(result["state"], "completed")
        shell.return_value = "could not open /dev/input/event2 permission denied"
        self.assertEqual(tv._events("device", 12, tv.CODES)["state"], "restricted")

    @patch.object(tv, "_shell")
    def test_stale_results_rejected(self, shell):
        tv._armed["tv"] = ("mic", "current")
        shell.return_value = '{"runId":"old","test":"mic"}'
        with self.assertRaisesRegex(tv.Failure, "stale_test_result"):
            tv._result("tv", "mic")
        shell.return_value = '{"runId":"current","test":"mic","samples":50}'
        self.assertEqual(tv._result("tv", "mic")["samples"], 50)

    def test_real_process_limits_and_environment(self):
        fixture = self.root / "adb"
        fixture.write_text("""#!/bin/sh
case "$1" in
fail) echo sensitive >&2; exit 1;;
slow) exec sleep 1;;
*) echo "$ADB_MDNS_AUTO_CONNECT-$PRIVATE_ENV_VAR";;
esac
""")
        fixture.chmod(0o700)
        with patch.dict(
            os.environ,
            PATH=str(self.root) + os.pathsep + os.environ["PATH"],
            PRIVATE_ENV_VAR="hidden",
        ):
            self.assertEqual(tv._adb("env"), (0, "0-"))
            self.assertEqual(tv._adb("fail"), (1, ""))
            with self.assertRaisesRegex(tv.Failure, "adb_timeout"):
                tv._adb("slow", timeout=0.1)
            with self.assertRaisesRegex(tv.Failure, "adb_output_limit"):
                tv._adb("env", limit=1)
        self.assertEqual(tv.HOME.stat().st_mode & 0o777, 0o700)
