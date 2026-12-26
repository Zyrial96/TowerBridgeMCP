"""Private, fixed ADB operations. Call only after MCP authorization."""

import functools
import hashlib
import ipaddress
import json
import os
import re
import secrets
import selectors
import subprocess
import threading
import time
from pathlib import Path

CONFIG = Path("/config/android_tv.json")
HOME = Path("/state/adb")
APK = Path("/app/diagnostics.apk")
PACKAGE = "de.towerbridge.tv"
COMPONENT = PACKAGE + "/.MainActivity"
KEYS = {
    "home": 3,
    "back": 4,
    "up": 19,
    "down": 20,
    "left": 21,
    "right": 22,
    "ok": 23,
    "volume_up": 24,
    "volume_down": 25,
    "play_pause": 85,
    "play": 126,
    "pause": 127,
}
APP = r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+"
_lock = threading.Lock()
_armed = {}


class Failure(Exception):
    """Only static error codes, never raw ADB output."""


def _port(value):
    if type(value) is not int or not 1024 <= value <= 65535:
        raise Failure("invalid_port")
    return value


def _profile(device):
    if not isinstance(device, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", device):
        raise Failure("unknown_device")
    if not CONFIG.exists():
        raise Failure("no_allowlist")
    cfg = json.loads(CONFIG.read_text()).get(device)
    if not isinstance(cfg, dict):
        raise Failure("unknown_device")
    host = ipaddress.IPv4Address(str(cfg["ip"]))
    if host not in ipaddress.ip_network("192.0.2.0/24") or int(host) % 256 in (
        0,
        1,
        200,
        255,
    ):
        raise Failure("invalid_target")
    if not isinstance(cfg.get("model"), str) or not cfg["model"].strip():
        raise Failure("missing_model")
    return cfg, f"{host}:{_port(cfg['port'])}"


def _operation(fn):
    @functools.wraps(fn)
    def call(device, *args, **kwargs):
        if not _lock.acquire(blocking=False):
            return {"ok": False, "error": "tv_busy"}
        try:
            cfg, target = _profile(device)
            return dict(ok=True, **fn(cfg, target, *args, **kwargs))
        except Failure as e:
            return {"ok": False, "error": str(e)}
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return {"ok": False, "error": "invalid_tv_data"}
        except OSError:
            return {"ok": False, "error": "adb_or_configuration_unavailable"}
        finally:
            _lock.release()

    return call


def _adb(*args, timeout=6, secret=None, limit=65536):
    # Avoid inheriting tokens, arbitrary server sockets or vendor key paths.
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    HOME.chmod(0o700)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(HOME),
        "ADB_MDNS_AUTO_CONNECT": "0",
        "ADB_LOCAL_TRANSPORT_MAX_PORT": "0",
        "ADB_TRACE": "",
    }
    deadline = time.monotonic() + timeout
    with (
        subprocess.Popen(
            ["adb", *args],
            env=env,
            stdin=subprocess.PIPE if secret else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as p,
        selectors.DefaultSelector() as sel,
    ):
        try:
            if secret:
                p.stdin.write(secret + b"\n")
                p.stdin.close()
            sel.register(p.stdout, selectors.EVENT_READ)
            result = bytearray()
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not sel.select(left):
                    raise Failure("adb_timeout")
                chunk = os.read(p.stdout.fileno(), 8192)
                if not chunk:
                    break
                result.extend(chunk)
                if len(result) > limit:
                    raise Failure("adb_output_limit")
            return p.wait(timeout=max(0.1, deadline - time.monotonic())), result.decode(
                "utf8", "replace"
            ).strip()
        except subprocess.TimeoutExpired:
            raise Failure("adb_timeout") from None
        finally:
            if p.poll() is None:
                p.kill()


def _shell(target, cmd, **kwargs):
    rc, out = _adb("-s", target, "shell", cmd, **kwargs)
    if rc:
        raise Failure("device_command_failed")
    return out


def _state(target):
    rc, out = _adb("devices")
    if rc:
        raise Failure("adb_server_failed")
    for line in out.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == target:
            return (
                fields[1]
                if fields[1] in ("device", "offline", "unauthorized")
                else "unavailable"
            )
    return "disconnected"


def _identity(cfg, target):
    state = _state(target)
    if state != "device":
        raise Failure(state)
    model = _shell(target, "getprop ro.product.model")
    if not model or model not in [cfg["model"], *cfg.get("models", [])]:
        raise Failure("model_mismatch")
    if cfg.get("serial") and _shell(target, "getprop ro.serialno") != cfg["serial"]:
        raise Failure("serial_mismatch")
    return model


def _apk_ok(target):
    if not APK.is_file():
        raise Failure("apk_not_bundled")
    # Keep the path on Android, never interpolate device output into a command.
    remote = _shell(
        target,
        f'path=$(pm path {PACKAGE} | head -1); [ -n "$path" ] && sha256sum "${{path#package:}}" || true',
    )
    if not remote or remote.split()[0] != hashlib.sha256(APK.read_bytes()).hexdigest():
        raise Failure("install_matching_diagnostics_first")


def _launch(target, params=""):
    out = _shell(target, f"am start -W -n {COMPONENT} {params}", timeout=12)
    if "Status: ok" not in out or "Error:" in out:
        raise Failure("diagnostics_launch_failed")


@_operation
def connect(cfg, target, action="connect"):
    if action == "pair":
        endpoint = f"{cfg['ip']}:{_port(cfg.get('pair_port'))}"
        path = CONFIG.with_name("android_tv_pair.env")
        if not path.is_file() or path.stat().st_mode & 0o077:
            raise Failure("private_pair_code_required")
        code = path.read_bytes().strip()
        if not re.fullmatch(rb"[0-9]{6}", code):
            raise Failure("invalid_pair_code")
        rc, out = _adb("pair", endpoint, timeout=15, secret=code)
        if rc or "Successfully paired" not in out:
            raise Failure("pairing_failed")
        return {"paired": True}
    if action == "disconnect":
        _adb("disconnect", target)
        if _state(target) != "disconnected":
            raise Failure("disconnect_failed")
        return {"adb": "disconnected"}
    if action == "connect":
        if _state(target) != "device":
            rc, out = _adb("connect", target, timeout=12)
            if _state(target) == "disconnected":
                if "authenticate" in out.lower():
                    raise Failure("unauthorized")
                if "refused" in out.lower():
                    raise Failure("connection_refused")
                raise Failure("connection_failed")
    elif action not in ("test", "install", "launch_diagnostics"):
        raise Failure("invalid_action")
    model = _identity(cfg, target)
    if action == "install":
        if not APK.is_file():
            raise Failure("apk_not_bundled")
        rc, out = _adb("-s", target, "install", "-r", str(APK), timeout=45)
        if rc or "Success" not in out:
            raise Failure("installation_failed")
        _apk_ok(target)
    if action == "launch_diagnostics":
        _apk_ok(target)
        _launch(target)
    return {"adb": "device", "model": model, "action": action}


def _current(target):
    out = _shell(
        target,
        "dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity|ResumedActivity:' | head -3",
    )
    match = re.search(r"\b(" + APP + r")/", out)
    return match.group(1) if match else None


@_operation
def remote(cfg, target, action, app=""):
    if action == "launch":
        apps = cfg.get("apps", [])
        if (
            not isinstance(apps, list)
            or not re.fullmatch(APP, app)
            or len(app) > 180
            or app not in apps
        ):
            raise Failure("app_not_allowed")
    elif action not in KEYS and action != "current":
        raise Failure("invalid_action")
    _identity(cfg, target)
    if action == "launch":
        # Android TV can resolve a non-default Leanback activity yet reject
        # implicit am start. Validate the package and class before explicit launch.
        intent = (
            "-a android.intent.action.MAIN -c android.intent.category.LEANBACK_LAUNCHER"
        )
        component = _shell(
            target, f"cmd package resolve-activity --brief {intent} -p {app} | tail -1"
        )
        if not re.fullmatch(
            re.escape(app) + r"/[.]?[A-Za-z_][A-Za-z0-9_.]{0,200}", component
        ):
            raise Failure("invalid_launcher")
        out = _shell(target, f"am start -W {intent} -n {component}", timeout=12)
        if "Status: ok" not in out:
            raise Failure("app_launch_failed")
    elif action in KEYS:
        if action == "ok" and _current(target) == PACKAGE:
            raise Failure("diagnostics_requires_physical_ok")
        _shell(target, f"input keyevent {KEYS[action]}")
    return {"action": action, "foreground": _current(target)}


def _lines(text, pattern, count=24):
    return [
        line.strip()[:160]
        for line in text.splitlines()
        if re.search(pattern, line, re.IGNORECASE)
    ][:count]


@_operation
def status(cfg, target):
    state = _state(target)
    info = {
        "adb": state,
        "ip": cfg["ip"],
        "expected_model": cfg["model"],
        "online": None,
    }
    if state != "device":
        return info
    info.update(model=_identity(cfg, target), online=True)
    fields = {
        "manufacturer": "getprop ro.product.manufacturer",
        "android": "getprop ro.build.version.release",
        "sdk": "getprop ro.build.version.sdk",
        "firmware": "getprop ro.build.display.id",
        "device_name": "settings get global device_name",
        "assistant": "settings get secure assistant",
        "voice_service": "settings get secure voice_interaction_service",
    }
    for key, cmd in fields.items():
        info[key] = _shell(target, cmd)[:160]
    info["foreground"] = _current(target)
    info["bluetooth_remotes"] = _lines(
        _shell(
            target,
            "dumpsys input | grep -B9 'Identifier: bus=0x0005' | grep -E '^ +[0-9]+: ' | head -12",
        ),
        r"^ *[0-9]+: ",
    )
    for name, cmd, pattern in (
        (
            "input",
            "dumpsys input | grep -E 'Device [0-9]+:|Identifier: bus=|Path: /dev/input/event|KeyLayoutFile:'",
            r"Device \d+:|Identifier: bus=|Path: /dev/input/event|KeyLayoutFile:",
        ),
        (
            "audio_inputs",
            "dumpsys media.audio_policy | grep -E 'AUDIO_DEVICE_IN_|AUDIO_SOURCE_'",
            r"AUDIO_DEVICE_IN_|AUDIO_SOURCE_",
        ),
        (
            "features",
            "pm list features",
            r"^feature:android.*(microphone|voice|audio|bluetooth|leanback|television|accessibility)",
        ),
        (
            "diagnostics_permission",
            f"dumpsys package {PACKAGE} | grep RECORD_AUDIO",
            r"RECORD_AUDIO",
        ),
        (
            "assistant_role",
            "cmd role get-role-holders android.app.role.ASSISTANT",
            r"^[a-zA-Z][\w.]+$",
        ),
    ):
        try:
            info[name] = _lines(_shell(target, cmd + " | head -100"), pattern, 48)
        except Failure:
            info[name] = None
    return info


def _arm(target, test, seconds):
    _apk_ok(target)
    run = secrets.token_hex(12)
    _launch(target, f"--es test {test} --ei seconds {seconds} --es runId {run}")
    _armed[target] = (test, run)
    return run


def _result(target, test):
    if target not in _armed or _armed[target][0] != test:
        raise Failure("no_matching_test")
    raw = _shell(target, f"run-as {PACKAGE} cat files/result.json", limit=24576)
    result = json.loads(raw)
    if result.get("runId") != _armed[target][1] or result.get("test") != test:
        raise Failure("stale_test_result")
    return result


@_operation
def microphone_test(cfg, target, action="result", seconds=15):
    if (
        action not in ("start", "result", "stop")
        or type(seconds) is not int
        or not 5 <= seconds <= 30
    ):
        raise Failure("invalid_arguments")
    _identity(cfg, target)
    if action == "start":
        return {
            "runId": _arm(target, "mic", seconds),
            "state": "requested",
            "local_confirmation_required": True,
        }
    if action == "stop":
        _shell(target, f"am force-stop {PACKAGE}")
        return {"state": "stopped"}
    _apk_ok(target)
    return {"result": _result(target, "mic")}


# Linux EV_KEY codes are independent of Android keycodes. Values may be
# remapped by a device-specific .kl file. Never infer app delivery from these.
CODES = {
    113: "MUTE",
    164: "PLAYPAUSE",
    217: "SEARCH",
    248: "MICMUTE",
    398: "RED",
    399: "GREEN",
    400: "YELLOW",
    401: "BLUE",
    0x246: "VOICECOMMAND",
    0x247: "ASSISTANT",
}


def _events(target, seconds, codes):
    allowed = "|".join(f"{n:04x}" for n in codes)
    # Filter inside Android, before data crosses the ADB connection. The
    # shell-level timeout also ends monitoring if the caller disconnects.
    cmd = (
        f"(timeout {seconds} getevent -t 2>&1; echo TB_EXIT=$?) | "
        f"grep -Ei ' 0001 ({allowed}) 0000000[012]$|permission denied|not permitted|^TB_EXIT=' | head -129"
    )
    out = _shell(target, cmd, timeout=seconds + 4)
    events = []
    for line in out.splitlines():
        m = re.fullmatch(
            r"\[\s*([0-9]+\.[0-9]+)\]\s+(/dev/input/event[0-9]+):\s+0001 ([a-fA-F0-9]{4}) 0000000([012])",
            line.strip(),
        )
        if m and int(m[3], 16) in codes:
            code = int(m[3], 16)
            events.append(
                {
                    "time_s": float(m[1]),
                    "input": m[2],
                    "linux_code": code,
                    "label": CODES.get(code, "VENDOR"),
                    "edge": ("up", "down", "repeat")[int(m[4])],
                }
            )
    if len(events) > 128:
        state = "truncated"
    elif re.search("permission denied|not permitted", out, re.IGNORECASE):
        state = "restricted"
    elif re.search(r"^TB_EXIT=(124|137|143)$", out, re.MULTILINE):
        state = "completed"
    else:
        state = "unconfirmed"
    return {"state": state, "events": events[:128]}


@_operation
def button_test(cfg, target, seconds=12, foreground=False):
    if (
        type(seconds) is not int
        or not 5 <= seconds <= 30
        or type(foreground) is not bool
    ):
        raise Failure("invalid_arguments")
    custom = cfg.get("key_codes", [])
    if (
        not isinstance(custom, list)
        or len(custom) > 12
        or not all(type(n) is int and 1 <= n <= 767 for n in custom)
    ):
        raise Failure("invalid_key_codes")
    _identity(cfg, target)
    if foreground:
        _arm(target, "button", seconds)
    info = {"before": _current(target), "seconds": seconds, "app": None}
    try:
        info["kernel"] = _events(target, seconds, sorted(set(CODES).union(custom)))
    except Failure as e:
        info["kernel"] = {"state": str(e)}
    if foreground:
        try:
            info["app"] = _result(target, "button")
        except Failure as e:
            info["app"] = {"error": str(e)}
    info["after"] = _current(target)
    return info
