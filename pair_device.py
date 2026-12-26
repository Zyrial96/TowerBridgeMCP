"""Local operator tool. Pair one read-only SSH probe after checking its pinned key."""

import argparse
import fcntl
import hmac
import ipaddress
import json
import os
import re
import secrets
import tempfile
from pathlib import Path

import asyncssh

SYSTEMS = {"tower": "Unraid", "hermes": "Ubuntu", "mac": "macOS", "windows": "Windows"}


def save(path, data):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as out:
            tmp = Path(out.name)
            json.dump(data, out, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        tmp.replace(path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def initialize(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any((root / name).exists() for name in ("devices.json", "tokens.env")):
        raise ValueError("Profil existiert bereits")
    with open(root / "tokens.env", "x", opener=lambda p, f: os.open(p, f, 0o600)) as f:
        f.write("observer " + secrets.token_hex(32) + "\n")
    save(root / "devices.json", {})


def fingerprint(root, row):
    addr = row["host"]
    trusted, _, revoked, *_ = asyncssh.match_known_hosts(
        str(root / "known_hosts"), addr, addr, row["port"]
    )
    trusted = list(set(trusted))
    if len(trusted) != 1 or trusted[0] in revoked:
        raise ValueError(
            "Genau einen geprüften Hostschlüssel in known_hosts hinterlegen"
        )
    return trusted[0].get_fingerprint()


def read_once(root, target, port):
    # Fixed loopback endpoint. No proxy forwarding or redirects with the credential.
    from http.client import HTTPConnection

    secret = dict(
        row.split() for row in (root / "tokens.env").read_text().splitlines()
    )["observer"]
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "device_status",
            "arguments": {"device": target, "fresh": True},
        },
    }
    conn = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(
            "POST",
            "/mcp",
            json.dumps(body),
            {
                "Authorization": "Bearer " + secret,
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
        )
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Lokale Anmeldung fehlgeschlagen")
        result = json.load(response)["result"]["structuredContent"]["data"][target]
        if "error" in result or not result:
            raise ValueError("Lesetest fehlgeschlagen oder Zugriff verweigert")
        print(target, "Lesetest bestanden")
    finally:
        conn.close()


def run(args):
    root, target = args.config, getattr(args, "target", "")
    if args.action == "init":
        initialize(root)
        print(
            "Leeres Profil erstellt. Geprüfte known_hosts und Geräteschlüssel bereitstellen."
        )
        return
    if args.action == "read":
        return read_once(root, target, args.port)
    with (root / ".pair.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = root / "devices.json"
        current = json.loads(path.read_text())
        pending = root / ("pending-" + target + ".json")
        if args.action == "revoke":
            current.pop(target, None)
            save(path, current)
            pending.unlink(missing_ok=True)
            print(target, "entfernt. Nächste Anfrage muss abgewiesen werden.")
            return
        if target in current:
            raise ValueError("Ziel bereits eingerichtet")
        if args.action == "propose":
            if (
                not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", args.user)
                or not 1 <= args.port <= 65535
            ):
                raise ValueError("Benutzer oder SSH-Port ungültig")
            host = str(ipaddress.ip_address(args.host))
            row = {"host": host, "port": args.port, "user": args.user}
            pin = fingerprint(root, row)
            save(pending, row)
            print(target, host, args.user, args.port, pin)
            print(
                "Mit unabhängig geprüftem Fingerabdruck bestätigen. Freigabe steht aus."
            )
            return
        row = json.loads(pending.read_text())
        if set(row) != {"host", "user", "port"}:
            raise ValueError("Vorschlag ungültig")
        if not hmac.compare_digest(fingerprint(root, row), args.fingerprint):
            raise ValueError("Fingerabdruck stimmt nicht überein")
        key = root / (target + ".env")
        if not key.is_file() or key.is_symlink() or key.stat().st_mode & 0o077:
            raise ValueError("Privaten Geräteschlüssel mit Rechten 0600 bereitstellen")
        asyncssh.read_private_key(key)
        current[target] = dict(
            row,
            fingerprint=args.fingerprint,
            os=SYSTEMS[target],
            roles=["observer"],
            ops=["summary"],
        )
        save(path, current)
        pending.unlink()
        print(target, "für observer und summary freigegeben. Jetzt Lesetest ausführen.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("init")
    for action in ("propose", "approve", "revoke", "read"):
        cmd = sub.add_parser(action)
        cmd.add_argument("target", choices=SYSTEMS)
        if action == "propose":
            cmd.add_argument("--host", required=True)
            cmd.add_argument("--user", required=True)
            cmd.add_argument("--port", type=int, default=22)
        elif action == "approve":
            cmd.add_argument("--fingerprint", required=True)
        elif action == "read":
            cmd.add_argument("--port", type=int, default=8764)
    try:
        run(parser.parse_args())
    except (OSError, ValueError, KeyError, asyncssh.Error) as exc:
        # Never echo profile or credential data in tracebacks.
        parser.error(
            str(exc) if type(exc) is ValueError else "Profil oder Verbindung prüfen"
        )


if __name__ == "__main__":
    main()
