"""Offline release rehearsal. No remote commands, service restarts or live credentials."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import tempfile
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from device_policy import permits

# Review this allowlist whenever a runtime dependency is introduced. Never sign a
# working directory wholesale, especially local profiles, data or credentials.
FILES = set(
    """
    .dockerignore Dockerfile compose.yaml requirements.txt requirements-documents.txt
    server.py host.py hostfiles.py activity.py android_tv.py bridge.py console.py
    direct.py documents.py docworker.py lab.py lab_socket.py ledger.py remote_search.py
    sessions.py tasks.py terminal.py transfers.py tv_discovery.py url_read.py vmcommon.py
""".split()
)
ADDITIONAL = {"device_policy.py"}
LIMIT = 48 * 1024**2
GROUPS = ("files", "documents", "terminal")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, content, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        os.fchmod(out.fileno(), mode)
        out.write(content)
        out.flush()
        os.fsync(out.fileno())
    Path(out.name).replace(path)
    sync_directory(path.parent)


def package(source, agent, sequence, target, private, destination):
    require(isinstance(private, Ed25519PrivateKey), "release key required")
    require(type(sequence) is int and sequence > 0, "invalid sequence")
    require(target in {"tower", "hermes", "mac", "windows"}, "invalid target")
    require(not agent.is_symlink() and agent.is_file(), "agent required")
    payload = {"agent": agent.read_bytes()}
    for name in sorted(FILES | ADDITIONAL):
        src = source / name
        if name in ADDITIONAL and not src.exists():
            continue
        require(not src.is_symlink() and src.is_file(), "missing or linked source file")
        payload["server/" + name] = src.read_bytes()
    require(sum(map(len, payload.values())) <= LIMIT, "oversize package")
    body = canonical(
        {
            "schema": 1,
            "sequence": sequence,
            "target": target,
            "files": {name: digest(data) for name, data in payload.items()},
        }
    )
    with zipfile.ZipFile(destination, "x", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("manifest.json", body)
        archive.writestr("manifest.sig", private.sign(body))
        for name, data in payload.items():
            archive.writestr(name, data)


def verify_manifest(raw, signature, public, target):
    require(isinstance(public, Ed25519PublicKey), "trusted release key required")
    public.verify(signature, raw)
    meta = json.loads(raw)
    require(meta["schema"] == 1 and meta["target"] == target, "wrong target or schema")
    require(type(meta["sequence"]) is int and meta["sequence"] > 0, "invalid sequence")
    names = set(meta["files"])
    required = {"server/" + n for n in FILES} | {"agent"}
    require(
        required <= names <= required | {"server/" + n for n in ADDITIONAL},
        "invalid file set",
    )
    return meta


def unpack(package_path, public, target):
    with zipfile.ZipFile(package_path) as archive:
        names = archive.namelist()
        require(
            len(names) == len(set(names))
            and len(names) <= len(FILES) + len(ADDITIONAL) + 3,
            "invalid entries",
        )
        require(
            sum(x.file_size for x in archive.infolist()) <= LIMIT + 65536, "oversize"
        )
        require(
            all(x.compress_type == zipfile.ZIP_STORED for x in archive.infolist()),
            "unexpected compression",
        )
        raw, sig = archive.read("manifest.json"), archive.read("manifest.sig")
        meta = verify_manifest(raw, sig, public, target)
        require(
            set(names) == set(meta["files"]) | {"manifest.json", "manifest.sig"},
            "unexpected entries",
        )
        payload = {"manifest.json": raw, "manifest.sig": sig}
        for name, expected in meta["files"].items():
            data = archive.read(name)
            require(digest(data) == expected, "package changed")
            payload[name] = data
    return meta, payload


def migrate(source):
    """Expand implicit legacy grants into explicit equivalents, never add roles."""
    profiles = json.loads(source)
    require(isinstance(profiles, dict), "invalid profiles")
    for device in profiles.values():
        roles = device["roles"]
        require(
            isinstance(roles, list) and all(isinstance(r, str) for r in roles),
            "invalid roles",
        )
        original = dict(device)
        if "tools" not in device:
            device["tools"] = {
                role: [g for g in GROUPS if permits(original, role, g)]
                for role in roles
            }
        else:
            require(isinstance(device["tools"], dict), "invalid grants")
        for role in roles:
            for group in GROUPS:
                require(
                    permits(device, role, group) == permits(original, role, group),
                    "permission drift",
                )
    return canonical(profiles)


def validate_slot(root, slot, public, target):
    require(re.fullmatch(r"[a-f0-9]{64}", slot["id"]), "invalid slot")
    folder = root / slot["id"]
    require(
        not folder.is_symlink() and not (folder / "server").is_symlink(), "linked slot"
    )
    raw = (folder / "manifest.json").read_bytes()
    require(digest(raw) == slot["id"], "wrong release")
    meta = verify_manifest(raw, (folder / "manifest.sig").read_bytes(), public, target)
    require(meta["sequence"] == slot["sequence"], "wrong sequence")
    for name, expected in meta["files"].items():
        file = folder / name
        require(
            not file.is_symlink() and digest(file.read_bytes()) == expected,
            "installed file changed",
        )
    entries = {p.relative_to(folder).as_posix() for p in folder.rglob("*")}
    require(
        entries
        == set(meta["files"])
        | {"server", "devices.json", "manifest.json", "manifest.sig"},
        "unexpected release files",
    )
    profile = folder / "devices.json"
    require(
        not profile.is_symlink() and digest(profile.read_bytes()) == slot["profile"],
        "profile changed",
    )
    return folder


def change(root, public, target, action, archive=None, seed=None):
    """Switch one durable pointer. A pending trial must be accepted or rolled back."""
    root.mkdir(exist_ok=True, mode=0o700, parents=True)
    require(
        not root.is_symlink()
        and root.stat().st_uid == os.geteuid()
        and not root.stat().st_mode & 0o077,
        "private release directory required",
    )
    pointer = root / "activation.json"
    with (root / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(pointer.read_bytes()) if pointer.exists() else {}
        trial = state.get("trial")
        stable = state.get("stable")
        if action == "activate":
            require(not trial, "resolve pending trial first")
            meta, files = unpack(archive, public, target)
            require(meta["sequence"] > state.get("accepted", 0), "old release")
            if stable:
                require(seed is None, "seed only allowed on first installation")
                previous = validate_slot(root, stable, public, target)
                config = (previous / "devices.json").read_bytes()
            else:
                require(seed and not seed.is_symlink(), "seed profile required")
                config = seed.read_bytes()
            profile = migrate(config)
            slot = {
                "id": digest(files["manifest.json"]),
                "profile": digest(profile),
                "sequence": meta["sequence"],
            }
            folder = root / slot["id"]
            if not folder.exists():
                tmp = Path(tempfile.mkdtemp(dir=root, prefix=".trial-"))
                (tmp / "server").mkdir(mode=0o700)
                for name, data in files.items():
                    atomic(tmp / name, data, 0o700 if name == "agent" else 0o600)
                atomic(tmp / "devices.json", profile)
                tmp.rename(folder)
                sync_directory(root)
            validate_slot(root, slot, public, target)
            state["trial"] = slot
        elif action == "accept":
            require(trial, "no pending trial")
            validate_slot(root, trial, public, target)
            state = {"stable": trial, "accepted": trial["sequence"]}
        elif action == "rollback":
            require(trial and stable, "no trial with previous release")
            validate_slot(root, stable, public, target)
            # Do not silently restore a grant which the operator has since revoked.
            trial_config = root / trial["id"] / "devices.json"
            require(
                digest(trial_config.read_bytes()) == trial["profile"], "profile changed"
            )
            state.pop("trial")
        elif action != "status":
            raise ValueError("unknown action")
        active = state.get("trial") or state.get("stable")
        require(active, "no active release")
        folder = validate_slot(root, active, public, target)
        if action != "status":
            atomic(pointer, canonical(state))
        return {
            "sequence": active["sequence"],
            "trial": bool(state.get("trial")),
            "slot": folder.name,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target", required=True, choices=["tower", "hermes", "mac", "windows"]
    )
    sub = parser.add_subparsers(dest="action", required=True)
    pack = sub.add_parser("package")
    pack.add_argument("--source", type=Path, required=True)
    pack.add_argument("--agent", type=Path, required=True)
    pack.add_argument("--sequence", type=int, required=True)
    pack.add_argument("--key", type=Path, required=True)
    pack.add_argument("--output", type=Path, required=True)
    for action in ("activate", "accept", "rollback", "status"):
        cmd = sub.add_parser(action)
        cmd.add_argument("--root", type=Path, required=True)
        cmd.add_argument("--trusted", type=Path, required=True)
        if action == "activate":
            cmd.add_argument("--archive", type=Path, required=True)
            cmd.add_argument("--seed", type=Path)
    args = parser.parse_args()
    if args.action == "package":
        require(
            not args.key.is_symlink() and not args.key.stat().st_mode & 0o077,
            "private release key required",
        )
        private = serialization.load_pem_private_key(
            args.key.read_bytes(), password=None
        )
        package(
            args.source, args.agent, args.sequence, args.target, private, args.output
        )
    else:
        public = serialization.load_pem_public_key(args.trusted.read_bytes())
        print(
            json.dumps(
                change(
                    args.root,
                    public,
                    args.target,
                    args.action,
                    getattr(args, "archive", None),
                    getattr(args, "seed", None),
                )
            )
        )


if __name__ == "__main__":
    main()
