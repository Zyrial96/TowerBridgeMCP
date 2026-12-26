"""SSH trust policy used by the status and fixed-command adapters."""

import asyncssh


def known_hosts(root, device):
    path = str(root / "known_hosts")
    if "fingerprint" not in device:
        return path
    addr = device["host"]
    trusted, _, revoked, *_ = asyncssh.match_known_hosts(
        path, addr, addr, device.get("port", 22)
    )
    verified = [
        key for key in trusted if key.get_fingerprint() == device["fingerprint"]
    ]
    return verified, [], revoked


def permits(device, role, group):
    """Additional limits can only narrow an administrator's existing access."""
    if role not in ("codex", "chatgpt") or role not in device.get("roles", ()):
        return False
    if "tools" not in device:
        return True
    permissions = device["tools"]
    if not isinstance(permissions, dict):
        return False
    grants = permissions.get(role)
    return (
        isinstance(grants, list)
        and all(g in ("files", "terminal", "documents") for g in grants)
        and group in grants
    )
