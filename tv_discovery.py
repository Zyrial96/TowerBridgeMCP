"""Combine untrusted LAN hints with an operator-maintained device registry."""

import ipaddress
import json
from pathlib import Path


def merge(rows, registry=None):
    if registry is None:
        path = Path("/config/android_tv.json")
        registry = json.loads(path.read_text()) if path.exists() else {}
    found = {}
    lan = ipaddress.ip_network("192.0.2.0/24")
    for row in rows[:64]:
        try:
            ip = ipaddress.IPv4Address(row["ip"])
        except (ValueError, KeyError, TypeError):
            continue
        if ip not in lan or ip in (lan.network_address, lan.broadcast_address):
            continue
        tv = found.setdefault(
            str(ip), {"ip": str(ip), "services": {}, "observed": True}
        )
        tv["services"][row["type"]] = row["port"]
        for field in ("model", "name", "cast_id"):
            if row.get(field):
                tv[field] = row[field][:96]
    for alias, cfg in registry.items():
        ip = cfg["ip"]
        if ipaddress.IPv4Address(ip) not in lan:
            continue
        tv = found.setdefault(ip, {"ip": ip, "observed": False, "services": {}})
        if tv.get("cast_id") and cfg.get("cast_id") and tv["cast_id"] != cfg["cast_id"]:
            tv["identity_conflict"] = True
            continue
        tv.update(device=alias, registry_sources=cfg.get("sources", []))
        for field in ("model", "name"):
            tv.setdefault(field, cfg.get(field))
    return {"devices": list(found.values()), "untrusted": True}
