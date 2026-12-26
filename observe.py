"""Bounded local acceptance run. No model calls, no off-host log shipping."""

import json
import time
import urllib.request
from pathlib import Path

state = Path("/state/observation.json")
url = "http://127.0.0.1:8764/mcp"
auth = Path("/run/access.env").read_text().strip()


def request(name, args):
    payload = dict(
        jsonrpc="2.0", id=1, method="tools/call", params=dict(name=name, arguments=args)
    )
    req = urllib.request.Request(
        url,
        json.dumps(payload).encode(),
        {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": auth,
        },
    )
    with urllib.request.urlopen(req, timeout=32) as resp:
        return json.load(resp)["result"]["structuredContent"]


def ready():
    with urllib.request.urlopen("http://127.0.0.1:8765/readyz", timeout=3) as resp:
        return resp.status == 200 and resp.read(32).strip() == b"ready"


def main():
    report = (
        json.loads(state.read_text())
        if state.exists()
        else {"started": int(time.time()), "samples": []}
    )
    while not report.get("finished"):
        now = int(time.time())
        if report["samples"]:
            due = report["samples"][-1]["time"] + 300
            if due > now:
                time.sleep(min(300, due - now))
                continue
        row = dict(time=now)
        try:
            row["tunnel"] = ready()
        except Exception:
            row["tunnel"] = False
        try:
            devices = request("list_devices", {"fresh": True})
            row["mac"] = devices["mac"]["online"]
            row["mac_error"] = devices["mac"].get("error") == "unavailable"
            core = request("device_status", {"device": "core", "fresh": True})["data"]
            row["tower"] = "docker" in core["tower"]
            row["gateway"] = core["hermes"]["gateway"].get("service") == "active"
        except Exception:
            row["incomplete"] = True
        report["samples"].append(row)
        if now - report["started"] >= 86400 or len(report["samples"]) >= 300:
            report["finished"] = int(time.time())
        tmp = state.with_suffix(".new")
        tmp.write_text(json.dumps(report, separators=(",", ":")))
        tmp.replace(state)


if __name__ == "__main__":
    main()
