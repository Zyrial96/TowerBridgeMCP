"""Shared policy for the restricted Hermes endpoint."""

import re
from pathlib import Path
from pwd import getpwnam

try:
    HOME = Path(getpwnam("hermes").pw_dir) / ".hermes"
except KeyError:
    HOME = Path.home() / ".hermes"
WORK = HOME / "maintenance/towerbridge"

PEM = re.compile(
    r"-----BEGIN [^-\n]*PRIVATE KEY-----.*?(?:-----END [^-\n]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
SECRET = re.compile(r"""(?ix)
\b(https?://|\w+://)[^/\s@]+@|
(?:\b\d{6,}:[\w-]{25,}|sk-[\w-]{12,}|gh[pousr]_[\w-]+|AKIA[A-Z0-9]{16}|eyJ[\w-]+\.[\w.-]+)|
(?:bearer|basic)\s+[\w./=+-]+|
(?<![\w-])(?:[\w-]*(?:password|passwd|secret|token|apikey|access[_-]?id|auth|credentials|api[_-]?secret|api[_-]?key|api[_-]?token|bot[_-]?token|authorization|cookie|credential|database_url|private_key|signature|sessionid|access_key|client_key|dsn|pwd))["']?\s*[:=]\s*[^\r\n]+|
(?<![\w])[A-Za-z0-9+/=_-]{36,}(?![\w])
""")


def clean(value):
    return SECRET.sub("[MASKED]", PEM.sub("[MASKED]", value))
