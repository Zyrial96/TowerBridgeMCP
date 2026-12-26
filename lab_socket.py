import json
import os
import socket
from lab import Lab

MAX_LINE = 1500000

path = "/ipc/lab"
os.umask(0o077)
lab = Lab("/data")
with socket.socket(socket.AF_UNIX) as sock:
    if os.path.exists(path):
        os.unlink(path)
    sock.bind(path)
    sock.listen(12)
    sock.settimeout(.1)
    while True:
        lab.maintain()
        try:
            client, _ = sock.accept()
        except TimeoutError:
            continue
        with client:
            client.settimeout(2)
            try:
                line = client.makefile("rb").readline(MAX_LINE+2)
                if line.endswith(b"\n") and len(line) <= MAX_LINE+1:
                    client.sendall(json.dumps(lab.handle(json.loads(line))).encode()+b"\n")
            except (OSError, ValueError, RecursionError):
                pass
