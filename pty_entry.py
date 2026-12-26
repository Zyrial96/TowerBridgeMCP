"""PID 1 in an empty, networkless disposable container. PTY bridge only."""

import os
import pty
import select
import sys
import time
import termios

rd, wr = os.pipe()
child, fd = pty.fork()
if child == 0:
    attrs = termios.tcgetattr(0)
    attrs[3] &= ~termios.ECHO
    termios.tcsetattr(0, termios.TCSANOW, attrs)
    os.write(wr, b"1")
    os.close(wr)
    os.close(rd)
    os.chdir("/tmp")
    os.execve(
        "/bin/sh",
        ["sh", "-i"],
        {
            "PATH": "/bin:/usr/bin:/usr/local/bin",
            "HOME": "/tmp",
            "PS1": "$ ",
            "TERM": "dumb",
        },
    )
os.close(wr)
if not os.read(rd, 1):
    sys.exit(1)
os.close(rd)
until = time.monotonic() + 120
left = 262144
while time.monotonic() < until:
    ready, _, _ = select.select([0, fd], [], [], 0.25)
    if fd in ready:
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b""
        if not data:
            sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
        left -= len(data)
        if left < 0:
            sys.exit(125)
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    if 0 in ready:
        data = os.read(0, 4096)
        if not data:
            sys.exit(0)
        os.write(fd, data)
sys.exit(124)
