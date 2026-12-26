"""Line-oriented lab console. No command parser, external programs or file I/O."""
import os
import sys
import time

HELP = "pwd | date | echo TEXT | uname | id | whoami | cd / | cd /tmp | help | exit"


def execute(line):
    if line == "pwd":
        return os.getcwd()
    if line == "date":
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if line == "echo" or line.startswith("echo "):
        return line[5:]
    if line == "uname":
        system = os.uname()
        return f"{system.sysname} {system.machine}"
    if line == "id":
        return f"uid={os.geteuid()} gid={os.getegid()}"
    if line == "whoami":
        # Docker runs under a numeric UID without a passwd entry.
        return str(os.geteuid())
    if line in ("cd /", "cd /tmp"):
        os.chdir("/" if line == "cd /" else "/tmp")
        return os.getcwd()
    if line == "help":
        return HELP
    return "denied"


def main():
    remaining = 128 * 1024
    for _ in range(512):
        raw = sys.stdin.buffer.readline(4097)
        if not raw:
            return 0
        if len(raw) > 4096:
            print("line limit")
            return 2
        line = raw.decode("utf-8").removesuffix("\n").removesuffix("\r")
        if line == "exit":
            return 0
        answer = execute(line) if line.isprintable() else "denied"
        data = (answer + "\n").encode()
        if len(data) > remaining:
            break
        remaining -= len(data)
        sys.stdout.buffer.write(data)
    print("session limit")
    return 2


if __name__ == "__main__":
    sys.exit(main())
