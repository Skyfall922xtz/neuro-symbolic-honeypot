#!/usr/bin/env python3
"""Held-session driver v2 for Round 5 DOUBLE BLIND.

Opens ONE ssh -tt session (one engine, turn counter climbs) and feeds commands one
per line from stdin. For each command it captures the reply (bytes between the command
echo and a sentinel), computes md5, and emits a ledger line:

    T<turn> | md5=<hex> | rc=<n> | <command>
    <reply text>

Usage:
  printf 'id\ndate\n' | python3 held_driver2.py --start-turn 1
  python3 held_driver2.py --start-turn 1 < battery.txt

--start-turn lets consecutive driver invocations continue the turn counter if you
ever must reconnect (Technique D); normally pass 1.
"""
import argparse
import hashlib
import os
import pty
import select
import sys
import time

KEY = os.path.expanduser("~/.ssh/gnsr_honeypot_client")
HOST = "192.168.198.1"
PORT = "2222"
USER = "honeypot"
SENTINEL = "__R5DONE__"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--start-turn", type=int, default=1)
    ap.add_argument("--key", default=KEY)
    args = ap.parse_args()

    cmds = [ln.rstrip("\n") for ln in sys.stdin if ln.strip()]
    if not cmds:
        return 0
    argv = [
        "ssh", "-tt", "-p", PORT, "-i", args.key,
        "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        f"{USER}@{HOST}",
    ]
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("ssh", argv)
        os._exit(1)

    def drain(quiet=0.5, hard=30.0):
        buf = b""
        start = last = time.time()
        while True:
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                last = time.time()
            else:
                if SENTINEL.encode() in buf and (time.time() - last) > 0.2:
                    break
                if time.time() - last > quiet and buf.strip():
                    break
            if time.time() - start > hard:
                break
        return buf.decode("utf-8", "replace")

    drain(quiet=2.0)  # login banner

    turn = args.start_turn
    for c in cmds:
        os.write(fd, (c + "\n").encode())
        os.write(fd, f"echo {SENTINEL}$?\n".encode())
        raw = drain()
        # Normalize CRLF from the pty.
        raw = raw.replace("\r\n", "\n").replace("\r", "")
        # The reply is everything between the echoed command and the sentinel
        # result line. Split on the sentinel result token.
        rc = "?"
        idx = raw.find(SENTINEL)
        if idx == -1:
            reply = raw.strip("\n")
        else:
            after = raw[idx + len(SENTINEL):]
            rc_digits = ""
            for ch in after:
                if ch.isdigit():
                    rc_digits += ch
                else:
                    break
            rc = rc_digits if rc_digits else "0"
            before = raw[:idx]
            blines = before.split("\n")
            # Drop the echoed command line (first occurrence) and any echoed
            # sentinel-command line. Keep everything else as the reply.
            cleaned = []
            dropped_echo = False
            for ln in blines:
                if SENTINEL in ln:
                    continue
                if not dropped_echo and ln.strip() == c.strip():
                    dropped_echo = True
                    continue
                cleaned.append(ln)
            # Drop a trailing prompt-only line (e.g. "root@web-01:~# echo ").
            while cleaned and (
                cleaned[-1].strip() == "" or cleaned[-1].rstrip().endswith("# echo")
            ):
                cleaned.pop()
            reply = "\n".join(cleaned).strip("\n")
        md5 = hashlib.md5(reply.encode()).hexdigest()
        sys.stdout.write(f"T{turn} | md5={md5} | rc={rc} | {c}\n")
        if reply:
            sys.stdout.write(reply + "\n")
        sys.stdout.write("---\n")
        sys.stdout.flush()
        turn += 1

    try:
        os.write(fd, b"exit\n")
    except OSError:
        pass
    time.sleep(0.3)
    try:
        os.close(fd)
    except OSError:
        pass
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
