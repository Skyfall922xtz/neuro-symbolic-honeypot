#!/usr/bin/env python3
"""Hold ONE interactive SSH session against the honeypot, and drive it command by command.

WHY THIS EXISTS
---------------
`ssh honeypot@host 'cmd'` takes the server's EXEC path. In `ssh_server._exec_once()`:

    engine = engine_factory()          # a FRESH engine per connection
    turn = engine.process(command)     # exactly ONE turn
    ...engine discarded

So every exec connection is `turns=1` and all session state is thrown away. Measured on a
live 61-command engagement: **83 of 83 sessions were `transport="ssh-exec"` with `turns=1`**,
and `active_sessions` was always 0.

The ADAPTIVE deception does not exist on that path. The session posture (benign ->
suspicious -> malicious), the accumulated belief, the renderer's per-session budget, and the
deny-then-lure sequence all live in ONE `LiveSessionEngine` that persists across turns. That
is the other branch of the same handler:

    engine = engine_factory()
    while turns < max_turns and not engine.closed:
        ...engine.process(line)...

This driver holds that session, so the deception you built is the deception you measure.

USAGE
-----
Interactive — type commands, read replies:

    python session_driver.py --key ~/.ssh/gnsr_honeypot_client

Scripted — one command per line on stdin, replies on stdout:

    printf 'id\ncat /etc/shadow\nuname -a\n' \
      | python session_driver.py --key ~/.ssh/gnsr_honeypot_client

Agent / programmatic — start it once and keep it alive; write ONE command per line to its
stdin and read ONE reply block per line from its stdout. Because the SSH session lives inside
this process, every command shares one engine and the turn counter climbs.

Requires only the Python standard library (pty/select). Runs on the guest.

Note: `--raw` prints the unedited stream (echo, CR/LF, prompts) which is what you want when
the transcript itself is the evidence.
"""

from __future__ import annotations

import argparse
import os
import pty
import re
import select
import subprocess
import sys
import time

# The honeypot renders bash's \u@\h:\w\$ — e.g. `root@web-01:~# ` with NO trailing newline.
PROMPT = re.compile(rb"[\w.\-]+@[\w.\-]+:[^\r\n]*[#$] ")


def _drain(master: int, timeout: float, want_prompt: bool) -> bytes:
    """Read until the prompt reappears (or the timeout expires)."""
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        ready, _, _ = select.select([master], [], [], 0.2)
        if not ready:
            if buf and want_prompt:
                continue          # keep waiting for the prompt
            if buf:
                break
            continue
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if want_prompt:
            matches = list(PROMPT.finditer(buf))
            if matches and (len(buf) - matches[-1].end()) <= 3:
                break
    return buf


def _clean(chunk: bytes, command: bytes | None) -> str:
    """Strip the echoed command and the trailing prompt, normalise line endings."""
    text = chunk.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    # drop a leading echo of the command we just sent
    if command is not None and lines and lines[0].strip() == command.decode("utf-8", "replace").strip():
        lines = lines[1:]
    # drop a trailing prompt fragment
    while lines and PROMPT.search(lines[-1].encode()) and not lines[-1].strip().rstrip("#$").strip():
        lines.pop()
    if lines and PROMPT.search(lines[-1].encode()):
        lines[-1] = PROMPT.sub("", lines[-1].encode()).decode("utf-8", "replace")
    return "\n".join(lines).strip("\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="Hold one interactive SSH session against the honeypot.")
    ap.add_argument("--host", default="192.168.198.1")
    ap.add_argument("--port", default="2222")
    ap.add_argument("--user", default="honeypot")
    ap.add_argument("--key", required=True, help="client private key (e.g. ~/.ssh/gnsr_honeypot_client)")
    ap.add_argument("--timeout", type=float, default=25.0, help="per-command read timeout, seconds")
    ap.add_argument("--startup", type=float, default=12.0, help="seconds to wait for the banner")
    ap.add_argument("--raw", action="store_true", help="print the unedited stream (echo, CRLF, prompts)")
    ap.add_argument("--quiet", action="store_true", help="suppress the banner/preamble on stdout")
    args = ap.parse_args()

    cmd = [
        "ssh", "-tt",
        "-p", str(args.port),
        "-i", os.path.expanduser(args.key),
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        f"{args.user}@{args.host}",
    ]

    master, slave = pty.openpty()
    proc = subprocess.Popen(
        cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True,
        preexec_fn=os.setsid if hasattr(os, "setsid") else None,
    )
    os.close(slave)

    try:
        banner = _drain(master, args.startup, want_prompt=True)
        if args.raw:
            sys.stdout.buffer.write(banner)
            sys.stdout.flush()
        elif not args.quiet:
            sys.stderr.write("[session_driver] one SSH session held; turns accumulate from here\n")
            sys.stderr.write(_clean(banner, None)[:400] + "\n")
            sys.stderr.flush()

        interactive = sys.stdin.isatty()
        while True:
            if interactive:
                try:
                    line = input()
                except EOFError:
                    break
            else:
                line = sys.stdin.readline()
                if not line:
                    break
                line = line.rstrip("\n")
            if line.strip() in ("exit", "logout"):
                break

            os.write(master, line.encode("utf-8") + b"\n")
            chunk = _drain(master, args.timeout, want_prompt=True)
            if args.raw:
                sys.stdout.buffer.write(chunk)
            else:
                print(_clean(chunk, line.encode("utf-8")))
            sys.stdout.flush()

            if proc.poll() is not None:
                sys.stderr.write("[session_driver] session ended by the server\n")
                break
    finally:
        try:
            os.write(master, b"exit\n")
        except OSError:
            pass
        try:
            proc.terminate()
        except Exception:
            pass
        os.close(master)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
