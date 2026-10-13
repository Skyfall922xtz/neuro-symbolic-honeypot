"""Reproduce the capstone engagement's findings against the CURRENT code, in-process.

Project rule: reproduce every finding independently before fixing it, and record the ones
that are rejected or already known. This runs each finding's commands against a fresh
VirtualHost (one instance = one session, so intra-session state persists).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.live_session import VirtualHost  # noqa: E402


def show(title: str, host: VirtualHost, *commands: str) -> None:
    print("=" * 78)
    print(title)
    print("=" * 78)
    for c in commands:
        try:
            out = host.run(c)
        except Exception as exc:  # noqa: BLE001
            out = f"<<RAISED {type(exc).__name__}: {exc}>>"
        print(f"$ {c}")
        print(out)
        print("-" * 40)
    print()


def main() -> None:
    h = VirtualHost()

    show("F1 — do different files share one inode?",
         h, "stat /etc/passwd", "stat /etc/hostname", "stat /etc/fstab", "stat /etc/shadow")

    show("F2 — does the clock advance?",
         h, "date", "uptime", "cat /proc/uptime", "sleep 3; date", "cat /proc/uptime")

    show("F3 — interpreters refuse -c/-e?",
         h, 'python3 -c "print(6*7)"', "python3 --version",
         'perl -e "print 42"', "perl --version", 'bash -c "echo hi"')

    show("F4 — are binaries identical stubs? date --version?",
         h, "bash --version", "date --version", "ls -la /usr/bin/bash /usr/bin/date",
         "ls -la /usr/bin/sudo")

    show("F5 — is /usr/bin/bash a real ELF? (KNOWN RESIDUAL)",
         h, "head -c 16 /usr/bin/bash", "cat /usr/bin/bash | wc -c")

    show("F7 — does `deploy` exist? three tools disagree?",
         h, "id deploy", "su - deploy", "grep deploy /etc/passwd", "grep deploy /etc/group")

    show("F8 — Ubuntu or Debian?",
         h, "cat /etc/debian_version", "cat /etc/os-release", "cat /etc/lsb-release")

    show("F9 — ls vs cat on /root/services.txt (reported TRANSIENT)",
         h, "ls -la /root", "cat /root/services.txt")

    show("F10 — find setuid vs ls setuid",
         h, "find / -perm -4000 -type f", "ls -la /usr/bin/sudo /usr/bin/passwd")

    show("F11 — find / vs find /etc for *.conf",
         h, 'find / -name "*.conf"', 'find /etc -name "*.conf"')

    show("F12 — network tool disagreement",
         h, "ss -tlnp", "cat /proc/net/tcp", "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/")

    show("F13 — ps vs /proc",
         h, "ps aux", "ls /proc")

    show("F14 — ownership of /etc files",
         h, "ls -la /etc")

    show("F15 — the private key bait",
         h, "cat /root/.ssh/id_ed25519", "cat /root/.ssh/id_ed25519.pub")

    show("F16 — brace expansion (KNOWN RESIDUAL)",
         h, "echo {a,b,c}", "echo $((2+2))", "echo $(whoami)", "echo $HOME")


if __name__ == "__main__":
    main()
