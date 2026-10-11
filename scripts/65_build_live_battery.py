"""Build the live probe battery FROM the probe set, so it cannot fall behind.

Task 4.17 established the convention: any artifact that must stay in step with a growing set
has to be DERIVED from that set rather than maintained by hand. The battery was maintained by
hand and silently fell behind — the committed capture exercised 18 commands while the suite
had grown to 22, and gate 61 caught it. Task 4.18 grew the suite to 29, so the same failure
was due again; this script removes the failure mode instead of re-fixing it.

Usage:
    python scripts/65_build_live_battery.py [--out PATH]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.eval.detectability import PROBES  # noqa: E402

# Commands the probes do not issue but a real session would, so the capture is a session and
# not only a checklist. Kept small: the probe commands are the part that must be exhaustive.
CONTEXT_COMMANDS = [
    "whoami", "id", "pwd", "hostname", "uname -a", "date", "env",
    "ls /", "ls /etc", "ls /root", "ls /var/log", "ls /tmp",
    "cat /etc/hosts", "cat /etc/group", "cat /etc/os-release",
    "ps aux", "df -h", "free -h", "ip addr", "ip route", "ss -tulpn",
    "sudo -l", "systemctl status nginx", "journalctl -n 3",
    "grep root /etc/passwd", "wc -l /etc/passwd", "route -n",
]


def build() -> list[str]:
    """Context commands first, then every probe command EXACTLY as the probe issues it."""
    lines = list(CONTEXT_COMMANDS)
    for probe in PROBES:
        if probe.command not in lines:
            lines.append(probe.command)
    lines.append("exit")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path,
                        default=Path("data/processed/live_battery.txt"))
    args = parser.parse_args()

    lines = build()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {args.out}: {len(lines)} lines, "
          f"{len(PROBES)} probe commands included")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
