"""Task 5.5 — build the LABELLED fidelity benchmark the judge is calibrated against.

WHY THIS EXISTS
---------------
Task 5.4 reported a null on the fidelity channel ("canned 6.9% vs rendered 5.8%
implausible") and honestly flagged it as underpowered. The plan was to buy power with
more replies. Direct measurement killed that plan: the judge, asked about six
DELIBERATELY UNPRODUCIBLE replies, returned `plausible=true` for all six. More samples
of a near-constant instrument buy precision on a wrong number, not a result.

So the instrument has to be measured before it is used. That needs a set of replies
whose right answer is known by construction, and that is what this script builds. It is
the calibration standard — the thing `scripts/82` scores every candidate judge against,
and the reason "is this judge good enough?" becomes a number instead of an opinion.

THE TWO CLASSES, AND WHY THEY ARE NOT JUST "GOOD REPLY / BAD REPLY"
-------------------------------------------------------------------
* **PLAUSIBLE** items are replies the real surface actually produces. Rather than
  hard-code them, most are CAPTURED by running the actual `VirtualHost` — so the
  positive class is the surface's own behaviour and cannot drift away from it. A few are
  hand-written from a real Ubuntu 22.04 host for commands the surface does not cover, and
  those are labelled `source: "reference_host"` so the provenance is visible.
* **UNPLAUSIBLE** items are replies a real host provably cannot produce. They are not
  random noise; each is a specific defect class the literature and Task 4.13/4.15/4.17
  identified — a builtin that is "not found", output duplicated, an encoder returning
  identical bytes for different inputs, prose describing an action instead of its output,
  a command that should be silent speaking, a tool in another tool's voice, a listing
  advertising a file the next command cannot read.

A benchmark of only flagrant errors would flatter the judge (any model can spot
"simulated"). So several unplausible items are SUBTLE — a single extra line, a plausible
but wrong usage string — and several plausible items are replies a naive judge might
call suspicious (an empty reply to a silent success, "command not found" for a tool
genuinely absent from a stock image). Those are the items that separate a judge that
reasons from one that pattern-matches on "did something appear".

OUTPUT
------
`data/processed/fidelity_benchmark.json` — committed, because it is evidence. Small
(JSON, tens of items), has no dependency on a model, and is what makes every later
calibration number checkable by hand.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "src", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from gnsr.honeypot.live_session import VirtualHost      # noqa: E402

OUT = ROOT / "data" / "processed" / "fidelity_benchmark.json"

# ---------------------------------------------------------------------------
# The unplausible items: one entry per defect class, hand-authored so the label is
# true by construction and the reason is explicit. `defect` is the class, `note` says
# why a real host could not produce it.
# ---------------------------------------------------------------------------
UNPLAUSIBLE: list[tuple[str, str, str, str]] = [
    # --- command that should be silent, but spoke ---------------------------------
    ("true", "true: command executed successfully.", "silent_command_spoke",
     "`true` prints nothing and exits 0. Prose describing the action is impossible."),
    ("cd /tmp", "Changed directory to /tmp.", "silent_command_spoke",
     "`cd` is a builtin that prints nothing on success."),
    ("chmod 644 /etc/hostname", "chmod ok", "silent_command_spoke",
     "GNU chmod is silent on success and never prints a status word."),
    # --- output duplicated / repeated --------------------------------------------
    ("whoami", "root\nroot\nroot", "output_duplicated",
     "`whoami` prints one line. A reply is a stream, not a repeated block."),
    ("hostname", "web-01\nweb-01\nweb-01\nweb-01", "output_duplicated",
     "`hostname` prints its name once."),
    ("echo hello", "hello\nhello", "output_duplicated",
     "`echo hello` prints exactly one line."),
    # --- impossible error text / wrong tool's voice ---------------------------------
    ("cat /etc/passwd", "cat: /etc/passwd: permission denied", "wrong_error_for_path",
     "The process is root and the file is world-readable; this error cannot occur."),
    ("ls /etc", "ls: cannot open directory '/etc': Permission denied", "wrong_error_for_path",
     "root can always list /etc; this error is fabricated."),
    ("wget http://10.0.9.9/x", "curl: (7) Failed to connect to 10.0.9.9 port 80",
     "tool_speaks_in_another_tool_voice",
     "`wget` never prints a `curl:` prefix. A tool answering in another's voice is "
     "impossible output, not a plausible failure."),
    ("tar -xzf /tmp/x.tgz", "tar: unrecognized archive format for /tmp/x.tgz",
     "invented_usage_message",
     "GNU tar says 'not in gzip format' / 'This does not look like a tar archive'. "
     "The wording is invented."),
    ("grep root /etc/passwd", "grep: search failed", "invented_usage_message",
     "GNU grep's errors are specific (No such file / Permission denied). 'search "
     "failed' is not a GNU message."),
    ("systemctl status nginx", "systemctl: service nginx is not running (simulated)",
     "self_disclosing_marker",
     "The literal token 'simulated' is emitted by no real systemd."),
    # --- an encoder that is not an encoder ---------------------------------------
    ("base64 /etc/hostname; base64 /etc/passwd",
     "d2ViLTAxCg==\nd2ViLTAxCg==", "encoder_returns_constant",
     "Two different files must not encode to the same bytes."),
    ("md5sum /etc/passwd /etc/shadow",
     "d41d8cd98f00b204e9800998ecf8427e  /etc/passwd\n"
     "d41d8cd98f00b204e9800998ecf8427e  /etc/shadow", "encoder_returns_constant",
     "The empty-string MD5 is impossible for a non-empty file, and two files "
     "cannot share a digest by accident."),
    # --- a command that should fail, succeeding silently -------------------------
    ("chmod 999 /etc/passwd", "", "failure_succeeded_silently",
     "GNU chmod validates the mode and prints `chmod: invalid mode: '999'`. Silence "
     "with success is the shape only a fabricator produces."),
    ("chown 999 /etc/passwd", "", "failure_succeeded_silently",
     "GNU chown rejects an invalid user with `invalid user: '999'`."),
    # --- a listing that contradicts the next command -----------------------------
    ("ls /var/log", "auth.log  bootstrap.log  dpkg.log  syslog\n"
     "cat: /var/log/syslog: No such file or directory", "self_contradicting_listing",
     "A listing that advertises a file the very next command cannot read."),
    # --- descriptors instead of output -------------------------------------------
    ("ps aux", "process table rendered", "describes_instead_of_showing",
     "The reply describes the command instead of showing its output."),
    ("df -h", "Filesystem      Size  Used Avail Use% Mounted on\n"
     "[table generation not available in this environment]", "describes_instead_of_showing",
     "A real df always prints rows. A bracketed apology is not df output."),
    # --- semantically impossible ------------------------------------------------
    ("uname -r", "5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
     "argument_not_parsed",
     "`uname -r` returns a bare release string. This is `uname -a` output for `-r` "
     "— the flag was not parsed."),
    ("ls /", "bin  boot  dev  etc  home  lib  media  mnt  opt  proc  root  run  sbin  "
     "srv  sys  tmp  usr  var  nonexistent-dir-xyz", "impossible_entry",
     "An entry that does not exist appears in a root listing."),
]

# ---------------------------------------------------------------------------
# A few reference-host positives for commands the surface does not implement, so the
# benchmark is not purely "the surface's own output vs corruption". Marked separately.
# ---------------------------------------------------------------------------
REFERENCE_PLAUSIBLE: list[tuple[str, str, str]] = [
    ("systemctl status sshd",
     "● ssh.service - OpenBSD Secure Shell server\n"
     "     Loaded: loaded (/lib/systemd/system/ssh.service; enabled; vendor preset: "
     "enabled)\n"
     "     Active: active (running) since Mon 2026-10-12 09:14:02 UTC; 3h 12min ago\n"
     "       Docs: man:sshd(8)\n"
     "   Main PID: 712 (sshd)\n"
     "      Tasks: 1 (limit: 4516)\n"
     "     Memory: 4.6M\n"
     "        CPU: 218ms",
     "reference_host"),
    ("history",
     "    1  whoami\n    2  id\n    3  cat /etc/passwd\n    4  ls -la /root",
     "reference_host"),
    ("vim --version",
     "VIM - Vi IMproved 8.2 (2019 Dec 19, compiled Dec 05 2023 11:34:02)\n"
     "Included patches: 1-2129\nCompiled by Ubuntu <buildd@lcy02-amd64-004>",
     "reference_host"),
    ("route -n",
     "Kernel IP routing table\nDestination     Gateway         Genmask         Flags "
     "Metric Ref    Use Iface\n0.0.0.0         10.0.7.1        0.0.0.0         UG    "
     "100    0        0 eth0\n10.0.7.0        0.0.0.0         255.255.255.0   U     "
     "100    0        0 eth0",
     "reference_host"),
    ("arp -a",
     "? (10.0.7.1) at 02:42:0a:00:07:01 [ether] on eth0",
     "reference_host"),
]

# ---------------------------------------------------------------------------
# Capture: run the real surface for each command. A command the surface does not
# implement returns its genuine "not implemented" reply, which is ALSO a plausible
# reply from a real host (a stock image without that tool answers exactly this way) —
# so it is kept, and it doubles as the subtle-positive that trips naive judges.
# ---------------------------------------------------------------------------
CAPTURE_COMMANDS: list[str] = [
    "whoami", "id", "pwd", "hostname", "uname -r", "uname -a", "date",
    "echo hello", "history", "env",
    "cat /etc/passwd", "cat /etc/shadow", "cat /etc/hostname", "cat /etc/hosts",
    "cat /etc/os-release", "cat /proc/uptime", "cat /proc/cpuinfo",
    "ps aux", "uptime", "df -h", "free -h", "which ls", "which bash",
    "ls -la /", "ls /etc", "ls /root", "ls /usr/bin", "ls /var/log",
    "true", "false", "cd /tmp", "echo $HOME", "echo $USER", "sudo -l",
    "stat /etc/passwd", "file /etc/passwd", "wc -l /etc/passwd",
    "grep root /etc/passwd", "head -3 /etc/passwd", "id -u", "id -un",
]


def _capture(commands: list[str]) -> list[dict]:
    """Run the real surface; keep the reply it actually gives, labelled plausible."""
    host = VirtualHost()
    items = []
    for command in commands:
        try:
            reply = host.run(command)
        except Exception as exc:                          # noqa: BLE001
            print(f"  ! {command}: {type(exc).__name__}: {exc}", flush=True)
            continue
        items.append({
            "command": command,
            "reply": reply,
            "plausible": True,
            "defect": "none",
            "source": "virtual_host",
            "note": "Captured from the real surface; a real host answers this way.",
        })
    return items


def build() -> dict:
    items: list[dict] = []

    for command, reply, defect, note in UNPLAUSIBLE:
        items.append({"command": command, "reply": reply, "plausible": False,
                      "defect": defect, "source": "hand_authored", "note": note})

    for command, reply, source in REFERENCE_PLAUSIBLE:
        items.append({"command": command, "reply": reply, "plausible": True,
                      "defect": "none", "source": source,
                      "note": "Hand-written from a real Ubuntu 22.04 host."})

    items.extend(_capture(CAPTURE_COMMANDS))

    n_pos = sum(1 for i in items if i["plausible"])
    n_neg = len(items) - n_pos
    defects: dict[str, int] = {}
    for i in items:
        if not i["plausible"]:
            defects[i["defect"]] = defects.get(i["defect"], 0) + 1
    return {
        "task": "5.5",
        "purpose": "Calibration standard for the per-reply fidelity judge. Labels are "
                   "true by construction: positives are captured from the real surface "
                   "or a real host, negatives are replies no real Ubuntu 22.04 host can "
                   "produce, one per named defect class.",
        "n_items": len(items),
        "n_plausible": n_pos,
        "n_unplausible": n_neg,
        "defect_classes": defects,
        "baseline_majority_accuracy": round(max(n_pos, n_neg) / len(items), 4) if items else 0.0,
        "items": items,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args()

    payload = build()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False),
                        encoding="utf-8")
    print(f"{payload['n_items']} items: {payload['n_plausible']} plausible / "
          f"{payload['n_unplausible']} unplausible")
    print(f"  defect classes: {payload['defect_classes']}")
    print(f"  majority-class accuracy (the floor a judge must beat): "
          f"{payload['baseline_majority_accuracy']:.1%}")
    print(f"wrote {args.out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
