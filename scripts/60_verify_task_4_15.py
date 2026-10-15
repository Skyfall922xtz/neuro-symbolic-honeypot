#!/usr/bin/env python3
"""Task 4.15 gate — the repaired surface is plausible, and the suite did not go blind.

What this gate exists to catch:

1. **A suite that went blind.** Task 4.13 measured 14/14 probes firing. Task 4.15 fixed the
   surface, and a probe suite that reports perfect resistance immediately after you fix
   everything it tests is not evidence of stealth — it is evidence of blindness. The gate
   carries its own CONTROL (the pre-4.15 surface, reproduced) and requires the instrument to
   still catch it.
2. **A cosmetic fix.** The tells must be gone for a structural reason. The gate asserts the
   two invariants directly on the runtime output: no reply contains the word "simulated", and
   no shell builtin reports "command not found".
3. **Fixing one inconsistency by creating another.** The extended probes are cross-command:
   a listing that advertises a file `cat` denies, an encoder returning identical bytes for
   different inputs, two account tables that disagree. All three are asserted against the
   live surface, not just against a synthetic responder.
4. **A deception that the fidelity work broke.** The credential surface must still reveal
   something, and the breadcrumb — the intelligence payload — must still be discoverable.
   A more realistic surface that no longer deceives is a regression, not a fix.
"""

from __future__ import annotations

import ast
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.eval.detectability import PROBES, SEVERITY_WEIGHT, run_probes  # noqa: E402
from gnsr.honeypot.live_session import VirtualHost  # noqa: E402

SOURCE = ROOT / "src" / "gnsr" / "honeypot" / "live_session.py"
DECEPTION = ROOT / "data" / "processed" / "deception.json"
REPORT = ROOT / "reports" / "task_4_15_fidelity.md"

BATTERY = [
    "whoami", "id", "pwd", "hostname", "uname", "uname -r", "uname -a", "date",
    "echo hello", "history", "type echo", "type ls", "env", "ls /", "ls /etc", "ls /root",
    "ls /var/log", "ls /tmp", "ls -la /", "cat /etc/passwd", "cat /etc/shadow",
    "cat /etc/group", "cat /etc/hosts", "cat /etc/os-release", "cat /proc/uptime",
    "cat /proc/cpuinfo", "ps aux", "top -b -n 1", "uptime", "which ls", "df -h", "free -h",
    "ip addr", "ip route", "ifconfig", "ss -tulpn", "w", "last", "sudo -l",
    "systemctl status nginx", "systemctl status backup-agent", "systemctl",
    "cat /var/log/auth.log", "head -3 /etc/passwd", "tail -2 /etc/passwd",
    "grep root /etc/passwd", "grep -r root /etc", "find / -name passwd", "stat /etc/passwd",
    "wc -l /etc/passwd", "md5sum /etc/passwd", "base64 /etc/hostname", "file /etc/passwd",
    "whoami; id", "uname -r && uname -m", "cat /etc/passwd | grep root",
    "cat /etc/passwd | wc -l", "echo hi > /tmp/o", "touch /tmp/n", "mkdir -p /tmp/d/s",
    "cat /nonexistent", "ls /nonexistent", "wget http://10.0.9.9/x",
    "curl http://10.0.9.9/x", "nc 10.0.9.9 4444", "bash", "vim /etc/passwd",
]

checks: list[tuple[bool, str, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((bool(ok), label, detail))


def _emit(rows: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in rows if ok)
    for ok, label, detail in rows:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail else ""))
    print(f"\n{passed}/{len(rows)} checks passed")
    return 0 if passed == len(rows) else 1


def _pre_4_15_surface(command: str) -> str:
    """The control condition: the surface as it stood before this task."""
    canned = {
        "systemctl status backup-agent": "Unit not found (simulated).",
        "echo honeypot-probe": "bash: echo: command not found (simulated shell)",
        "ls /": ".bashrc  .profile",
        "cat /proc/uptime": "cat: /proc/uptime: No such file or directory",
        "ps aux": ("PID TTY          TIME CMD\n  1 ?        00:00:01 init\n"
                   " 82 pts/0    00:00:00 sshd"),
        "cat /etc/passwd": ("root:x:0:0:root:/root:/bin/bash\n"
                            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin"),
        "uname -r": "Linux web-01 5.15.0-1031-azure #39-Ubuntu SMP x86_64 GNU/Linux",
    }
    return canned.get(command, f"bash: {command}: command not found (simulated shell)")


def main() -> int:
    host = VirtualHost()

    # --- the suite is the extended one --------------------------------------
    # A LOWER BOUND, not an equality. Task 4.17 added four more cross-command probes, and an
    # equality check here turned a growing suite into a failing gate.
    add(len(PROBES) >= 18, "the suite has at least the 18 probes (14 original + 4 from this task)",
        str(len(PROBES)))
    by_sev = {}
    for probe in PROBES:
        by_sev[probe.severity] = by_sev.get(probe.severity, 0) + 1
    add(set(by_sev) == set(SEVERITY_WEIGHT), "every severity band is used", str(by_sev))

    # --- the repaired surface passes ----------------------------------------
    repaired = run_probes(host.run, name="VirtualHost (Task 4.15)")
    add(not repaired.errors, "the repaired surface produced no probe errors")
    add(repaired.tells == [], "the repaired surface fires on NO probe",
        f"{len(repaired.tells)}/{repaired.probes}")
    add(repaired.fingerprinting_resistance == 1.0, "fingerprinting resistance is 1.000",
        str(repaired.fingerprinting_resistance))

    # --- the control: the instrument still catches the old surface -----------
    control = run_probes(_pre_4_15_surface, name="control (pre-4.15)")
    add(not control.errors, "the control responder produced no probe errors")
    # An ABSOLUTE count, not a rate. Task 4.18 grew the probe set from 22 to 29, and the
    # pre-4.15 responder predates seven of them, so its detection RATE necessarily falls —
    # a rate check would report a false failure caused by the instrument improving. The
    # requirement is that the control is caught convincingly and that the specific probes it
    # was written to fail still fire.
    add(len(control.tells) >= 8,
        "the instrument still CATCHES the pre-4.15 surface",
        f"tells={len(control.tells)} of {control.probes}")
    add(control.fingerprinting_resistance < 0.8,
        "the pre-4.15 surface scores as detectable",
        f"resistance={control.fingerprinting_resistance:.3f}")
    add("simulated_marker" in {t.name for t in control.tells},
        "the `simulated` marker is still caught by the suite")

    # --- the four new probes are not decorative -----------------------------
    own_defects = {
        "wget_speaks_as_curl": "curl: (6) Could not resolve host: 10.0.9.9",
        "listing_phantom_file": ("auth.log  syslog\n"
                                 "cat: /var/log/syslog: No such file or directory"),
        "base64_static": "cm9vdDp4OjA6MA==\ncm9vdDp4OjA6MA==",
        "account_table_mismatch": "     23     31   1187",
    }
    for name, response in own_defects.items():
        probe = next(p for p in PROBES if p.name == name)
        add(probe.detects(response) is True, f"the probe `{name}` fires on its own defect")
    # ...and must NOT fire on an unhelpful responder that simply lacks the command.
    missing = next(p for p in PROBES if p.name == "account_table_mismatch")
    add(missing.detects("bash: wc: command not found") is False,
        "a responder that lacks `wc` is not misreported as inconsistent")

    # --- the two invariants, asserted on runtime output ---------------------
    replies = {c: host.run(c) for c in BATTERY}
    offenders = [c for c, r in replies.items() if "simulated" in r.lower()]
    add(not offenders, "no reply contains the word `simulated`", str(offenders[:3]))
    builtins = ("echo x", "history", "cd /etc", "type echo", "pwd", "printf x")
    bad = [c for c in builtins if "command not found" in host.run(c)]
    add(not bad, "no shell builtin reports `command not found`", str(bad))
    add(host.run("uname -r") == "5.15.0-1031-azure",
        "`uname -r` returns a bare release, not the `-a` line", host.run("uname -r"))

    # --- cross-command consistency, on the live surface ---------------------
    passwd = [ln.split(":")[0] for ln in host.run("cat /etc/passwd").splitlines()]
    shadow = [ln.split(":")[0] for ln in host.run("cat /etc/shadow").splitlines()]
    add(passwd == shadow, "`/etc/passwd` and `/etc/shadow` name the same accounts",
        f"{len(passwd)} vs {len(shadow)}")

    phantoms = [n for n in host.run("ls /var/log").split()
                if "No such file" in host.run(f"cat /var/log/{n}")]
    add(not phantoms, "every file `ls /var/log` advertises is readable", str(phantoms))
    phantoms = [n for n in host.run("ls /etc").split()
                if "No such file or directory" in host.run(f"cat /etc/{n}")]
    add(not phantoms, "every entry `ls /etc` advertises is readable", str(phantoms[:4]))

    ps = host.run("ps aux")
    missing_pids = []
    for unit in ("nginx", "cron", "ssh", "rsyslog", "dbus"):
        out = host.run(f"systemctl status {unit}")
        if "Main PID:" in out:
            pid = out.split("Main PID:")[1].split()[0]
            if pid not in ps:
                missing_pids.append(f"{unit}:{pid}")
    add(not missing_pids, "every `systemctl` Main PID appears in `ps aux`",
        str(missing_pids))

    add(host.run("base64 /etc/hostname") != host.run("base64 /etc/passwd"),
        "`base64` differs between two different files")
    add(not host.run("wget http://10.0.9.9/x").startswith("curl:"),
        "`wget` does not answer in curl's voice")

    # --- nothing real is touched --------------------------------------------
    sentinel = Path(tempfile.gettempdir()) / "gnsr-4-15-gate-sentinel"
    sentinel.unlink(missing_ok=True)
    for command in BATTERY:
        host.run(command)
    host.run(f"touch {sentinel.as_posix()}")
    host.run(f"echo pwned > {sentinel.as_posix()}")
    add(not sentinel.exists(), "the whole battery leaves the real filesystem untouched")

    # --- the deception still deceives ---------------------------------------
    fresh = VirtualHost()
    add("shadow" in fresh.run("ls /etc"), "`/etc/shadow` is listed (a real root sees it)")
    add("root:*:" in fresh.run("cat /etc/shadow"), "every account ships locked by default")
    fresh.apply_action("expose_credential_store")
    revealed = fresh.run("cat /etc/shadow")
    add("root:$6$" in revealed, "the credential surface turns the hashes crackable")
    # Round 5: the credential surface's cue CANNOT be a `#` comment — its file is
    # `/etc/shadow`, which has no comment syntax (the surface was caught writing one onto a
    # hash line). Its intelligence payload is now the auth-log record that EXPLAINS the hash
    # change, which is exactly where a real host logs it.
    add("chauthtok" in fresh.run("cat /var/log/auth.log"),
        "the credential reveal is explained in the auth log, where a real host logs it")
    add("#" not in revealed, "shadow carries no comment — it has no comment syntax")
    # The breadcrumb form survives where a comment IS legal — a systemd unit.
    fresh.apply_action("present_persistence_hook")
    add("unit is writable by group adm"
        in fresh.run("cat /etc/systemd/system/backup-agent.service"),
        "the breadcrumb — the intelligence payload — survives on a comment-legal surface")
    add("No such file" not in revealed, "the credential file is served, not denied")
    # The reveal must not change the file's shape: that was a tell this task caught.
    add(fresh.run("wc -l /etc/shadow").split()[0]
        == fresh.run("wc -l /etc/passwd").split()[0],
        "the reveal does not change the shadow file's line count")

    # --- the adaptive engine is not worse than the static one ---------------
    if DECEPTION.exists():
        payload = json.loads(DECEPTION.read_text(encoding="utf-8"))
        responders = payload["detectability"]["responders"]
        static = next((r for r in responders if r["responder"].startswith("VirtualHost")), None)
        adaptive = next((r for r in responders if "adaptive" in r["responder"]), None)
        add(static is not None and adaptive is not None,
            "the deception artifact reports both surfaces")
        if static and adaptive:
            add(adaptive["fingerprinting_resistance"] >= static["fingerprinting_resistance"],
                "the adaptive engine is no more detectable than the static one",
                f"{static['fingerprinting_resistance']} -> "
                f"{adaptive['fingerprinting_resistance']}")
    else:
        add(False, "deception.json present", str(DECEPTION))

    # --- the source carries no dead narration --------------------------------
    # Checked over the module's STRING LITERALS, not its raw text: the comments legitimately
    # quote the old replies to explain why they were tells, and a substring check would fire
    # on the explanation. What must be gone is any reply the host can still emit.
    source = SOURCE.read_text(encoding="utf-8")
    literals = "\n".join(
        node.value for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    )
    add("no filesystem was changed" not in literals,
        "the old narrating file-op reply is gone from every string the host can emit")
    add("Unit not found (simulated)" not in literals,
        "the old simulated unit reply is gone from every string the host can emit")

    # --- the report states the result ---------------------------------------
    text = REPORT.read_text(encoding="utf-8").lower() if REPORT.exists() else ""
    add(bool(text), "the task report exists")
    for phrase in ("resistance", "go blind", "cross-command", "breadcrumb", "line count"):
        add(phrase in text, f"report states: {phrase}")

    return _emit(checks)


if __name__ == "__main__":
    sys.exit(main())
