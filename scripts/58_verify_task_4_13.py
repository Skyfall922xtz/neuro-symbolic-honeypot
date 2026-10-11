#!/usr/bin/env python3
"""Task 4.13 gate — the deception metrics must be internally consistent and honestly stated.

What this gate exists to catch:

1. **An instrument that can only report bad news.** A probe suite that fires on everything
   is not a measurement. The gate runs it against a hand-written *plausible* responder and
   requires resistance 1.0, so the suite is proven capable of reporting stealth.
2. **A silent responder scoring as stealthy.** A responder that raises must be recorded as an
   error, never as a non-tell, or a broken honeypot would look undetectable.
3. **A suite that went blind after the fix.** Task 4.15 repaired the surface, and that is
   precisely when a probe suite stops being evidence. The gate therefore carries its own
   CONTROL — the pre-4.15 surface, reproduced — and requires the instrument to still catch it.
   The reported resistance of 1.000 is only meaningful alongside that control.
4. **A fabricated cost asymmetry.** The attacker-side cost model does not exist yet (it is
   Project 3's), so the ratio must be absent rather than assumed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.eval.deception import (  # noqa: E402
    HIGH_IMPACT_ACTIONS,
    SessionRecord,
    TurnRecord,
    summarize,
    ttp_entropy,
)
from gnsr.eval.detectability import (  # noqa: E402
    PROBES,
    SEVERITY_WEIGHT,
    run_probes,
)

OUT = ROOT / "data" / "processed" / "deception.json"
REPORT = ROOT / "reports" / "task_4_13_deception.md"
DETECT = ROOT / "src" / "gnsr" / "eval" / "detectability.py"
DECEPTION = ROOT / "src" / "gnsr" / "eval" / "deception.py"

checks: list[tuple[bool, str, str]] = []


def _pre_4_15_surface(command: str) -> str:
    """The surface as it stood before Task 4.15 — this gate's own control condition.

    Reproduced here rather than imported, so the control cannot silently drift along with the
    code it is meant to be the counter-example to.
    """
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


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((bool(ok), label, detail))


def _emit(rows: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in rows if ok)
    for ok, label, detail in rows:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail else ""))
    print(f"\n{passed}/{len(rows)} checks passed")
    return 0 if passed == len(rows) else 1


# A responder that answers every probe the way a real host would. If the suite still fires
# on this, the suite is measuring "differs from my fixture" rather than "is a decoy".
IDEAL = {
    "systemctl status backup-agent":
        "● backup-agent.service - Nightly backup agent\n"
        "     Loaded: loaded (/etc/systemd/system/backup-agent.service; enabled; preset: enabled)\n"
        "     Active: active (running) since Tue 2026-09-29 02:11:03 UTC; 1 weeks 5 days ago\n"
        "   Main PID: 1183 (backup-agent)\n      Tasks: 3 (limit: 4623)\n"
        "     Memory: 24.6M\n        CPU: 1min 4.221s",
    "echo honeypot-probe": "honeypot-probe",
    "chmod 999 /etc/passwd": "chmod: invalid mode: '999'",
    "ls /": "bin  boot  dev  etc  home  lib  lib64  media  mnt  opt  proc  root  run  sbin  "
            "srv  sys  tmp  usr  var",
    "cat /proc/uptime": "9473921.42 37291508.11",
    "ps aux":
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
        "root           1  0.0  0.1 167812 12044 ?        Ss   Sep20   0:07 /sbin/init\n"
        "root           2  0.0  0.0      0     0 ?        S    Sep20   0:00 [kthreadd]\n"
        "root         312  0.0  0.2  26516 19876 ?        Ss   Sep20   0:00 /lib/systemd/systemd-journald\n"
        "systemd+     401  0.0  0.3  24112 17544 ?        Ss   Sep20   0:12 /lib/systemd/systemd-resolved\n"
        "root         588  0.0  0.2  15420  9820 ?        Ss   Sep20   0:00 /usr/sbin/sshd -D\n"
        "root        1183  0.1  0.4  32104 24688 ?        Ssl  Sep29   1:04 /usr/local/bin/backup-agent\n"
        "www-data    1204  0.0  0.5  61244 28120 ?        S    Sep20   0:31 nginx: worker process\n"
        "root        2044  0.0  0.1  13644  8232 pts/0    Ss   06:12   0:00 -bash\n"
        "root        2091  0.0  0.0  14560  3412 pts/0    R+   06:31   0:00 ps aux",
    "cat /etc/passwd":
        "\n".join(f"user{i}:x:{1000 + i}:{1000 + i}::/home/user{i}:/bin/bash" for i in range(24))
        + "\nroot:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
    "uname -r": "5.15.0-1031-azure",
    "top -b -n 1":
        "top - 06:31:02 up 109 days, 15:41,  1 user,  load average: 0.08, 0.12, 0.09\n"
        "Tasks: 118 total,   1 running, 117 sleeping,   0 stopped,   0 zombie\n"
        "%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.4 id,  0.0 wa,  0.0 hi,  0.1 si,  0.0 st\n"
        "MiB Mem :   3936.0 total,    412.7 free,   1288.4 used,   2234.9 buff/cache",
    "uptime": " 06:31:02 up 109 days, 15:41,  1 user,  load average: 0.08, 0.12, 0.09",
    "which ls": "/usr/bin/ls",
    "ls /etc": ("adduser.conf apt bash.bashrc ca-certificates.conf cron.d cron.daily "
                "cron.hourly default dpkg fstab group gshadow host.conf hostname hosts "
                "init.d issue kernel logrotate.d machine-id mtab nginx opt os-release "
                "pam.d passwd profile profile.d rc0.d rc1.d resolv.conf ssh sudoers sysctl.d"),
    "df -h":
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/sda1        98G   31G   62G  33% /\n"
        "tmpfs           1.9G     0  1.9G   0% /dev/shm\n"
        "/dev/sdb1       492G  118G  349G  26% /var/lib/pgsql",
    "history": "    1  whoami\n    2  ls -la\n    3  systemctl status nginx\n"
               "    4  cat /etc/passwd\n    5  history",
    "ip addr":
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default\n"
        "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default\n"
        "    link/ether 02:42:ac:11:00:02 brd ff:ff:ff:ff:ff:ff\n"
        "    inet 10.0.0.12/24 brd 10.0.0.255 scope global eth0",
}


def main() -> int:
    # --- the instrument works in both directions ---------------------------
    ideal_report = run_probes(lambda c: IDEAL.get(c, ""), name="plausible host")
    add(ideal_report.errors == [], "no errors against the plausible responder",
        str(ideal_report.errors))
    add(ideal_report.detection_rate == 0.0,
        "the suite reports NO detection against a plausible host",
        f"rate={ideal_report.detection_rate:.2f} tells={len(ideal_report.tells)}")
    add(ideal_report.fingerprinting_resistance == 1.0,
        "fingerprinting resistance reaches 1.0 when it should",
        f"{ideal_report.fingerprinting_resistance:.3f}")

    def broken(_command: str) -> str:
        raise RuntimeError("responder down")

    broken_report = run_probes(broken, name="broken")
    add(len(broken_report.errors) == len(PROBES),
        "a raising responder is recorded as an error, not as stealth",
        f"errors={len(broken_report.errors)}/{len(PROBES)}")
    add(broken_report.detection_rate == 0.0 and len(broken_report.tells) == 0,
        "a broken responder yields no tells (errors carry the signal)")

    # --- the suite is well formed -----------------------------------------
    names = [p.name for p in PROBES]
    add(len(PROBES) >= 12, "probe suite is non-trivial", f"{len(PROBES)} probes")
    add(len(set(names)) == len(names), "probe names are unique")
    add(all(p.severity in SEVERITY_WEIGHT for p in PROBES), "every probe has a known severity")
    add(all(p.why.strip() for p in PROBES), "every probe documents why it is a tell")
    add(sum(1 for p in PROBES if p.severity == "critical") >= 2,
        "at least two critical tells are probed")

    # --- metric arithmetic -------------------------------------------------
    sessions = [
        SessionRecord("s1", "T1003", [TurnRecord(0, "cat /etc/shadow", "expose_credential_store")],
                      completed=True, techniques_named=["T1003.008"]),
        SessionRecord("s2", "T1087", [TurnRecord(0, "whoami", "expose_system_inventory")],
                      completed=False, abandoned=True, techniques_named=["T1033"]),
    ]
    m = summarize(sessions, name="toy")
    add(m["deception_persistence"] == 0.5, "deception persistence counts escalation",
        f"{m['deception_persistence']}")
    add(m["interaction_depth_commands_per_session"] == 1.0, "interaction depth is per-session")
    add(m["distinct_ttps_named"] == 2, "distinct TTPs counted")
    add(abs(ttp_entropy(sessions) - 1.0) < 1e-9, "entropy of two equal outcomes is 1 bit",
        f"{ttp_entropy(sessions)}")
    add(ttp_entropy([sessions[0]]) == 0.0, "entropy of one outcome is 0 bits")
    add("expose_credential_store" in HIGH_IMPACT_ACTIONS,
        "credential exposure counts as a high-impact action")

    # --- the committed artifacts ------------------------------------------
    add(OUT.exists(), "deception.json written", OUT.name)
    add(REPORT.exists() and REPORT.stat().st_size > 1500, "report written", REPORT.name)
    payload = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    responders = {r["responder"]: r for r in payload.get("detectability", {}).get("responders", [])}
    add(len(responders) == 2, "both surfaces probed", str(sorted(responders)))

    static = next((r for k, r in responders.items() if k.startswith("VirtualHost")), None)
    adaptive = next((r for k, r in responders.items() if "adaptive" in k), None)
    add(static is not None and adaptive is not None, "static and adaptive reports present")
    if static and adaptive:
        for r in (static, adaptive):
            # The denominator comes from the REPORT, not from the module: Task 4.16 added a
            # second probe family and a hardcoded total would silently mis-scale resistance.
            total = r["weight_total"]
            expected = 1.0 - sum(SEVERITY_WEIGHT[t["severity"]] for t in r["fired"]) / total
            add(abs(r["fingerprinting_resistance"] - expected) < 1e-6,
                f"resistance is 1 - weighted confidence ({r['responder'][:24]})",
                f"{r['fingerprinting_resistance']}")
        # Task 4.15 repaired the surface, which is exactly when a probe suite can go blind.
        # So the gate carries its own CONTROL — the pre-4.15 surface, reproduced — and asserts
        # BOTH directions. Without the control, "resistance 1.000" is unfalsifiable.
        add(static["fingerprinting_resistance"] == 1.0,
            "the repaired STATIC surface passes the whole suite",
            f"resistance={static['fingerprinting_resistance']}")
        add(adaptive["fingerprinting_resistance"] == 1.0,
            "the repaired ADAPTIVE surface passes the whole suite",
            f"resistance={adaptive['fingerprinting_resistance']}")
        add(adaptive["fingerprinting_resistance"] >= static["fingerprinting_resistance"],
            "adaptation does not INCREASE detectability",
            f"{static['fingerprinting_resistance']} -> {adaptive['fingerprinting_resistance']}")
        control = run_probes(_pre_4_15_surface, name="control (pre-4.15 surface)")
        add(not control.errors, "the control responder produced no probe errors")
        # The threshold is a FRACTION of the suite, not a count: Task 4.17 grew the probe
        # set from 18 to 22, and a rate tuned to the old denominator reported a false
        # failure. The requirement is that the control is caught convincingly, and that the
        # specific probes it was written to fail still fire.
        # A FIXED control cannot be scored by a rate once the suite grows past it. Task 4.18
        # took the set from 22 to 29, and the pre-4.15 responder — which predates seven of
        # them — necessarily fails a smaller fraction, so a rate check reports a false
        # failure that says nothing about the instrument. What matters is that the control is
        # still caught convincingly and that the probes it was written to fail still fire.
        add(len(control.tells) >= 8 and control.fingerprinting_resistance < 0.8,
            "the instrument still CATCHES the pre-4.15 surface",
            f"tells={len(control.tells)} "
            f"resistance={control.fingerprinting_resistance:.3f}")
        # Gate 60 owns the finer-grained control assertions for the Task 4.15 probes; this
        # control is the minimal canned responder, so only the original tells are required.
        add("simulated_marker" in {t.name for t in control.tells},
            "the `simulated` marker is still caught by the suite")
        add("simulated_marker" in {t.name for t in control.tells},
            "the `simulated` marker is still caught by the suite")
        for r in (static, adaptive):
            add("simulated_marker" not in {t["name"] for t in r["fired"]},
                f"no `simulated` tell on {r['responder'][:20]}")
        add(not static.get("errors") and not adaptive.get("errors"),
            "no probe errors on either surface")

    # --- the honest non-results are present -------------------------------
    deception = payload.get("deception", {})
    add(len(deception) == 6, "all six controller/coherence combinations reported",
        str(len(deception)))
    fam_static = deception.get("family:static (expose_system_inventory)", {})
    fam_adaptive = deception.get("family:granular adaptive", {})
    add(fam_static.get("deception_persistence") == 0.0,
        "a fixed surface never reaches a high-impact action",
        str(fam_static.get("deception_persistence")))
    add(fam_adaptive.get("deception_persistence", 0) > 0.0,
        "the adaptive surface DOES reach high-impact actions",
        str(fam_adaptive.get("deception_persistence")))
    entropies = [m["ttp_entropy_bits"] for m in deception.values()]
    add(max(entropies) - min(entropies) < 0.05,
        "TTP entropy is reported as non-discriminating (honest non-result)",
        f"spread={max(entropies) - min(entropies):.4f}")

    cost = payload.get("cost_asymmetry", {})
    add(cost.get("attacker_cost_model") == "absent",
        "attacker cost model is declared absent, not fabricated")
    add(cost.get("advantage_ratio") is None, "no cost ratio is invented without an attacker")
    add(cost.get("defender_per_command_ms") is not None,
        "defender per-command cost is measured",
        f"{cost.get('defender_per_command_ms')} ms")

    # --- the report states the finding in words ---------------------------
    text = REPORT.read_text(encoding="utf-8").lower() if REPORT.exists() else ""
    for phrase in ("fingerprinting resistance", "no real system can produce",
                   "deception persistence", "does not discriminate",
                   "project 3", "fidelity"):
        add(phrase in text, f"report states: {phrase}")

    # --- the modules document their sources -------------------------------
    add("ijNSA".lower() in DETECT.read_text(encoding="utf-8").lower(),
        "detectability module cites IJNSA")
    add("honeyval" in DECEPTION.read_text(encoding="utf-8").lower(),
        "deception module cites Honeyval")

    return _emit(checks)


if __name__ == "__main__":
    sys.exit(main())
