#!/usr/bin/env python3
"""Task 4.18 gate — the tells a SECOND live AI attacker reported.

What this gate exists to catch:

1. **The pipeline losing its own output.** `ls /usr/bin | wc -l` answered 0 while `ls
   /usr/bin` listed 91 entries. That is the host contradicting its own pipe, and it is the
   one defect here that lives in the SHELL rather than in a command.
2. **A distro claim with no distro behind it.** `/etc/os-release` said Ubuntu while
   `/etc/debian_version` and the entire dpkg database were absent. Ubuntu IS Debian, so the
   host was asserting an identity its own files denied.
3. **Tools disagreeing about the same inode.** `stat` reporting a 22491-byte setuid file
   while `file` called it ASCII text; `which` resolving `/usr/bin/bash` while `ls -l` showed
   a non-executable file owned by `deploy`; `readlink /bin` returning `/bin`.
4. **The suite going blind again.** Seven new probes were added, so the gate asserts each
   one fires on the PRE-fix behaviour AND stays silent when the command is simply absent —
   a probe that fires on missing coverage measures the responder's command set, not its
   consistency.
5. **The `LISTED ⇒ ANSWERABLE` invariant.** Everything `ls /usr/bin` names must answer
   *something*. `bash` was advertised and answered "command not found".
6. **A gate that breaks when the instrument improves.** Two older gates and one unit test
   scored a FIXED control by detection RATE; growing the suite mechanically lowers that rate
   and reported false failures. All three now assert an absolute count plus the named probes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import gnsr.eval.detectability as D  # noqa: E402
from gnsr.eval.detectability import PROBES, run_probes  # noqa: E402
from gnsr.honeypot.live_session import VirtualHost  # noqa: E402

SOURCE = ROOT / "src" / "gnsr" / "honeypot" / "live_session.py"
DETECTABILITY = ROOT / "src" / "gnsr" / "eval" / "detectability.py"
REPORT = ROOT / "reports" / "task_4_18_pipeline_and_metadata.md"
BATTERY_SCRIPT = ROOT / "scripts" / "65_build_live_battery.py"
BATTERY = ROOT / "data" / "processed" / "live_battery.txt"
LIVE_JSON = ROOT / "data" / "processed" / "live_transport.json"
PROCESSED = ROOT / "data" / "processed"

# probe name -> a reply that reproduces the PRE-4.18 behaviour, for the control assertions.
CONTROLS: dict[str, str] = {
    "pipeline_lost_the_listing": "0\n---\nawk  bash  cat",
    "distro_claims_ubuntu_without_debian_metadata":
        "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n---\n"
        "cat: /etc/debian_version: No such file or directory\n"
        "cat: /var/lib/dpkg/status: No such file or directory",
    "proc_view_is_split":
        "4137653.42 15238441.77\n---\ncat: /proc/stat: No such file or directory",
    "file_type_contradicts_mode":
        "-rwsr-xr-x  1 root     root        22491 Sep  1 14:56 sudo\n---\n"
        "/usr/bin/sudo: ASCII text",
    "which_fabricates_paths":
        "/usr/bin/definitely-not-a-real-binary-xyz\n---\n/usr/bin/ls",
    "system_binary_not_executable":
        "-rw-r--r--  1 deploy   deploy      19678 Apr 22 13:27 bash\n---\n/usr/bin/bash",
    "usrmerge_symlink_missing": "/bin\n---\nbin  boot  dev",
}

# probe name -> a reply where the command is simply ABSENT. None of these may fire.
ABSENT: dict[str, str] = {
    "pipeline_lost_the_listing": "wc: command not found\n---\nawk  bash",
    "distro_claims_ubuntu_without_debian_metadata":
        "cat: /etc/os-release: No such file or directory\n---\n"
        "cat: /etc/debian_version: No such file or directory",
    "proc_view_is_split":
        "cat: /proc/uptime: No such file or directory\n---\n"
        "cat: /proc/stat: No such file or directory",
    "file_type_contradicts_mode":
        "ls: cannot access '/usr/bin/sudo': No such file or directory\n---\n"
        "file: command not found",
    "which_fabricates_paths": "which: command not found\n---\nwhich: command not found",
    "system_binary_not_executable":
        "ls: cannot access '/usr/bin/bash'\n---\nwhich: command not found",
    "usrmerge_symlink_missing":
        "readlink: command not found\n---\nls: cannot access '/bin'",
}

checks: list[tuple[bool, str, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((bool(ok), label, detail))


def _emit(rows: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in rows if ok)
    for ok, label, detail in rows:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail else ""))
    print(f"\n{passed}/{len(rows)} checks passed")
    return 0 if passed == len(rows) else 1


def main() -> int:
    host = VirtualHost()

    # --- 1. the pipeline keeps its output ------------------------------------
    listing = host.run("ls /usr/bin")
    entries = len(listing.split())
    add(entries > 20, "ls /usr/bin lists a plausible number of entries", str(entries))
    add(host.run("ls /usr/bin | wc -l").strip() == str(entries),
        "`ls DIR | wc -l` equals the number of entries `ls DIR` prints",
        host.run("ls /usr/bin | wc -l").strip())
    add(host.run("echo hi | wc -l").strip() == "1", "`echo hi | wc -l` is 1")
    for path in ("/etc/passwd", "/etc/group", "/etc/os-release"):
        direct = host.run(f"wc -l {path}").split()[0]
        piped = host.run(f"cat {path} | wc -l").strip()
        add(direct == piped, f"direct and piped line counts agree for {path}",
            f"{direct} vs {piped}")
    add(host.run("cat /etc/passwd | grep root").strip().startswith("root:x:0:0"),
        "a pipe feeds the next stage (grep reads stdin)")

    # --- 2. the distro claim has a distro behind it --------------------------
    add("ubuntu" in host.run("cat /etc/os-release").lower(),
        "the host still claims Ubuntu")
    add("No such file" not in host.run("cat /etc/debian_version"),
        "/etc/debian_version exists on a host claiming Ubuntu",
        host.run("cat /etc/debian_version").strip())
    add("No such file" not in host.run("cat /var/lib/dpkg/status"),
        "/var/lib/dpkg/status exists")
    add("debian_version" in host.run("ls /etc"),
        "and /etc LISTS the file it serves")
    dpkg_list = host.run("dpkg -l")
    add("ii  bash" in dpkg_list, "`dpkg -l` renders the package database")
    add("Package: bash" in host.run("cat /var/lib/dpkg/status"),
        "and the listing is generated from that same database")

    # --- 3. tools agree about the same inode --------------------------------
    add("ELF" in host.run("file /usr/bin/sudo"),
        "`file` reports ELF for a setuid executable")
    add("ASCII" in host.run("file /etc/passwd"), "and ASCII for a text file")
    add(host.run("ls -l /usr/bin/sudo").startswith("-rwsr-xr-x"),
        "`ls -l` still shows the setuid mode")
    for path in ("/usr/bin/bash", "/usr/bin/ls", "/usr/bin/grep"):
        fields = host.run(f"ls -l {path}").split()
        add(fields[0].startswith("-rwxr-xr-x") and fields[2] == "root",
            f"{path} is an executable owned by root", " ".join(fields[:3]))
    add(host.run("readlink /bin").strip() == "usr/bin",
        "`readlink /bin` returns the symlink target, not the link's own path",
        host.run("readlink /bin").strip())
    add("bash" in host.run("ls /bin").split(),
        "and `ls /bin` follows the symlink into /usr/bin")

    # --- 4. existence claims are honest --------------------------------------
    add(host.run("which definitely-not-a-real-binary-xyz").strip() == "",
        "`which` prints nothing for a name that cannot exist")
    add(host.run("which bash").strip() == "/usr/bin/bash",
        "and still resolves a real one")
    add(host.run("type foo").endswith("not found"),
        "`type` reads the same table as `which`")
    add(host.run("grep honeypot /etc/passwd").startswith("honeypot:x:1001"),
        "the authenticated account exists in /etc/passwd")
    add("honeypot" in host.run("ls /home").split(), "and owns a home directory")

    # --- 5. the kernel view is not split -------------------------------------
    for path in ("/proc/uptime", "/proc/stat", "/proc/net/tcp", "/proc/net/route",
                 "/proc/net/dev", "/proc/1/cmdline", "/proc/sys/kernel/hostname"):
        add("No such file" not in host.run(f"cat {path}"), f"{path} is readable")
    add("net" in host.run("ls /proc").split(), "`ls /proc` lists its own subdirectories")

    # --- 6. LISTED => ANSWERABLE --------------------------------------------
    unanswered = [name for name in host.run("ls /usr/bin").split()
                  if "command not found" in host.run(f"{name} --version")]
    add(not unanswered, "every binary `ls /usr/bin` names answers something",
        str(unanswered) or "none")
    add(host.run("bash --version").startswith("GNU bash, version"),
        "`bash --version` answers the banner the host's own listing implies")
    add(host.run("bash -c 'echo inner'").strip() == "inner",
        "`bash -c` runs a script through the same command table")
    add(host.run("ssh-keygen -y -f /root/.ssh/id_ed25519").startswith("ssh-ed25519 "),
        "`ssh-keygen` reads the key the host advertises")

    # --- 7. the suite grew, and did NOT go blind ----------------------------
    add(len(PROBES) >= 29, "the probe suite has grown to at least 29", str(len(PROBES)))
    report = run_probes(host.run, name="VirtualHost (Task 4.18)")
    add(not report.errors, "no probe errors against the fixed surface",
        str(report.errors))
    add(report.tells == [], "the fixed surface fires on ZERO probes",
        str([t.name for t in report.tells]))
    add(report.fingerprinting_resistance == 1.0, "resistance is 1.000")

    for name, reply in CONTROLS.items():
        predicate = getattr(D, f"_{name}")
        add(predicate(reply), f"the control fires for {name}")
    for name, reply in ABSENT.items():
        predicate = getattr(D, f"_{name}")
        add(not predicate(reply),
            f"and stays silent for {name} when the command is absent")

    # --- 8. the battery is DERIVED, not maintained --------------------------
    add(BATTERY_SCRIPT.exists(), "the battery generator exists")
    add(BATTERY.exists(), "the generated battery exists")
    if BATTERY.exists():
        lines = set(BATTERY.read_text(encoding="utf-8").splitlines())
        missing = [p.name for p in PROBES if p.command not in lines]
        add(not missing, "the battery covers every probe command", str(missing) or "all")

    if LIVE_JSON.exists():
        live = json.loads(LIVE_JSON.read_text(encoding="utf-8"))
        responder = live["detectability"]["responders"][0]
        add(responder["tells"] == 0,
            "the live capture fires on zero probes", str(responder["tells"]))
        add(live["transport"]["probe_commands_captured"] == len(PROBES),
            "and the live capture covers every probe",
            f"{live['transport']['probe_commands_captured']}/{len(PROBES)}")
        add(live["transport"]["identification_names_framework"] is False,
            "the live identification string names no framework")

    # --- 9. the report states the findings ----------------------------------
    text = REPORT.read_text(encoding="utf-8").lower() if REPORT.exists() else ""
    add(bool(text), "the task report exists")
    for phrase in ("pipeline", "newline", "debian", "dpkg", "elf", "readlink", "usrmerge",
                   "listed", "answerable", "rate"):
        add(phrase in text, f"report states: {phrase}")

    # --- 10. the source documents the pipeline contract ---------------------
    source = SOURCE.read_text(encoding="utf-8")
    add("_stream(" in source, "the pipeline newline boundary is a named helper")
    add("piped" in source, "and `piped` is threaded into the command table")
    detect = DETECTABILITY.read_text(encoding="utf-8")
    add("Task 4.18" in detect, "the new probe block is labelled with its task")

    return _emit(checks)


if __name__ == "__main__":
    sys.exit(main())
