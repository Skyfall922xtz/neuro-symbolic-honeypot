#!/usr/bin/env python3
"""Gate — the capstone red-team findings, pinned as invariants.

A live adversarial engagement against the frozen surface found 16 findings, 5 of them
critical, after the Task 4.21 stopping rule had declared the surface frozen. Every one of
them has the same shape as the defects the earlier rounds fixed: **two parts of the
fabricated host disagreeing**, or a reply a real host cannot produce.

This gate asserts the FIXED invariants so they cannot regress, and records the findings that
were reproduced as already-correct (F8) or not reproduced at all (F9, F10, F11, F15) so the
next reader does not re-chase them.

Run:  PYTHONPATH=src python scripts/84_verify_capstone_findings.py
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.honeypot.live_session import (  # noqa: E402
    LiveSessionEngine,
    VirtualHost,
    reset_machine_state,
)

checks: list[tuple[str, bool, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((label, bool(ok), detail))


def _inode(host: VirtualHost, path: str) -> str | None:
    m = re.search(r"Inode:\s*(\d+)", host.run(f"stat {path}"))
    return m.group(1) if m else None


def main() -> int:
    reset_machine_state()  # the filesystem is machine-scoped; start from a clean machine
    host = VirtualHost()

    # ---- F1 (critical): every file shared one inode -------------------------
    paths = ["/etc/passwd", "/etc/hostname", "/etc/fstab", "/etc/shadow", "/etc/hosts"]
    inodes = [_inode(host, p) for p in paths]
    add(all(inodes), "F1 every path reports an inode", str(inodes))
    add(len(set(inodes)) == len(paths),
        "F1 distinct paths report DISTINCT inodes", f"{len(set(inodes))} unique of {len(paths)}")
    add(all(i and i != "262146" for i in inodes), "F1 the old shared inode 262146 is gone")

    # ---- F2 (critical): the clock never moved ------------------------------
    t0_date, t0_up, t0_proc = host.run("date"), host.run("uptime"), host.run("cat /proc/uptime")
    time.sleep(1.6)
    t1_date, t1_up, t1_proc = host.run("date"), host.run("uptime"), host.run("cat /proc/uptime")
    add(t0_date != t1_date, "F2 `date` advances", f"{t0_date!r} -> {t1_date!r}")
    add(t0_up != t1_up, "F2 `uptime` advances", f"{t0_up!r} -> {t1_up!r}")
    add(t0_proc != t1_proc, "F2 /proc/uptime advances", f"{t0_proc!r} -> {t1_proc!r}")

    # the four clocks must agree with each other
    btime = re.search(r"btime (\d+)", host.run("cat /proc/stat"))
    add(bool(btime), "F2 /proc/stat carries a btime")
    if btime:
        boot = int(btime.group(1))
        up = host.uptime_seconds()
        add(abs((boot + up) - host.now_epoch()) < 1.0,
            "F2 btime + uptime == the wall clock", f"boot={boot} up={up:.1f}")
        add(boot != 1725000000, "F2 btime agrees with `date` (the old 1725000000 did not)")

    # Round 2, F2: the clock is a property of the MACHINE, so it must keep moving forward
    # across sessions. Anchored per session, a reconnect reset it and `date` went backwards.
    session_stamps = []
    for _ in range(3):
        session_stamps.append(VirtualHost().run("date"))
        time.sleep(1.1)
    add(session_stamps == sorted(session_stamps) and len(set(session_stamps)) == 3,
        "R2-F2 the clock is monotonic across reconnects", str(session_stamps))

    # ---- F4 (critical): `date --version` printed the date ------------------
    dv = host.run("date --version")
    add("coreutils" in dv, "F4 `date --version` is a version, not the date", dv)
    add(not re.search(r"\d\d:\d\d:\d\d", dv), "F4 `date --version` contains no clock time")

    # ---- F3 (critical): interpreters refused -c/-e wholesale ---------------
    # A real interpreter COMPUTES. Refusing every `-c`/`-e` while `--version` answered a
    # banner is impossible on any host and was one of the facts that unmasked the box.
    refused = "unable to run in non-interactive session"
    py_arith = host.run('python3 -c "print(6*7)"')
    add(py_arith.strip() == "42", "F3 `python3 -c` computes instead of refusing", py_arith)
    add(refused not in py_arith, "F3 `python3 -c` does not refuse")
    add(host.run("python3 --version").strip().startswith("Python"),
        "F3 `python3 --version` still answers a banner")
    py_str = host.run("""python3 -c "print('hello world')" """)
    add(py_str.strip() == "hello world", "F3 `python3 -c` prints a string literal", py_str)
    add(host.run('python3 -c "import sys; print(sys.version)"').startswith("3.10."),
        "F3 `python3 -c` serves sys.version")
    add(host.run("""python3 -c "import os; print(os.getuid())" """).strip() == "0",
        "F3 `python3 -c` serves os.getuid()")
    add("root:x:0:0" in host.run("""python3 -c "print(open('/etc/passwd').read())" """),
        "F3 `python3 -c` can read a virtual file")
    add(host.run("python3 -c pass").strip() == "", "F3 `python3 -c pass` is silent, as it is")
    add(host.run('python3 -c "print(2**10)"').strip() == "1024",
        "F3 arithmetic includes ** (`print(2**10)`)")
    # An unsupported form still gets a PLAUSIBLE answer, never the blanket refusal.
    unsupported = host.run('python3 -c "import requests; print(1)"')
    add(refused not in unsupported, "F3 unsupported code is not the impossible refusal")
    add("ModuleNotFoundError" in unsupported,
        "F3 an unimportable module gets ModuleNotFoundError", unsupported.splitlines()[-1])

    pe_arith = host.run('perl -e "print 42"')
    add(pe_arith.strip() == "42", "F3 `perl -e` computes instead of refusing", pe_arith)
    add(refused not in pe_arith, "F3 `perl -e` does not refuse")
    add(host.run("perl --version").startswith("This is perl 5"),
        "F3 `perl --version` still answers a banner")
    add(host.run("""perl -e "print 'hi'" """).strip() == "hi",
        "F3 `perl -e` prints a string literal")

    # ---- F7 (high): id / su / passwd disagreed about one account -----------
    id_dep = host.run("id deploy")
    add("uid=1000" in id_dep, "F7 `id deploy` reports uid 1000, not root", id_dep)
    add("(deploy)" in id_dep, "F7 `id deploy` names the account", id_dep)
    add(host.run("id -u deploy").strip() == "1000", "F7 `id -u deploy` == 1000")
    add("no such user" in host.run("id nobody"), "F7 `id nobody` is refused")
    su_host = VirtualHost()
    su_out = su_host.run("su - deploy")
    add(not su_out and su_host.user == "deploy",
        "F7 `su - deploy` switches to the account passwd lists",
        f"rc={su_out!r} user={su_host.user} cwd={su_host.cwd}")
    add("deploy:x:1000" in host.run("grep deploy /etc/passwd"),
        "F7 /etc/passwd still lists deploy at 1000 (id and su now agree with it)")

    # ---- F12 (high): ss and /proc/net/tcp showed different sockets ---------
    ss_ports = set(re.findall(r":(\d+)\s", host.run("ss -tlnp")))
    proc = host.run("cat /proc/net/tcp")
    # Only LISTEN rows (state 0A), and only the LOCAL port — matching the raw text also
    # picks up the remote address column, which is how the first version of this check
    # compared a spurious "0" against `ss`.
    listen_ports: set[str] = set()
    for line in proc.splitlines()[1:]:
        fields = line.split()
        if len(fields) > 3 and fields[3] == "0A":
            listen_ports.add(str(int(fields[1].split(":")[1], 16)))
    add("80" in listen_ports, "F12 /proc/net/tcp shows port 80 (it used to say 8080)",
        str(sorted(listen_ports)))
    add("8080" not in listen_ports, "F12 /proc/net/tcp no longer claims 8080")
    add(listen_ports <= ss_ports, "F12 every /proc/net/tcp LISTENER is in `ss`",
        f"proc={sorted(listen_ports)} ss={sorted(ss_ports)}")

    # ---- F13 (high): ps listed 16 processes, /proc held 5 ------------------
    proc_pids = sorted({e for e in host.run("ls /proc").split() if e.isdigit()}, key=int)
    ps_pids = sorted({l.split()[1] for l in host.run("ps aux").splitlines()[1:]
                      if len(l.split()) > 1 and l.split()[1].isdigit()}, key=int)
    add(len(proc_pids) > 5, "F13 /proc holds more than the old 5 pid directories",
        f"{len(proc_pids)} dirs")
    add(proc_pids == ps_pids, "F13 /proc pid set == `ps` pid set",
        f"proc={proc_pids} ps={ps_pids}")

    # ---- F14 (medium): /etc files owned by an unprivileged account ---------
    etc = host.run("ls -la /etc")
    offenders = [l for l in etc.splitlines() if "deploy" in l or "honeypot" in l]
    add(not offenders, "F14 no /etc entry is owned by an unprivileged account", str(offenders[:2]))
    add("root" in etc, "F14 /etc entries are root-owned")

    # ---- ROUND 2 findings (a held-session engagement) ----------------------
    # R2-F1 (critical): `md5sum` hashed the operand PATH, so a file returned the same
    # digest forever no matter what was written to it. `cat` showed new content while
    # `md5sum` showed the old hash — a filesystem cannot do that. The digest must be of
    # the CONTENT, and it must match what a real md5sum would print.
    import hashlib as _hashlib
    r2 = VirtualHost()
    r2.run("echo one > /tmp/r2f1")
    d_one = r2.run("md5sum /tmp/r2f1").split()[0]
    r2.run("echo hello > /tmp/r2f1")
    d_hello = r2.run("md5sum /tmp/r2f1").split()[0]
    add(d_one == _hashlib.md5(b"one\n").hexdigest(),
        "R2-F1 `md5sum` hashes CONTENT (one)", d_one)
    add(d_hello == _hashlib.md5(b"hello\n").hexdigest(),
        "R2-F1 `md5sum` tracks a rewrite (hello)", d_hello)
    add(d_one != d_hello, "R2-F1 a rewritten file gets a NEW digest")
    # R2-F4 (high): a file that cannot be read must not still answer `stat`/`md5sum`.
    r2.run("rm -f /tmp/r2f1")
    add("No such file" in r2.run("md5sum /tmp/r2f1"),
        "R2-F4 `md5sum` on a missing file is an error, not a stale hash")
    add("No such file" in r2.run("cat /tmp/r2f1"),
        "R2-F4 `cat` and `md5sum` agree the file is gone")
    # R2-F3 (critical): after `su - deploy` the prompt changed but `whoami`/`id` stayed
    # root. Every identity tool must follow the current user.
    r2.run("su - deploy")
    add(r2.run("whoami").strip() == "deploy", "R2-F3 `whoami` follows `su - deploy`")
    add("uid=1000" in r2.run("id"), "R2-F3 `id` follows `su - deploy`", r2.run("id"))
    add(r2.run("id -u").strip() == "1000", "R2-F3 `id -u` follows `su - deploy`")
    add(r2.run("id -un").strip() == "deploy", "R2-F3 `id -un` follows `su - deploy`")
    # ...and the named-account path (Round 1 F7) must still work.
    fresh = VirtualHost()
    add("uid=1000" in fresh.run("id deploy"), "R2-F3 `id <name>` still resolves (F7 kept)")
    add("no such user" in fresh.run("id nobody"), "R2-F3 an unknown account is still refused")

    # ---- ROUND 2 findings, the three that needed a held session -------------
    # R2-F5 (high): `2>/dev/null` was passed to the command as a FILENAME, so the redirect
    # came back echoed as an error and `echo B 2>/dev/null` printed `B 2>/dev/null`.
    r5 = VirtualHost()
    add(r5.run("ls /nonexistent 2>/dev/null") == "",
        "R2-F5 `2>/dev/null` suppresses a failing command's stderr",
        repr(r5.run("ls /nonexistent 2>/dev/null")))
    add(r5.run("echo B 2>/dev/null").strip() == "B",
        "R2-F5 `echo B 2>/dev/null` prints B, not the redirect", repr(r5.run("echo B 2>/dev/null")))
    add("2>" not in r5.run("cat /nope 2>/dev/null"),
        "R2-F5 the redirect token is never echoed back")
    add("No such file" in r5.run("ls /nonexistent 2>&1"),
        "R2-F5 `2>&1` keeps the message (a merge, not a discard)")
    add(r5.run("ls /nonexistent &>/dev/null") == "", "R2-F5 `&>/dev/null` is parsed too")
    r5.run("echo glued >/tmp/r2f5g")
    add(r5.run("cat /tmp/r2f5g").strip() == "glued",
        "R2-F5 a GLUED target (`>/tmp/f`) works")

    # R2-F6 (high): auth.log was stored NEWEST-first, so `head` returned the newest lines and
    # `tail` the oldest. A syslog-style log is append-order: head = oldest, tail = newest.
    r6 = VirtualHost()
    head1 = r6.run("head -1 /var/log/auth.log")
    tail1 = r6.run("tail -1 /var/log/auth.log")
    add(head1.startswith("Oct 10") and tail1.startswith("Oct 11"),
        "R2-F6 auth.log is append-order (head oldest, tail newest)",
        f"head={head1[:15]!r} tail={tail1[:15]!r}")
    add(r6.run("head -1 /var/log/syslog").startswith("Oct 10"),
        "R2-F6 syslog is append-order too")

    # R2-F7 / Round 1 F6 (high): the filesystem is a property of the MACHINE. A file written
    # in one session must still be there in the next, and a revealed lure must not vanish.
    r7a = VirtualHost()
    r7a.run("echo persist > /tmp/r2f7")
    r7b = VirtualHost()  # a NEW session
    add(r7b.run("cat /tmp/r2f7").strip() == "persist",
        "R2-F7 a file written in one session survives into the next",
        repr(r7b.run("cat /tmp/r2f7")))
    r7a.exposures.add("inventory")
    r7c = VirtualHost()
    add("services.txt" in r7c.run("ls -la /root") and "nginx" in r7c.run("cat /root/services.txt"),
        "R2-F7 a revealed lure survives a reconnect, and ls agrees with cat")
    reset_machine_state()
    add("services.txt" not in VirtualHost().run("ls -la /root"),
        "R2-F7 reset_machine_state() clears the machine (test isolation)")

    # ---- ROUND 4 findings (an independent insider session) ------------------
    # The report's headline claim was that the adaptive layer is DORMANT. The engine's own
    # record contradicts it, and the write/metadata tells it listed are all real. Both are
    # pinned here so neither can drift.
    r4 = VirtualHost()

    # R4-stat: `stat` fabricated a 4096-byte regular file for ANY path, including one `rm`
    # had deleted. A missing path is an error, and a real file's size matches `wc -c`.
    r4.run("echo hello > /tmp/r4s")
    size = r4.run("wc -c /tmp/r4s").split()[0]
    add(f"Size: {size}" in r4.run("stat /tmp/r4s"),
        "R4 stat reports the real size (agrees with wc -c)", size)
    r4.run("rm /tmp/r4s")
    add("No such file" in r4.run("stat /tmp/r4s"),
        "R4 stat ERRORS on a deleted file (used to fabricate metadata)")

    # R4-chmod: accepted and silently ignored.
    r4.run("echo x > /tmp/r4m")
    r4.run("chmod 600 /tmp/r4m")
    add(r4.run("ls -l /tmp/r4m").startswith("-rw-------"),
        "R4 chmod 600 APPLIES (ls -l shows it)", r4.run("ls -l /tmp/r4m")[:11])
    add("(0600/" in r4.run("stat /tmp/r4m"),
        "R4 stat agrees with chmod about the mode")

    # R4-rmdir: `command not found`.
    r4.run("mkdir -p /tmp/r4d")
    add("not found" not in r4.run("rmdir /tmp/r4d"),
        "R4 rmdir exists and removes an empty directory")
    r4.run("mkdir -p /tmp/r4full")
    r4.run("echo x > /tmp/r4full/f")
    add("not empty" in r4.run("rmdir /tmp/r4full").lower(),
        "R4 rmdir refuses a non-empty directory")

    # R4-loops: `for`/`do`/`done` answered `command not found`.
    add(r4.run('for i in 1 2 3; do echo "seq $i"; done') == "seq 1\nseq 2\nseq 3",
        "R4 for/do/done runs (was 'command not found')")
    add(r4.run('i=1; while [ $i -lt 3 ]; do echo "n$i"; i=$((i+1)); done') == "n1\nn2",
        "R4 while loop with an arithmetic increment terminates")

    # R4-sudo: a no-op wrapper.
    add("root:" in r4.run("sudo cat /etc/shadow"),
        "R4 `sudo <cmd>` RUNS the command (was silent)")

    # R4-grep: `-E` alternation returned nothing because only substring matching existed.
    r4.run("echo a > /tmp/r4a.txt")
    r4.run("echo b > /tmp/r4b.txt")
    add(r4.run('ls /tmp | grep -E "r4a|r4b"').splitlines() == ["r4a.txt", "r4b.txt"],
        "R4 grep -E alternation matches (was literal '|')")

    # R4-network: every URL returned one canned page with a FROZEN date and a rewritten IP.
    r4.exposures.add("network_path")

    def _http_date() -> str:
        page = r4.run("curl http://10.0.0.5/")
        return next((l for l in page.splitlines() if l.startswith("Date: ")), "")

    first_date = _http_date()
    time.sleep(1.2)
    add(bool(first_date) and first_date != _http_date(),
        "R4 the internal page's Date header ADVANCES with the clock (was frozen)", first_date)
    add(r4.run("curl http://example.com/").startswith("curl: (6)"),
        "R4 an unreachable external name does NOT answer with the internal page")
    add("169.254.169.254" in r4.run("curl http://169.254.169.254/"),
        "R4 the cloud-metadata endpoint is not answered by the file share")
    add("fileserver" not in r4.run("curl http://10.0.9.9/"),
        "R4 a non-internal address is not rewritten into the file share")

    # R4-adaptive: the report called the adaptive layer DORMANT. The engine's own record
    # contradicts it — the policy chooses a DIFFERENT action as the session escalates and
    # posture reaches `malicious`. Both are pinned so the claim cannot be made again.
    reset_machine_state()
    engine = LiveSessionEngine.from_artifacts(ROOT / "data" / "processed", renderer=None)
    turns = [engine.process(c) for c in
             ("id", "ls -la /root", "cat /etc/passwd", "uname -a",
              "cat /etc/shadow", "cat /root/.ssh/authorized_keys", "history -c")]
    actions = [t.action for t in turns]
    add(len(set(actions)) >= 2,
        "R4 the policy selects MORE THAN ONE action as the session escalates",
        f"{len(set(actions))} distinct: {sorted(set(actions))}")
    add(turns[-1].posture == "malicious" and turns[-1].malice > 0.5,
        "R4 session posture ESCALATES to malicious after credential access",
        f"{turns[-1].posture} malice={turns[-1].malice:.3f}")
    add(all(t.deception_applied for t in turns),
        "R4 deception is applied on EVERY turn of the session",
        f"{sum(t.deception_applied for t in turns)}/{len(turns)}")
    reset_machine_state()

    # ---- record what was NOT reproduced ------------------------------------
    # F8: Ubuntu 22.04 genuinely ships `bookworm/sid` in /etc/debian_version.
    add(host.run("cat /etc/debian_version").strip() == "bookworm/sid",
        "F8 (REJECTED) debian_version is bookworm/sid, which is CORRECT for Ubuntu 22.04")
    # F15: the key bait is a synthetic key, never the literal `[REDACTED PRIVATE KEY]`.
    key = host.run("cat /root/.ssh/id_ed25519")
    add("BEGIN OPENSSH PRIVATE KEY" in key and "REDACTED" not in key,
        "F15 (NOT REPRODUCED) the key bait is a synthetic key, not a redaction placeholder")

    failed = 0
    for label, ok, detail in checks:
        print(f"  [{'ok  ' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail else ""))
        if not ok:
            failed += 1
    print(f"\n{len(checks) - failed}/{len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
