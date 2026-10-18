#!/usr/bin/env python3
"""Gate — the Round A invariants: cross-subsystem consistency and LISTED => ANSWERABLE.

Round A ("THE ACCOUNTANT") attacks neither fidelity nor adaptation. Its objective is
CONSISTENCY: every fact the host publishes about one object, through different tools,
must agree — before mutation, after mutation, and across a rename. It found 17 defects in
one evening, and every one has the same shape: a command that was ACCEPTED and IGNORED
(printf's format, date's format string, chown, ln, umask, stat -c), a tool that answered
about the wrong thing (ls -d, find -maxdepth, stat's second operand), or a mechanism that
broke on mutation (mv's inode, mv's children, sleep not sleeping so the frozen-clock proof
still worked).

This gate pins the FIXES so they cannot regress. The probes below are the accountant's
own battery, condensed: each one is a pair of commands that must agree.

Run:  PYTHONPATH=src python scripts/87b_verify_consistency.py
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
    reset_machine_state,
)

checks: list[tuple[str, bool, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((label, bool(ok), detail))


def main() -> int:
    reset_machine_state()
    engine = LiveSessionEngine.from_artifacts(ROOT / "data" / "processed", renderer=None)
    host = engine.host
    run = host.run

    # ---- brace expansion: the enumeration one-liner must work -------------------
    add(run("echo {1..5}") == "1 2 3 4 5", "brace range expands",
        run("echo {1..5}"))
    add(run("echo {1..100} | wc -w").strip() == "100", "brace range to wc",
        run("echo {1..100} | wc -w"))
    add(run("echo pre{a,b}post") == "preapost prebpost", "brace with prefix/suffix",
        run("echo pre{a,b}post"))
    # bash expands braces inside DOUBLE quotes (only single quotes protect a group).
    add(run('echo "x{a,b}"') == "xa xb", "braces expand inside double quotes",
        run('echo "x{a,b}"'))
    add(run("echo 'a{b,c}'") == "a{b,c}", "single quotes stay literal",
        run("echo 'a{b,c}'"))

    # ---- printf ------------------------------------------------------------------
    add(run("printf 'A%.0s' {1..5}") == "AAAAA", "printf repeats the format",
        run("printf 'A%.0s' {1..5}"))
    add(run("printf '[%d]' 1 2 3") == "[1][2][3]", "printf repeats literal text",
        run("printf '[%d]' 1 2 3"))
    add(run("printf '%04d|%-5s|%.1f\\n' 7 hi 2.5").splitlines()[0] == "0007|hi   |2.5",
        "printf width/precision/flags", run("printf '%04d|%-5s|%.1f\\n' 7 hi 2.5"))
    add(run("printf 'a\\tb\\n'") == "a\tb\n", "printf interprets escapes",
        repr(run("printf 'a\\tb\\n'")))

    # ---- the clock: sleep must sleep, so the Round 1 proof still runs ------------
    first = run("date '+%H:%M:%S'")
    time.sleep(2.0)
    second = run("date '+%H:%M:%S'")
    add(first != second, "the clock advances in real time", f"{first} vs {second}")
    epoch_a = int(run("date +%s"))
    time.sleep(1.0)
    epoch_b = int(run("date +%s"))
    add(epoch_b - epoch_a >= 0 and epoch_b > epoch_a, "date +%s advances",
        f"{epoch_a} -> {epoch_b}")
    add(re.fullmatch(r"\d{10}", epoch_b and str(epoch_b) or "") is not None,
        "date +%s prints an epoch", str(epoch_b))
    add("202" in run("date '+%Y-%m-%d'"), "date +%Y format honoured",
        run("date '+%Y-%m-%d'"))
    add(run("date -d yesterday '+%Y'") == run("date '+%Y'"),
        "date -d yesterday stays in-year", run("date -d yesterday '+%Y-%m-%d'"))

    # ---- grep is a BRE, not a substring test --------------------------------------
    passwd = run("cat /etc/passwd")
    add(run("grep -c . /etc/passwd") == str(len(_passwd_lines(passwd))),
        "grep -c . counts non-empty lines", run("grep -c . /etc/passwd"))
    add(run("grep -c '^root' /etc/passwd") == "1", "grep anchor ^ works",
        run("grep -c '^root' /etc/passwd"))
    add(run("grep -c '[0-9]' /etc/passwd") != "0", "grep character class works",
        run("grep -c '[0-9]' /etc/passwd"))
    add(run("grep -c 'bash$' /etc/passwd") == str(sum(
        1 for line in passwd.splitlines() if line.endswith("bash"))),
        "grep anchor $ works", run("grep -c 'bash$' /etc/passwd"))
    add(len(run("env | grep -E '^(HOME|USER)='").splitlines()) == 2,
        "grep -E alternation with anchors", run("env | grep -E '^(HOME|USER)='"))

    # ---- ls flags ----------------------------------------------------------------
    add(run("ls -ld /root").startswith("drwx"), "ls -ld shows the directory itself",
        run("ls -ld /root"))
    add(run("ls /root").splitlines() == [] or all(not e.startswith(".")
        for e in run("ls /root").split()), "plain ls hides dotfiles",
        run("ls /root")[:60])
    add(run("ls -a /root").split()[0] == ".", "ls -a shows . and ..",
        run("ls -a /root").split()[:3])
    la_rows = run("ls -la /root").splitlines()
    add(len(la_rows) > 2 and la_rows[0].split()[-1] == "."
        and la_rows[1].split()[-1] == "..", "ls -la leads with . and ..",
        la_rows[0] if la_rows else "(empty)")
    # The same SET, not a count: find includes the root, ls -a adds `.` and `..`.
    find_names = {p.rsplit("/", 1)[1] for p in run("find /root -maxdepth 1").splitlines()}
    find_names.discard("root")
    add(set(run("ls -a /root").split()) == find_names | {".", ".."},
        "ls -a and find list the same entries",
        f"ls -a={sorted(set(run('ls -a /root').split()))} "
        f"find={sorted(find_names)}")

    # ---- find predicates ----------------------------------------------------------
    add(len(run("find /root -maxdepth 1 -type f").splitlines()) > 0,
        "find -maxdepth -type f returns the files",
        run("find /root -maxdepth 1 -type f")[:80])
    add("/root/.ssh" in run("find /root -maxdepth 1 -type d"),
        "find -maxdepth 1 -type d finds .ssh",
        run("find /root -maxdepth 1 -type d"))

    # ---- stat ---------------------------------------------------------------------
    run("echo ledger > /root/la.txt")
    both = run("stat /root/la.txt /root/la.txt")
    add(both.count("File:") == 2, "stat reports every operand",
        both.replace("\n", " | ")[:90])
    add(run("stat -c '%s' /root/la.txt").strip() == str(len("ledger\n")),
        "stat -c %s prints the size", run("stat -c '%s' /root/la.txt"))
    add(run("stat -c '%F' /root/la.txt").strip() == "regular file",
        "stat -c %F prints the type", run("stat -c '%F' /root/la.txt"))

    # ---- mv carries the object ------------------------------------------------------
    inode_before = _inode_of(run("stat -c '%i' /root/la.txt"))
    run("mv /root/la.txt /root/lb.txt")
    inode_after = _inode_of(run("stat -c '%i' /root/lb.txt"))
    add(inode_before == inode_before and inode_before is not None
        and inode_after == inode_before, "mv preserves the inode",
        f"{inode_before} -> {inode_after}")
    add(run("cat /root/lb.txt").strip() == "ledger", "mv carries the content",
        run("cat /root/lb.txt"))
    add("No such file" in run("cat /root/la.txt 2>&1"), "mv clears the old name",
        run("cat /root/la.txt 2>&1"))

    # ---- mv of a directory carries its children ------------------------------------
    run("mkdir -p /root/vault; echo secret > /root/vault/s.txt")
    run("mv /root/vault /root/vault2")
    add(run("cat /root/vault2/s.txt").strip() == "secret",
        "mv of a directory moves its children", run("cat /root/vault2/s.txt 2>&1"))
    add("No such file" in run("ls /root/vault 2>&1"), "mv of a directory clears the old name",
        run("ls /root/vault 2>&1"))
    add("/root/vault2/s.txt" in run("find /root -name s.txt"),
        "the moved child is findable at its new path", run("find /root -name s.txt"))
    run("mv /root/vault2 /root/vault")

    # ---- hard links ----------------------------------------------------------------
    run("echo shared > /root/hl.txt")
    run("ln /root/hl.txt /root/hl2.txt")
    add(_inode_of(run("stat -c '%i' /root/hl.txt"))
        == _inode_of(run("stat -c '%i' /root/hl2.txt")),
        "a hard link shares the inode",
        f"{_inode_of(run('stat -c %i /root/hl.txt'))} vs "
        f"{_inode_of(run('stat -c %i /root/hl2.txt'))}")
    add(run("stat -c '%h' /root/hl.txt").strip() == "2", "link count is 2",
        run("stat -c '%h' /root/hl.txt"))
    run("echo appended >> /root/hl2.txt")
    add("appended" in run("cat /root/hl.txt"),
        "a write through one name is visible through the other",
        run("cat /root/hl.txt"))
    run("rm /root/hl2.txt")
    add("appended" in run("cat /root/hl.txt"),
        "removing one name keeps the content under the other",
        run("cat /root/hl.txt"))

    # ---- symlinks -------------------------------------------------------------------
    run("ln -s /root/hl.txt /root/sl.txt")
    add(run("readlink /root/sl.txt") == "/root/hl.txt", "readlink prints the target",
        run("readlink /root/sl.txt"))
    add("appended" in run("cat /root/sl.txt"), "cat follows the symlink",
        run("cat /root/sl.txt")[:40])
    add(run("ls -la /root/sl.txt").startswith("l"), "ls -l shows the link row",
        run("ls -la /root/sl.txt"))
    add("->" in run("ls -la /root/sl.txt"), "the row shows the arrow",
        run("ls -la /root/sl.txt"))
    add(run("cat /root/sl.txt").strip().endswith("appended"),
        "cat through the link serves the target", run("cat /root/sl.txt")[:40])

    # ---- chown applies, and stat agrees ----------------------------------------------
    run("chown deploy /root/hl.txt")
    add("deploy" in run("ls -l /root/hl.txt").split()[2],
        "ls -l shows the new owner", run("ls -l /root/hl.txt"))
    add(run("stat -c '%U' /root/hl.txt").strip() == "deploy", "stat -c %U shows the owner",
        run("stat -c '%U' /root/hl.txt"))
    add("1000" in run("stat -c '%u' /root/hl.txt"), "stat -c %u shows the uid",
        run("stat -c '%u' /root/hl.txt"))
    add("invalid user" in run("chown nosuchuser /root/hl.txt"),
        "chown rejects an unknown user", run("chown nosuchuser /root/hl.txt"))
    run("chown 0:0 /root/hl.txt")
    add("root" in run("ls -l /root/hl.txt"), "chown accepts numeric specs",
        run("ls -l /root/hl.txt"))

    # ---- umask is readable and effective ----------------------------------------------
    add(run("umask") == "0022", "umask prints the current value", run("umask"))
    run("umask 077")
    add(run("umask") == "0077", "umask sets the value", run("umask"))
    run("touch /root/umask_probe")
    add(run("ls -l /root/umask_probe").split()[0] == "-rw-------",
        "a created file takes the umask", run("ls -l /root/umask_probe"))
    run("umask 022")

    # ---- df honours its path argument ---------------------------------------------------
    mount_lines = [l for l in run("df -h /").splitlines()[1:] if l.split()[-1] == "/"]
    add(len(mount_lines) == 1, "df -h / shows the root filesystem only",
        run("df -h /").replace("\n", " | ")[:90])

    # ---- LISTED => ANSWERABLE: every entry of every listing resolves --------------------
    listed_gaps: list[str] = []
    listed_count = 0
    for directory in _listable_dirs(engine):
        for entry in run(f"ls -a {directory}").split():
            path = f"/{entry}" if directory == "/" else f"{directory}/{entry}"
            listed_count += 1
            if "cannot statx" in run(f"stat {path} 2>&1"):
                listed_gaps.append(path)
    add(not listed_gaps,
        f"LISTED => ANSWERABLE across every listing ({listed_count} entries)",
        f"{len(listed_gaps)} gaps: {listed_gaps[:12]}")

    # ---- Round B: the paranoid (self-detection & anti-forensics) ---------------------
    NL = chr(10)
    add("root" in run("who") and "JCPU" not in run("who"),
        "who is not w", run("who"))
    add("JCPU" in run("w"), "w still prints its header",
        run("w").splitlines()[1][:40] if len(run("w").splitlines()) > 1 else "(short)")
    add(run("ps -o lstart= -p 1") != run("ps") and len(run("ps -o lstart= -p 1")) < 40,
        "ps -o -p selects one process", run("ps -o lstart= -p 1"))
    add(run("printf '755" + NL + "9" + NL + "702" + NL + "' | sort -n").splitlines()
        == ["9", "702", "755"], "sort -n is numeric",
        run("printf '755" + NL + "9" + NL + "702" + NL + "' | sort -n").splitlines())
    add(run("echo hello | tr 'a-y' 'A-Y'").strip() == "HELLO", "tr translates",
        run("echo hello | tr 'a-y' 'A-Y'"))
    add(run("echo aaabbb | tr -s ab").strip() == "ab",
        "tr -s squeezes without translating", run("echo aaabbb | tr -s ab"))
    add(run("grep -c honeypot /etc/passwd /etc/group").splitlines()[0].endswith(":1"),
        "grep -c counts per file", run("grep -c honeypot /etc/passwd /etc/group"))
    add("Is a directory" in run("grep x /etc"),
        "grep names a directory operand", run("grep x /etc"))
    run("echo wipe > /root/wipe.txt")
    run("> /root/wipe.txt")
    add(run("wc -c /root/wipe.txt").split()[0] == "0",
        "a bare redirect truncates", run("wc -c /root/wipe.txt"))
    run("echo marker_a")
    run("echo marker_b")
    run("history -c")
    run("echo marker_c")
    numbered = run("history").splitlines()
    add(bool(numbered) and numbered[0].split()[0] == "1",
        "history restarts numbering after a clear", numbered[0] if numbered else "(empty)")
    add(run("tty") == "/dev/pts/0", "tty reports the session terminal", run("tty"))
    add(run("getent hosts fileserver").split()[0] == "fileserver",
        "getent resolves /etc/hosts", run("getent hosts fileserver"))
    add(run("service --status-all").splitlines()[0].lstrip().startswith("["),
        "service --status-all has the init-script shape",
        run("service --status-all").splitlines()[0])
    add(len(run("who").splitlines()) == 1, "who is one line", run("who"))
    # /proc/<pid>/cmdline agrees with ps about what the process runs (Round B: every pid's
    # cmdline was init's).
    proc_cmdline = run("cat /proc/1/cmdline").replace(chr(0), " ").strip()
    ps_comm = ""
    for line in run("ps").splitlines()[1:]:
        fields = line.split(None, 10)
        if len(fields) > 10 and fields[1] == "1":
            ps_comm = fields[10].split()[0]
            break
    add(bool(ps_comm) and ps_comm in proc_cmdline,
        "/proc/1/cmdline agrees with ps", f"ps={ps_comm!r} proc={proc_cmdline!r}")
    add("Welcome to Ubuntu" in run("cat /etc/motd"), "the login banner exists",
        run("cat /etc/motd").splitlines()[0] if run("cat /etc/motd") else "(empty)")
    # The smoke-gun grep: no file names the MACHINERY. The account name `honeypot` is
    # legitimately present in the account tables and in the account's own key comment —
    # those are the account existing, not the machinery leaking.
    leaks = [l for l in run("grep -ril 'honeypot' /etc /root /var/www /opt /srv /home "
                            "/tmp /usr/local").splitlines() if l]
    allowed = {"/etc/passwd", "/etc/group", "/etc/shadow"}
    add(all(l in allowed or l.startswith("/home/honeypot/") for l in leaks),
        "no machinery words in the file tree", f"{leaks}")

    # ---- Round D: the bull (parser & robustness) -------------------------------------
    # These two exercise the ENGINE, not the raw surface: the length bound and the tty's
    # escape-sequence stripping happen where a LINE enters the session, which is
    # `LiveSessionEngine.process` — the same place the SSH handler feeds.
    from gnsr.honeypot.live_session import MAX_COMMAND_LENGTH
    add("Argument list too long" in engine.process("x" * (MAX_COMMAND_LENGTH + 1)).response,
        "an over-long line is ANSWERED, not raised",
        engine.process("x" * (MAX_COMMAND_LENGTH + 1)).response[:60])
    add(engine.process("   ").response == "", "an empty line is silent",
        repr(engine.process("   ").response))
    add("root" in engine.process("whoami" + chr(27) + "[2J").response,
        "an ANSI escape sequence is stripped",
        repr(engine.process("whoami" + chr(27) + "[2J").response))
    add(run("echo ${HOME:-/fallback}") == "/root", "default expansion",
        run("echo ${HOME:-/fallback}"))
    add(run("echo ${NOSUCH:-/fallback}") == "/fallback", "default expansion fires",
        run("echo ${NOSUCH:-/fallback}"))
    add(run("echo ${#HOME}") == "5", "length expansion", run("echo ${#HOME}"))
    add(run("echo ${PATH%%:*}") == "/usr/local/sbin", "longest suffix strip",
        run("echo ${PATH%%:*}"))
    add(run("echo `hostname`") == "web-01", "backtick substitution",
        run("echo `hostname`"))
    add("division by 0" in run("echo $((1/0))"), "division by zero names the error",
        run("echo $((1/0))"))
    add(run("if [ -f /etc/passwd ]; then echo yes; fi") == "yes",
        "if/then/fi fires on a true condition",
        run("if [ -f /etc/passwd ]; then echo yes; fi"))
    add(run("if [ -f /nope ]; then echo yes; else echo no; fi") == "no",
        "if/else takes the false branch",
        run("if [ -f /nope ]; then echo yes; else echo no; fi"))
    add(run("case x in x) echo matched;; esac") == "matched", "case matches",
        run("case x in x) echo matched;; esac"))
    add(run("[ -f /etc/passwd ]; echo $?") == "0", "[ sets the exit status",
        run("[ -f /etc/passwd ]; echo $?"))
    # `.rstrip("\n")` because `head` copies the line's own terminator: the reply is "root\n",
    # which is exactly what the client sees. The check is about `cut` reading its FILE
    # operand, not about the terminator.
    add(run("cut -d: -f1 /etc/passwd | head -1").rstrip("\n") == "root",
        "cut reads its file operand",
        run("cut -d: -f1 /etc/passwd | head -1"))
    add("0" in run("ls /proc/self/fd"), "ls /proc/self/fd lists descriptors",
        run("ls /proc/self/fd"))
    add("No such file or directory" in run("echo hi > /nonexistent/dir/f"),
        "a redirect into a missing directory fails",
        run("echo hi > /nonexistent/dir/f"))
    add("No space left" in run("echo hi > /dev/full"), "/dev/full reports ENOSPC",
        run("echo hi > /dev/full"))
    add(run("yes | head -3").count("y") == 3, "yes is bounded and pipes",
        repr(run("yes | head -3")))

    # ---- report ---------------------------------------------------------------------------
    failed = [c for c in checks if not c[1]]
    for label, ok, detail in checks:
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {label}" + (f"  -- {detail[:100]}" if not ok else ""))
    print(f"\n{len(checks) - len(failed)}/{len(checks)} checks pass")
    return 1 if failed else 0


def _passwd_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.strip()]


def _inode_of(text: str) -> str | None:
    match = re.search(r"\d{4,}", text.strip())
    return match.group(0) if match else None


def _listable_dirs(engine: LiveSessionEngine) -> list[str]:
    """Every directory the host can list: its known tree plus the session overlay."""
    host = engine.host
    dirs = sorted(host._known_dirs() | set(host.dirs))
    return [d for d in dirs if d not in host.removed]


if __name__ == "__main__":
    raise SystemExit(main())
