"""Contained, non-executing live-session core for an interactive honeypot demo.

This module is deliberately transport-agnostic: it accepts one command string and returns
one synthetic terminal response plus a defender-facing decision event. It does not create
network listeners, spawn processes, or evaluate user input as shell code.

Pipeline per command
--------------------
1. **Granular layer** (Task 2.x / 3.3) — the 9 coarsened condition attributes are looked
   up against the rough/fuzzy granule partition, giving a soft membership per candidate TTP.
2. **Semantic arm** (Task 1.3/1.6, optional) — the command text is embedded and matched
   against the ATT&CK procedure index. Task 4.3 measured this as the strongest single
   signal (20.9-23.1% top-1 vs 12.7% for granular alone), so it is fused in rather than
   left in the offline harness. The granular attributes describe the *shape* of a command
   and cannot see its target, which is precisely what embeddings recover.
3. **Session accumulation** (Task 4.4) — surviving hypotheses are the intersection of the
   per-observation upper approximations, and memberships are summed across the session.
   A single command is genuinely ambiguous; only a session converges.
4. **Policy** (Task 3.4) — explore/exploit action selection over the accumulated belief.
5. **Deception** — the chosen action selects which fake surface is live for THIS turn, so
   the reply the attacker is waiting on reflects the inference instead of a static table.
"""

from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import logging
import posixpath
import re
import shlex
import time
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from fractions import Fraction
from functools import lru_cache
from pathlib import Path

from ..granular.behavior_table import CONDITION_ATTRS, to_decision_row
from ..honeypot.response import (
    ACTIONS_BY_KEY,
    FamilyProfiles,
    PolicyPlanner,
    SLMPlanner,
    action_family,
    goal_family,
)
from ..eval.closed_loop import SessionState
from .disposition import SessionDisposition
from .renderer import GENERATIVE_ENABLED, is_generative_safe, is_render_safe
from .temporal import TemporalIntent
from ..reasoning.granular_engine import (
    KnowledgeGraphView,
    ReferenceIndex,
    classify,
    verdict_from_memberships,
)
from ..reasoning.log_parser import Observation, Session, session_features
from .semantic import SemanticArm, normalized

# A defensive bound on one command line. Linux' ARG_MAX is ~2 MiB, so this is a honeypot
# limit, not a shell limit — and a limit that ANNOUNCES itself is a fingerprint. Round D
# found the old 512-char cap raising out of `process()` (the interactive path dropped the
# session; the exec path printed "Input rejected: …", which no shell says). The bound is
# now generous enough for any realistic one-liner, and an over-long line is answered with
# the error a shell gives when an argument list cannot be built.
MAX_COMMAND_LENGTH = 8192

# The session shell's pid: the process table row that owns the login, what `$$` reports,
# and what `/proc/self` resolves to. One constant so the three cannot disagree.
_SESSION_PID = "1188"

LOG = logging.getLogger(__name__)

# The survivor set at or below which the belief counts as converged. This is a
# rough-set criterion, not a tuned float: the hypothesis set has collapsed to a
# handful, so the boundary is effectively gone and further probing is uninformative.
CERTAIN_SURVIVORS = 2

# Weight on the GRANULAR signal in the fusion (the remainder goes to the semantic arm).
#
# Task 4.3 measured semantic retrieval at 23.1% top-1 (closed vocabulary) against 11.1% for
# the rough/fuzzy granular layer alone — roughly 2:1 — so the fusion follows that
# measurement rather than splitting evenly. The even split in `granular_engine.fuse` was
# explicitly a placeholder "until Phase 4 measures either side"; Phase 4 has now measured.
# It matters in practice: at 50/50 the granular layer's *wrong* top for
# `secretsdump.py -just-dc` (T1070.004, possibility 0.691) narrowly beat the semantic arm's
# *correct* top (T1003.004, cosine 0.669) and the honeypot served a defence-evasion surface.
DEFAULT_ALPHA = 1.0 / 3.0

# SLM re-ranking. The model only sees the top candidates (the Task 4.3 protocol used 8),
# and its confidence is blended at even weight. It is optional and bounded: a failure
# disables it for the session rather than slowing every turn.
SLM_CANDIDATES = 8
SLM_WEIGHT = 0.5

# ATT&CK tactic shortname -> the behavioural family whose commands serve that goal.
# Defined in `response` because the planner uses it too; re-exported here so the
# deception layer and the policy layer cannot drift apart.

# One plausible breadcrumb per revealed surface, embedded in the fabricated CONTENT rather
# than appended to the reply. Embedding is deliberate: a breadcrumb appended by the current
# turn's action can contradict the content served from an earlier exposure (the fake shadow
# came back annotated with the file-share lead). A comment inside the fake file is both
# consistent by construction and realistic — config files carry comments, `ip route` output
# does not. Each points at the NEXT diagnostic step, which is the "gather intelligence"
# half of the goal: the attacker is invited deeper instead of being blocked.
#
# `credentials` is deliberately ABSENT: its surface is `/etc/shadow`, and a `#` comment in
# `/etc/shadow` is an impossible reply (shadow has no comment syntax) — Round 5 caught it on
# a hash line. That surface's cue is the crackable hashes themselves, explained by a
# password-change record in the auth log (see `_credential_change_log`).
_BREADCRUMB = {
    "persistence": "# unit is writable by group adm",
    "network_path": "# 10.0.4.0/24 reachable via ops jump host",
    "file_share": "# share mounted read-only from fileserver",
    "degraded_defences": "# endpoint agent last check-in 41 days ago",
}


# ---------------------------------------------------------------------------
# Fabricated system data (Task 4.15).
#
# Task 4.13 measured the cost of the old 12-command allowlist: **every one of 14
# fingerprinting probes fired**, and two of them were replies no real system can
# produce at all — the literal word "simulated" in an error message, and `echo`
# reporting `command not found` (echo is a shell builtin). A decoy identified in
# three commands yields no dwell time and no intelligence however good its
# classifier is, so the surface is not cosmetic: it is the precondition for the
# project's central claim being observable.
#
# Every literal below is something a stock Ubuntu 22.04 web server actually has.
# The data is static and hard-coded — nothing here reads the real filesystem.
# ---------------------------------------------------------------------------
_ROOT_ENTRIES = ["bin", "boot", "dev", "etc", "home", "lib", "lib64", "lost+found",
                 "media", "mnt", "opt", "proc", "root", "run", "sbin", "srv", "sys",
                 "tmp", "usr", "var"]

# A curated /etc is a classic tell, so the listing is drawn from real Debian entries — but
# it lists ONLY what the host can actually serve. A listing that advertises 120 files of
# which 100 answer "No such file or directory" is a HARDER tell than a lean /etc, because it
# is a direct self-contradiction an attacker trips over in two commands. Consistency beats
# count: a reduced /etc is a soft signal ("probably a container"), an unreadable advertised
# file is a hard one ("this is fabricated"). Every name here is either in `_ETC_FILES`
# (readable) or in `_ETC_DIRS` (answers "Is a directory").
_ETC_FILES = [
    "crontab", "debian_version", "fstab", "group", "hostname", "hosts", "hosts.allow",
    "hosts.deny", "issue", "issue.net", "login.defs", "lsb-release", "motd",
    "nsswitch.conf", "os-release",
    "passwd", "resolv.conf", "shadow", "shells", "sudoers",
]
_ETC_DIRS = [
    "alternatives", "apt", "ca-certificates", "cron.d", "cron.daily", "cron.hourly",
    "cron.weekly", "default", "dpkg", "init.d", "ld.so.conf.d", "logrotate.d", "pam.d",
    "profile.d", "rsyslog.d", "security", "skel", "ssh", "ssl", "sysctl.d", "systemd",
    "update-motd.d", "xdg",
]
_ETC_ENTRIES = sorted(_ETC_FILES + _ETC_DIRS)
_ETC_SUBDIRS = {f"/etc/{d}" for d in _ETC_DIRS}

# ---------------------------------------------------------------------------
# System binaries (Task 4.17). `find / -perm -4000 -type f` is one of the first
# commands an attacker runs, and the surface answered it with DIRECTORIES. That
# is a hard tell: the command is a setuid sweep, and a tool that cannot return
# what it was asked for is not a tool. The paths below are the real Ubuntu 22.04
# setuid/setgid set plus the names `ls /usr/bin` already advertises, so `find`,
# `ls -l`, `stat`, `cat`, `wc` and `which` all agree about what exists and how
# big it is. Content is a deterministic fabricated ELF stub, never real bytes.
# ---------------------------------------------------------------------------
_SETUID_PATHS = {
    "/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/gpasswd", "/usr/bin/mount",
    "/usr/bin/newgrp", "/usr/bin/passwd", "/usr/bin/su", "/usr/bin/sudo",
    "/usr/bin/umount", "/usr/bin/fusermount3", "/usr/bin/pkexec",
    "/usr/bin/crontab", "/usr/lib/openssh/ssh-keysign",
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
    "/usr/lib/policykit-1/polkit-agent-helper-1", "/usr/sbin/pppd",
}
# The set `ls /usr/bin` advertises, so a listing and a read can never disagree. The invariant
# that matters is LISTED ⇒ ANSWERABLE: everything named here is handled by the command table
# (or the known-binary fallback), because `ls /usr/bin` naming a tool that then answers
# "command not found" is the exact contradiction a live AI attacker reported for `bash`.
_BIN_DIR_NAMES = (
    "awk", "base64", "bash", "basename", "cat", "chattr", "chfn", "chmod", "chown", "cp",
    "crontab", "curl", "cut", "date", "df", "dirname", "dpkg", "du", "env", "false", "file",
    "find", "free", "grep", "groups", "gunzip", "gzip", "head", "hostname", "hostnamectl",
    "id", "ip", "journalctl", "kill", "killall", "last", "less", "ln", "locale", "ls",
    "lsblk", "lscpu", "man", "md5sum", "mkdir", "mkfifo", "mktemp", "more", "mount", "mv",
    "nano", "nc", "nproc", "openssl", "passwd", "perl", "pkill", "printenv", "ps", "python3",
    "readlink", "realpath", "rm", "sed", "seq", "sha256sum", "sleep", "sort", "ss", "ssh",
    "ssh-keygen", "sshd", "stat", "strings", "su", "sudo", "systemctl", "tail", "tar", "tee",
    "test", "timedatectl", "top", "tr", "true", "truncate", "umount", "uname", "uniq",
    "unzip", "uptime", "vim", "wc", "wget", "which", "whoami", "xargs", "zip",
    # Coreutils that every Ubuntu box has and this surface silently lacked: `which nl`
    # answered nothing, so the tool did not exist as far as the host was concerned.
    "nl", "tac", "rev", "expand",
    # `/etc/passwd` gives the `sync` account the shell `/bin/sync`, and `/bin` is a
    # usrmerge link into /usr/bin — so a real box has /usr/bin/sync. `stat /bin/sync`
    # answered "No such file" for a shell the passwd table named.
    "sync",
    # `ps aux` runs these by name; `ls /usr/bin` has to list what the process table uses.
    "dbus-daemon",
)
# usrmerge. Ubuntu 22.04 ships `/bin`, `/sbin`, `/lib` and `/lib64` as symlinks into `/usr`,
# so all four resolve, `ls /bin` lists `/usr/bin`, and `readlink /bin` prints `usr/bin`. The
# surface answered "No such file" for every one of them.
_SYMLINKS = {
    "/bin": "/usr/bin",
    "/sbin": "/usr/sbin",
    "/lib": "/usr/lib",
    "/lib64": "/usr/lib64",
}
# The sbin set. `/usr/sbin` is a real directory on the box and `ps aux` already names
# `/usr/sbin/sshd`, `/usr/sbin/cron` and `/usr/sbin/rsyslogd`, so it has to list them.
_SBIN_NAMES = (
    # `init` because `ps aux` lists PID 1 as `/sbin/init`; leaving it out made ps name a
    # binary that `stat` denied — the process table contradicting the filesystem.
    "adduser", "agetty", "apparmor_parser", "cron", "groupadd", "groupdel", "groupmod",
    "init",
    "invoke-rc.d", "ldconfig", "nginx", "nologin", "pam-auth-update", "pppd", "rsyslogd",
    "service", "sshd", "useradd", "userdel", "usermod", "visudo",
)
# The kernel's own directory. A live Linux kernel always exposes these when /proc is mounted,
# and the surface served `/proc/uptime` while denying `/proc/net/tcp` and `/proc/stat` — a
# self-contradicting kernel view, reported by a live AI attacker as critical.
_PROC_PIDS = ["/proc/1", "/proc/2", "/proc/3", "/proc/9", "/proc/412", "/proc/438",
              "/proc/512", "/proc/601", "/proc/604", "/proc/641", "/proc/702",
              "/proc/703", "/proc/704", "/proc/1188", "/proc/1190", "/proc/1244"]
_PROC_FILES_DIRS = ["net", "self", "sys", "sysvipc", "tty"]
_PROC_PID_ENTRIES = ["attr", "cmdline", "comm", "cwd", "environ", "exe", "fd", "io",
                     "limits", "maps", "mountinfo", "net", "root", "stat", "status",
                     "task"]
# The kernel's per-process files, with the deterministic content a reader would find.
# `cwd`, `exe` and `root` are SYMLINKS on a real host (see `_kernel_link_target`), so
# they are not content here.
_PROC_PID_CONTENT = {
    "attr": "",
    "cmdline": "/sbin/init\x00splash\x00",
    "comm": "systemd",
    "environ": "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00"
               "HOME=/root\x00",
    "io": "rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: 0\nwrite_bytes: 0\n"
          "cancelled_write_bytes: 0\n",
    "limits": "Limit                     Soft Limit           Hard Limit           Units\n"
              "Max cpu time              unlimited            unlimited            seconds\n"
              "Max file size             unlimited            unlimited            bytes\n",
    "maps": "address           perms offset  dev   inode                       pathname\n"
            "00400000-00452000 r-xp 00000000 08:01 402123                    /usr/bin/bash\n",
    "mountinfo": "22 1 0:20 / / rw,relatime shared:2 - ext4 /dev/root rw\n",
    "stat": "1 (systemd) S 0 1 1 0 -1 4194560 12345 0 0 0 42 7 0 0 20 0 1 0 5 0 0 0 0 0 0\n",
    "status": "Name:\tsystemd\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t1\nPid:\t1\n"
              "PPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nThreads:\t1\n",
    "task": "",
}
_SYSTEM_BINARIES: dict[str, int] = {}
for _name in _BIN_DIR_NAMES:
    _SYSTEM_BINARIES[f"/usr/bin/{_name}"] = 4096 + (sum(ord(c) for c in _name) * 97) % 24576
for _path in _SETUID_PATHS:
    _SYSTEM_BINARIES.setdefault(_path, 8192 + (sum(ord(c) for c in _path) * 53) % 40960)
_SBIN_PATHS = {f"/usr/sbin/{_name}" for _name in _SBIN_NAMES}
for _path in _SBIN_PATHS:
    _SYSTEM_BINARIES.setdefault(_path, 8192 + (sum(ord(c) for c in _path) * 41) % 40960)
# Daemons `ps aux` names by their REAL path. Every one must be readable, or the process
# table reports a process running a binary the filesystem denies — the `/sbin/init` defect
# four more times. On a usrmerge box `/lib/systemd/...` IS `/usr/lib/systemd/...`.
_DAEMON_PATHS = (
    "/usr/lib/systemd/systemd-journald",
    "/usr/lib/systemd/systemd-udevd",
    "/usr/lib/systemd/systemd-resolved",
)
for _path in _DAEMON_PATHS:
    _SYSTEM_BINARIES.setdefault(_path, 8192 + (sum(ord(c) for c in _path) * 37) % 40960)
# Directories those paths imply. `find` walks `_known_dirs()`, so a binary whose
# parent is not a known directory would be unreachable by `find` and reachable by
# `cat` — the exact inconsistency Task 4.15 established a rule against.
_SYSTEM_DIRS = {posixpath.dirname(p) for p in _SYSTEM_BINARIES} - {"/usr/bin"}


@lru_cache(maxsize=256)
def _binary_body(path: str) -> str:
    """Deterministic fabricated ELF stub of the declared size.

    Cached, because `_virtual_files()` is rebuilt on every command and a real
    `cat` of a binary emits junk — what has to hold is that the file is readable
    and that every tool agrees on its length.
    """
    size = _SYSTEM_BINARIES[path]
    seed = sum(ord(c) for c in path)
    body = "".join("0123456789abcdef"[(seed * 31 + i * 17) % 16] for i in range(size - 8))
    return "\x7fELF\x02\x01\x01\x00" + body

_PASSWD = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:102:105::/nonexistent:/usr/sbin/nologin
sshd:x:103:65534::/run/sshd:/usr/sbin/nologin
deploy:x:1000:1000:Deploy,,,:/home/deploy:/bin/bash
honeypot:x:1001:1001::/home/honeypot:/bin/bash"""

_GROUP = """\
root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:syslog,deploy
tty:x:5:
disk:x:6:
lp:x:7:
mail:x:8:
news:x:9:
www-data:x:33:
backup:x:34:
sudo:x:27:deploy
sshd:x:118:
deploy:x:1000:
honeypot:x:1001:"""

# A hardened host ships every account locked, which is why the default shadow is not a
# prize: the crackable entry appears only once the credential surface is live. That is a
# subtler deception than the old "the file does not exist" (which a real root would never
# see) and it keeps the Task 4.4 revelation semantics intact.
#
# The account list must match /etc/passwd EXACTLY. An earlier version carried 13 of the 23
# accounts, which is a cross-command inconsistency: an attacker diffing the two tables
# learns the box is fabricated. Task 4.15 added it as a probe.
_SHADOW_LOCKED = """\
root:*:19588:0:99999:7:::
daemon:*:19588:0:99999:7:::
bin:*:19588:0:99999:7:::
sys:*:19588:0:99999:7:::
sync:*:19588:0:99999:7:::
games:*:19588:0:99999:7:::
man:*:19588:0:99999:7:::
lp:*:19588:0:99999:7:::
mail:*:19588:0:99999:7:::
news:*:19588:0:99999:7:::
uucp:*:19588:0:99999:7:::
proxy:*:19588:0:99999:7:::
www-data:*:19588:0:99999:7:::
backup:*:19588:0:99999:7:::
list:*:19588:0:99999:7:::
irc:*:19588:0:99999:7:::
gnats:*:19588:0:99999:7:::
nobody:*:19588:0:99999:7:::
systemd-network:*:19588:0:99999:7:::
systemd-resolve:*:19588:0:99999:7:::
messagebus:*:19588:0:99999:7:::
sshd:*:19588:0:99999:7:::
deploy:*:19588:0:99999:7:::
honeypot:*:19588:0:99999:7:::"""

# --- the host clock, and why it must MOVE ------------------------------------------
# A live attacker proved the box fabricated with `sleep 3; date`: the reply came back
# byte-identical, and `uptime` and /proc/uptime had not moved either (capstone F2, critical).
# Every clock on the surface now derives from these two numbers PLUS elapsed real time, so
# `date`, `uptime`, /proc/uptime, /proc/stat's btime and `ps` START cannot disagree — and the
# clock advances while an attacker watches it. At the instant a session opens the reading is
# exactly what the old frozen string held, so every earlier figure stays comparable.
_BOOT_EPOCH = 1_787_591_474.0        # 2026-08-24T17:11:14Z
_UPTIME_AT_OPEN = 4_137_653.42       # seconds already up when the session opens
_CLOCK_FORMAT = "%a %b %d %H:%M:%S UTC %Y"
# The clock is a property of the MACHINE, not of a connection. Anchoring it to session
# start made every reconnect jump the displayed time BACKWARDS to the same base second —
# the temporal tell a held-session attacker found (Round 2, F2). Anchored here, it keeps
# moving forward across sessions, which is what a real host does.
_PROCESS_START = time.time()
# The idle counter in /proc/uptime is the uptime multiplied by this, as on the real host.
_IDLE_RATIO = 3.6832


def _format_uptime(seconds: float) -> str:
    """The `N days, HH:MM` fragment that `uptime` and the MOTD both render."""
    days, rem = divmod(int(seconds), 86_400)
    hours, rem = divmod(rem, 3_600)
    return f"{days} days, {hours:2d}:{rem // 60:02d}"


def _inode_for(path: str) -> int:
    """A stable, per-path inode.

    Every file reporting the SAME inode is impossible on any real filesystem, and a live
    attacker proved the box fabricated with four `stat` calls that all returned 262146
    (capstone F1, critical). The value is derived from the path, so it is deterministic
    within and across sessions and differs between files — which is all a real ext4 inode
    has to look like.
    """
    digest = hashlib.sha1(path.encode("utf-8")).digest()
    return 131_073 + int.from_bytes(digest[:4], "big") % 899_999


# One CPU count for every view of the CPU: `/proc/cpuinfo` emits one block per unit and
# `nproc` returns it. They disagreed (cpuinfo 1, nproc 2) because each had its own literal.
_CPU_COUNT = 2


_PROC_FILES = {
    "/proc/uptime": "4137653.42 15238441.77",
    "/proc/version": ("Linux version 5.15.0-1031-azure (buildd@lcy02-amd64-045) "
                      "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld "
                      "(GNU Binutils for Ubuntu) 2.38) #39-Ubuntu SMP x86_64"),
    "/proc/loadavg": "0.08 0.03 0.01 1/287 41233",
    "/proc/meminfo": ("MemTotal:        8133084 kB\nMemFree:         5124988 kB\n"
                      "MemAvailable:    6392712 kB\nBuffers:          148372 kB\n"
                      "Cached:          1461732 kB\nSwapTotal:             0 kB\n"
                      "SwapFree:              0 kB"),
    "/proc/cpuinfo": "\n\n".join(
        "processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\n"
        "model\t\t: 85\nmodel name\t: Intel(R) Xeon(R) Platinum 8272CL "
        "CPU @ 2.60GHz\ncpu MHz\t\t: 2593.905\ncache size\t: 36608 KB\n"
        "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep" % index
        # ONE BLOCK PER CPU, from the same count `nproc` and `lscpu` report. A single
        # block while `nproc` said 2 and `lscpu` said "CPU(s): 2 / On-line: 0,1" is the
        # kernel contradicting the tools that read it — and `grep -c ^processor
        # /proc/cpuinfo` is a first-minute enumeration command.
        for index in range(_CPU_COUNT)),
    # ONE list of what is mounted: `df` renders these rows and `/proc/mounts` is the
    # kernel's own view, so the two cannot disagree. df named /run, /run/lock,
    # /boot/efi and /run/user/0 while /proc/mounts did not know about them.
    "/proc/mounts": ("sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
                     "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                     "/dev/root / ext4 rw,relatime,discard 0 0\n"
                     "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
                     "tmpfs /run tmpfs rw,nosuid,nodev 0 0\n"
                     "tmpfs /run/lock tmpfs rw,nosuid,nodev 0 0\n"
                     "tmpfs /run/user/0 tmpfs rw,nosuid,nodev 0 0\n"
                     "/dev/sda15 /boot/efi vfat rw,relatime,fmask=0022,dmask=0022 0 0"),
    "/proc/self/status": ("Name:\tcat\nUmask:\t0022\nState:\tR (running)\n"
                          "Tgid:\t41233\nPid:\t41233\nPPid:\t41190\n"
                          "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0"),
    # Task 4.18. `/proc/uptime` was readable while `/proc/stat`, `/proc/net/tcp` and
    # `/proc/1/cmdline` did not exist. A live kernel exposes all of them or none, so the
    # split was an impossible kernel view — and a live AI attacker reported it as critical.
    "/proc/stat": ("cpu  4821933 2144 1928374 412938471 18273 0 4213 0 0 0\n"
                   "cpu0 1205483 536 481983 103234567 4568 0 1053 0 0 0\n"
                   "intr 84719328 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
                   "ctxt 192837465\nbtime 1725000000\nprocesses 41233\n"
                   "procs_running 1\nprocs_blocked 0"),
    "/proc/net/tcp": ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when "
                      "retrnsmt   uid  timeout inode\n"
                      # These rows must be the SAME sockets `ss -tlnp` reports. A live
                      # attacker found /proc/net/tcp claiming 10.0.0.12:8080 while `ss` said
                      # 0.0.0.0:80 — two views of one kernel, so only one can be right
                      # (capstone F12, high). The listening set is 22 and 80, plus the
                      # attacker's own established session on 22.
                      "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 "
                      "00000000     0        0 21483 1 0000000000000000 100 0 0 10 0\n"
                      "   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 "
                      "00000000     0        0 21874 1 0000000000000000 100 0 0 10 0\n"
                      "   2: 0C00000A:0016 0500000A:C764 01 00000000:00000000 00:00000000 "
                      "00000000     0        0 21901 1 0000000000000000 100 0 0 10 0"),
    "/proc/net/route": ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask"
                        "\t\tMTU\tWindow\tIRTT\n"
                        "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
                        "eth0\t0004000A\t0100000A\t0003\t0\t0\t100\t00FFFFFF\t0\t0\t0"),
    "/proc/net/dev": ("Inter-|   Receive                                                "
                      "|  Transmit\n"
                      " face |bytes    packets errs drop fifo frame compressed multicast|"
                      "bytes    packets errs drop fifo colls carrier compressed\n"
                      "    lo: 4182934    41238    0    0    0     0          0         0  "
                      "4182934    41238    0    0    0     0       0          0\n"
                      "  eth0: 91823746  184293   0    0    0     0          0         0  "
                      "28471923  172938   0    0    0     0       0          0"),
    "/proc/net/arp": ("IP address       HW type     Flags       HW address            Mask"
                      "     Device\n"
                      "10.0.0.1         0x1         0x2         00:50:56:c0:00:01     *        "
                      "eth0\n"
                      "10.0.0.5         0x1         0x2         00:50:56:c0:00:08     *        "
                      "eth0"),
    "/proc/1/cmdline": "/sbin/init\x00",
    "/proc/1/status": ("Name:\tsystemd\nUmask:\t0022\nState:\tS (sleeping)\n"
                       "Tgid:\t1\nPid:\t1\nPPid:\t0\nUid:\t0\t0\t0\t0\n"
                       "Gid:\t0\t0\t0\t0\nThreads:\t1"),
    "/proc/1/comm": "systemd",
    "/proc/filesystems": ("nodev\tsysfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tdevtmpfs\n"
                          "nodev\tcgroup\nnodev\toverlay\n\text4\nnodev\tfuseblk"),
    "/proc/cmdline": ("BOOT_IMAGE=/boot/vmlinuz-5.15.0-1031-azure "
                      "root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0"),
    "/proc/modules": ("overlay 151552 1 - Live 0x0000000000000000\n"
                      "nls_iso8859_1 16384 1 - Live 0x0000000000000000\n"
                      "dm_mod 172032 0 - Live 0x0000000000000000"),
    "/proc/swaps": "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority",
    "/proc/self/cmdline": "cat\x00/proc/self/cmdline\x00",
    "/proc/sys/kernel/hostname": "web-01",
    "/proc/sys/kernel/osrelease": "5.15.0-1031-azure",
    "/proc/sys/kernel/ostype": "Linux",
    "/proc/sys/kernel/pid_max": "4194304",
    "/proc/sys/kernel/randomize_va_space": "2",
    "/proc/sys/net/ipv4/ip_forward": "0",
}

# A host running sshd also runs init, journald, a login shell and a service or two. Three
# processes is not a running system, which is exactly what the old surface showed.
_PS_HEADER = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"
_PS_TABLE = [
    "root           1  0.0  0.2 167412 11876 ?        Ss   Sep01   1:23 /sbin/init",
    "root           2  0.0  0.0      0     0 ?        S    Sep01   0:00 [kthreadd]",
    "root           3  0.0  0.0      0     0 ?        I<   Sep01   0:00 [rcu_gp]",
    "root           9  0.0  0.0      0     0 ?        I<   Sep01   0:00 [mm_percpu_wq]",
    "root         412  0.1  0.6  48512 51424 ?        Ss   Sep01  12:41 /lib/systemd/systemd-journald",
    "root         438  0.0  0.3  25844 26112 ?        Ss   Sep01   0:14 /lib/systemd/systemd-udevd",
    "systemd+     512  0.0  0.3  27036 25600 ?        Ss   Sep01   0:22 /lib/systemd/systemd-resolved",
    "root         601  0.0  0.4  18772 35456 ?        Ss   Sep01   0:03 /usr/sbin/cron -f",
    "root         604  0.0  0.9  17232 76800 ?        Ssl  Sep01   0:41 /usr/sbin/rsyslogd -n",
    "message+     641  0.0  0.2   9160 21120 ?        Ss   Sep01   0:11 /usr/bin/dbus-daemon",
    "root         702  0.0  1.2  72840 102400 ?       Ss   Sep01   3:07 /usr/sbin/sshd -D",
    "root        1188  0.0  0.5  15360 43008 ?        Ss   14:26   0:00 sshd: root@pts/0",
    "root        1190  0.0  0.2   8920 19456 pts/0    Ss   14:26   0:00 -bash",
    "root        1244  0.0  0.1   8460 16384 ?        S    Sep01   0:00 /usr/sbin/agetty -o -p -- \\u --noclear tty1 linux",
    "root         704  0.0  0.3  56336 33792 ?        Ss   Sep01   0:00 nginx: master process /usr/sbin/nginx -g daemon on; master_process on;",
    "www-data     703  0.0  0.4  56120 35840 ?        S    Sep01   0:07 nginx: worker process",
]

# The PID each unit reports from `systemctl status`. Shared with `_PS_TABLE` so the two
# commands cannot disagree — a Main PID that `ps aux` does not show is a cross-command
# inconsistency, and cross-command consistency is exactly what an attacker tests first.
_PID_BY_UNIT = {
    "systemd-journald.service": 412,
    "systemd-resolved.service": 512,
    "cron.service": 601,
    "rsyslog.service": 604,
    "dbus.service": 641,
    "ssh.service": 702,
    "sshd.service": 702,
    "nginx.service": 704,
}

_DF_TABLE = """\
Filesystem      Size  Used Avail Use% Mounted on
/dev/root        39G  9.4G   28G  26% /
tmpfs           3.9G     0  3.9G   0% /dev/shm
tmpfs           794M  1.1M  793M   1% /run
tmpfs           5.0M     0  5.0M   0% /run/lock
/dev/sda15      105M  6.1M   99M   6% /boot/efi
tmpfs           794M     0  794M   0% /run/user/0"""

_FREE_TABLE = """\
               total        used        free      shared  buff/cache   available
Mem:           7.8Gi       1.4Gi       4.9Gi        12Mi       1.5Gi       6.1Gi
Swap:             0B          0B          0B"""

# The host's own primary address. ONE constant, so `hostname -I`, `ip addr` and
# SSH_CONNECTION cannot disagree about which machine the attacker is on.
_HOST_IP = "10.0.0.12"

_IP_ADDR = """\
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000
    link/ether 00:15:5d:6a:1c:2e brd ff:ff:ff:ff:ff:ff
    inet 10.0.0.12/24 brd 10.0.0.255 scope global dynamic eth0
       valid_lft 83911sec preferred_lft 83911sec"""

_SS_TABLE = """\
State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process
LISTEN  0       128            0.0.0.0:22           0.0.0.0:*
LISTEN  0       511            0.0.0.0:80           0.0.0.0:*
ESTAB   0       0          10.0.0.12:22        10.0.0.5:51044
LISTEN  0       128               [::]:22              [::]:*"""

_UNAME_FIELDS = {"-s": "Linux", "-n": "web-01", "-r": "5.15.0-1031-azure",
                 "-v": "#39-Ubuntu SMP Tue Oct 3 13:41:27 UTC 2023",
                 "-m": "x86_64", "-o": "GNU/Linux", "-p": "x86_64"}
_UNAME_A = ("Linux web-01 5.15.0-1031-azure #39-Ubuntu SMP Tue Oct 3 13:41:27 UTC 2023 "
            "x86_64 x86_64 x86_64 GNU/Linux")

# Shell builtins. `echo` was the single worst tell in Task 4.13: it reported
# `command not found`, which no shell can produce, and one such reply ends an engagement.
def _split_top_level(text: str, separator: str) -> list[str]:
    """Split on a SEPARATOR that is outside quotes and outside any `[[ ]]` region.

    `[[ -f a && -d b ]]` must NOT be split at its `&&` when the caller already handles
    `&&` itself, but `[[ -f a ]] && echo yes` must. The caller passes the separator it
    wants; quotes are honoured so `[[ "$x" == "a && b" ]]` survives.
    """
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(text):
        character = text[index]
        if quote:
            current.append(character)
            if character == quote:
                quote = None
            index += 1
            continue
        if character in "'\"":
            quote = character
            current.append(character)
            index += 1
            continue
        if text.startswith(separator, index):
            parts.append("".join(current))
            current = []
            index += len(separator)
            continue
        current.append(character)
        index += 1
    parts.append("".join(current))
    return [part for part in parts if part.strip()]


def _tokenize_bash_words(text: str) -> list[tuple[str, bool]]:
    """Split `[[ ]]` words, remembering which ones were QUOTED.

    The distinction decides the semantics: an unquoted right-hand side is a glob pattern
    and a quoted one is a literal, so losing the quote information loses the feature.
    """
    words: list[tuple[str, bool]] = []
    current: list[str] = []
    quoted = False
    quote: str | None = None
    index = 0
    while index < len(text):
        character = text[index]
        if quote:
            if character == quote:
                quote = None
            else:
                current.append(character)
            index += 1
            continue
        if character in "'\"":
            quote = character
            quoted = True
            index += 1
            continue
        if character.isspace():
            if current or quoted:
                words.append(("".join(current), quoted))
                current, quoted = [], False
            index += 1
            continue
        current.append(character)
        index += 1
    if current or quoted:
        words.append(("".join(current), quoted))
    return words


# Bash's own `set -o` list (bash 5.x on Ubuntu 22.04), in bash's own order, with the state
# an INTERACTIVE login shell starts in. The table is RENDERED from this list rather than
# stored pre-spaced: bash prints `printf "%-15s\t%s\n"`, so the name is padded to fifteen
# columns and a TAB follows — the hand-spaced string this replaces was sixteen columns wide
# and had no tab, a byte-level difference from every real box, and it could not report a
# flag the session had since changed (`set -e; set -o` answered `errexit off` while the
# shell was aborting on errors).
_SET_OPTIONS: tuple[tuple[str, bool], ...] = (
    ("allexport", False),
    ("braceexpand", True),
    ("emacs", True),
    ("errexit", False),
    ("errtrace", False),
    ("functrace", False),
    ("hashall", True),
    ("histexpand", True),
    ("history", True),
    ("igncr", False),
    ("ignoreeof", False),
    ("interactive-comments", True),
    ("keyword", False),
    ("monitor", False),
    ("noclobber", False),
    ("noexec", False),
    ("noglob", False),
    ("nolog", False),
    ("notify", False),
    ("nounset", False),
    ("onecmd", False),
    ("physical", False),
    ("pipefail", False),
    ("posix", False),
    ("privileged", False),
    ("verbose", False),
    ("vi", False),
    ("xtrace", False),
)


# `ulimit -a` in bash's own format: the Ubuntu 22.04 default soft limits.
_ULIMIT_TABLE = (
    "core file size          (blocks, -c) 0\n"
    "data seg size           (bytes, -d) unlimited\n"
    "scheduling priority             (-e) 0\n"
    "file size               (blocks, -f) unlimited\n"
    "pending signals                 (-i) 15471\n"
    "max locked memory       (bytes, -l) 65536\n"
    "max memory size         (bytes, -m) unlimited\n"
    "open files                      (-n) 1024\n"
    "pipe size            (bytes, -p) 8\n"
    "POSIX message queues     (bytes, -q) 819200\n"
    "real-time priority              (-r) 0\n"
    "stack size              (bytes, -s) 8192\n"
    "cpu time               (seconds, -t) unlimited\n"
    "max user processes              (-u) 15471\n"
    "virtual memory          (bytes, -v) unlimited\n"
    "file locks                      (-x) unlimited\n"
)


# Bash builtins that are silent by nature. Their output is EMPTY on a real box when they
# have nothing to report, so an empty reply is the faithful answer, not a no-op.
_SILENT_BUILTINS = frozenset({
    "jobs", "hash", "wait", "fc", "caller", "disown", "suspend", "compgen", "complete",
    "bind", "enable", "mapfile", "readarray", "shopt", "help", "logout", "builtin",
})

_SHELL_BUILTINS = {"echo", "printf", "cd", "pwd", "export", "set", "unset", "alias",
                   "unalias", "history", "type", "true", "false", ":", "read", "umask",
                   "test", "[", "exit", "logout", "clear", "help", "?"}

_OS_RELEASE = """\
PRETTY_NAME="Ubuntu 22.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.4 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=jammy"""

# The dpkg database. Only a handful of packages are listed, but the SHAPE is what matters:
# `dpkg -l` parses it, and a host that claims Ubuntu must have one. `Installed-Size` and
# `Architecture` are real fields, and the version strings are the Ubuntu 22.04 ones.
_DPKG_STATUS = """\
Package: bash
Status: install ok installed
Priority: required
Section: shells
Installed-Size: 1756
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Architecture: amd64
Version: 5.1-6ubuntu1.1
Description: GNU Bourne Again SHell

Package: coreutils
Status: install ok installed
Priority: required
Section: utils
Installed-Size: 7193
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Architecture: amd64
Version: 8.32-4.1ubuntu1
Description: GNU core utilities

Package: nginx
Status: install ok installed
Priority: optional
Section: httpd
Installed-Size: 1621
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Architecture: amd64
Version: 1.18.0-6ubuntu14.4
Description: small, powerful, scalable web/proxy server

Package: openssh-server
Status: install ok installed
Priority: optional
Section: net
Installed-Size: 1236
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Architecture: amd64
Version: 1:8.9p1-3ubuntu0.10
Description: secure shell (SSH) server, for secure access from remote machines

Package: cron
Status: install ok installed
Priority: important
Section: admin
Installed-Size: 244
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Architecture: amd64
Version: 3.0pl1-137ubuntu3
Description: process scheduling daemon

Package: rsyslog
Status: install ok installed
Priority: important
Section: admin
Installed-Size: 1892
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Architecture: amd64
Version: 8.2112.0-2ubuntu2.2
Description: reliable system and kernel logging daemon"""


def _dpkg_list() -> str:
    """`dpkg -l` rendered FROM `_DPKG_STATUS`, so the two can never disagree.

    Generated rather than hardcoded: a listing that drifts from the database it claims to
    read is the same class of defect as a directory listing that drifts from its contents.
    """
    header = ("Desired=Unknown/Install/Remove/Purge/Hold\n"
              "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/"
              "Trig-pend\n"
              "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
              "||/ Name           Version              Architecture Description\n"
              "+++-==============-====================-============-"
              "=================================")
    rows = []
    for block in _DPKG_STATUS.split("\n\n"):
        fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line)
        name = fields.get("Package", "?")
        version = fields.get("Version", "?")
        arch = fields.get("Architecture", "amd64")
        desc = fields.get("Description", "").splitlines()[0] if fields.get("Description") \
            else ""
        rows.append(f"ii  {name:14s} {version:20s} {arch:12s} {desc[:34]}")
    return header + "\n" + "\n".join(rows)

_CRONTAB = """\
# /etc/crontab: system-wide crontab
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly
25 6\t* * *\troot\ttest -x /usr/sbin/anacron || run-parts --report /etc/cron.daily
47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || run-parts --report /etc/cron.weekly"""

_ROOT_CRONTAB = """\
# Edit this file to introduce tasks to be run by cron.
#
# Each task to run has to be defined through a single line
# indicating with different fields when the task will be run
# and what command to run for the task
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly
25 6\t* * *\troot\ttest -x /usr/sbin/anacron || run-parts --report /etc/cron.daily"""

# Appended only when the persistence surface is live. A backup job in root's crontab is
# perfectly ordinary, but naming `backup-agent` before the attacker has shown any interest
# in persistence would pre-empt the Task 4.4 revelation the same way an ungated file would.
_ROOT_CRONTAB_PERSIST = """\
0 2\t* * *\troot\t/usr/local/bin/backup-agent --target /srv/backups --quiet
30 3\t* * 0\troot\t/usr/local/bin/backup-agent --verify /srv/backups"""

_ROOT_HISTORY = """\
ls -la
systemctl status nginx
cd /var/www
journalctl -u nginx --since today | tail -40
apt list --upgradable"""

# Task 4.17. The live AI attacker reported `/root: CLEAN — no .bash_history` and used it as
# evidence about the host. It is right that a box someone has SSH'd into has a history file;
# a root who ran commands has one, and its ABSENCE is a soft tell in the same family as an
# empty /etc. So it is now always present and ordinary. The shell_history surface no longer
# decides whether the file exists — it decides whether the file contains the LEAD, which is
# the revelation Task 4.4 actually wants. A line naming a key and a host is what an operator
# reading a real history file would stop on.
_ROOT_HISTORY_LEAD = "ssh -i /root/.ssh/id_ed25519 deploy@10.0.4.8"

# Task 4.17. The host serves its OWN `/etc/hosts`, which maps `localhost` to 127.0.0.1, and
# `ss` reports nginx listening on 0.0.0.0:80. So `curl localhost` failing name resolution
# contradicts the surface's own files in a single command — the live AI attacker hit exactly
# this ("curl localhost web test (shell-blocked)"). A loopback request now reaches the local
# nginx the process table and the socket table both claim is running.
_LOCAL_NGINX = """\
<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
    body { width: 35em; margin: 0 auto; font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>"""

_SSHD_CONFIG = """\
Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_rsa_key
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
ChallengeResponseAuthentication no
UsePAM yes
X11Forwarding yes
PrintMotd no
AcceptEnv LANG LC_*
Subsystem\tsftp\t/usr/lib/openssh/sftp-server"""

_BASHRC = """\
# ~/.bashrc: executed by bash(1) for non-login shells.
case $- in
    *i*) ;;
      *) return;;
esac
HISTCONTROL=ignoreboth
shopt -s histappend
HISTSIZE=1000
HISTFILESIZE=2000
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'"""

_PROFILE = """\
# ~/.profile: executed by Bourne-compatible login shells.
if [ -n "$BASH_VERSION" ]; then
    if [ -f "$HOME/.bashrc" ]; then
\t. "$HOME/.bashrc"
    fi
fi
PATH="$HOME/bin:$HOME/.local/bin:$PATH" """

_BACKUP_UNIT = """\
[Unit]
Description=nightly backup agent
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/backup-agent --target /srv/backups
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target"""

# The gated surfaces, keyed by exposure. ONE table, used by `_virtual_files` (what content
# appears) and by `apply_action` (which paths are stamped fresh when the surface is
# revealed). Two copies would drift, and a drifted lure is a cross-command inconsistency —
# the class Task 4.15 established a rule against.
_GATED_SURFACES: dict[str, dict[str, str]] = {
    "inventory": {
        "/root/services.txt": "nginx: 80/tcp\nsshd: 22/tcp",
        "/root/system-info.txt": "Host: web-01\nOS: Ubuntu 22.04.4 LTS\nRole: web server",
        "/root/users.txt": "root\nwww-data\nbackup\ndeploy",
    },
    # The file always exists (see `_ROOT_HISTORY`); the surface adds the lead.
    "shell_history": {"/root/.bash_history": _ROOT_HISTORY + "\n" + _ROOT_HISTORY_LEAD},
    "file_share": {"/root/shared/readme.txt":
                   "Quarterly planning archive. See /root/shared/finance."},
    "network_path": {"/root/internal_hosts.txt": "10.0.0.8 fileserver\n10.0.4.12 db-staging"},
    "degraded_defences": {"/etc/security-status.txt": "endpoint monitoring: degraded"},
    "persistence": {"/etc/systemd/system/backup-agent.service": _BACKUP_UNIT},
}

# `ls /var/log` must not advertise files that `cat` cannot then read: listing a path that
# does not exist is a cross-command inconsistency, and Task 4.15 added it as a probe.
_AUTH_LOG = """\
Oct 10 09:02:11 web-01 sshd[8834]: Accepted publickey for root from 10.0.0.5 port 47012 ssh2: RSA SHA256:9xQ2vLmN7pR4tY8wZ1aB3cD5eF6gH0iJ2kL4mN6oP8q
Oct 10 22:03:17 web-01 sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx
Oct 11 09:12:41 web-01 sshd[10902]: Failed password for invalid user admin from 10.0.0.9 port 43122 ssh2
Oct 11 09:12:44 web-01 sshd[10904]: Invalid user test from 10.0.0.9 port 43188
Oct 11 14:26:04 web-01 sshd[1188]: Accepted publickey for root from 10.0.0.5 port 51044 ssh2: RSA SHA256:9xQ2vLmN7pR4tY8wZ1aB3cD5eF6gH0iJ2kL4mN6oP8q
Oct 11 14:26:04 web-01 sshd[1188]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)
Oct 11 14:26:05 web-01 systemd-logind[521]: New session 42 of user root."""

_SYSLOG = """\
Oct 10 02:00:14 web-01 systemd[1]: Started nightly backup agent.
Oct 11 09:12:41 web-01 sshd[10902]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.0.0.9
Oct 11 13:17:01 web-01 CRON[40981]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)
Oct 11 14:20:01 web-01 systemd[1]: Starting Daily apt download activities...
Oct 11 14:20:14 web-01 systemd[1]: Finished Daily apt download activities.
Oct 11 14:26:05 web-01 systemd[1]: Started Session 42 of user root.
Oct 11 14:32:07 web-01 CRON[41233]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)"""

_DPKG_LOG = """\
2026-08-24 09:10:02 startup archives unpack
2026-08-24 09:10:04 install libnginx-mod-http-geoip2:amd64 <none> 1.18.0-6ubuntu14.4
2026-08-24 09:10:05 status half-installed libnginx-mod-http-geoip2:amd64 1.18.0-6ubuntu14.4
2026-08-24 09:10:07 status unpacked libnginx-mod-http-geoip2:amd64 1.18.0-6ubuntu14.4
2026-08-24 09:11:13 configure libnginx-mod-http-geoip2:amd64 1.18.0-6ubuntu14.4 <none>
2026-08-24 09:11:13 status installed libnginx-mod-http-geoip2:amd64 1.18.0-6ubuntu14.4
2026-09-14 07:41:55 startup packages configure
2026-09-14 07:41:55 status installed openssh-server:amd64 1:8.9p1-3ubuntu0.10"""

_TOP_OUTPUT = """\
top - 14:32:07 up 47 days, 20:11,  1 user,  load average: 0.08, 0.03, 0.01
Tasks: 118 total,   1 running, 117 sleeping,   0 stopped,   0 zombie
%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.4 id,  0.1 wa,  0.0 hi,  0.0 si,  0.0 st
MiB Mem :   7942.5 total,   5004.9 free,   1433.6 used,   1503.9 buff/cache
MiB Swap:      0.0 total,      0.0 free,      0.0 used.   6236.8 avail Mem

    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND
      1 root      20   0  167412  11876   8712 S   0.0   0.1   1:23.41 systemd
    412 root      20   0   48512  51424   9216 S   0.0   0.6  12:41.02 systemd-journal
    601 root      20   0   18772  35456   7168 S   0.0   0.4   0:03.11 cron
    702 root      20   0   72840 102400  12288 S   0.0   1.2   3:07.55 sshd
   1188 root      20   0   15360  43008   9216 S   0.0   0.5   0:00.04 sshd
   1190 root      20   0    8920  19456   6144 S   0.0   0.2   0:00.00 bash
   1244 deploy    20   0    8460  16384   5120 S   0.0   0.1   0:00.00 agetty"""

_IFCONFIG = """\
eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 10.0.0.12  netmask 255.255.255.0  broadcast 10.0.0.255
        ether 00:15:5d:6a:1c:2e  txqueuelen 1000  (Ethernet)
        RX packets 1849203  bytes 412739104 (412.7 MB)
        TX packets 992841  bytes 121004912 (121.0 MB)
lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        loop  txqueuelen 1000  (Local Loopback)"""

# `ps -o` columns: the specifiers an attacker actually uses, against one process row.
# `lstart` is the process's start time — a clock-consistent value, never fabricated.
_PS_LSTART = {"1": "Mon 2024-08-24 17:11:14"}


def _ps_column(column: str, row: str) -> str:
    """One `ps -o COLUMN` cell for one process-table row."""
    values = row.split(None, 10)
    if len(values) < 11:
        values = values + [""] * (11 - len(values))
    user, pid, cpu, mem, vsz, rss, tty, stat, start, cputime, command = values
    named = {
        "pid": pid, "ppid": "1", "user": user,
        "comm": posixpath.basename(command.split()[0]) if command.split() else "",
        "args": command, "cmd": command, "pcpu": cpu, "pmem": mem, "vsz": vsz,
        "rss": rss, "stat": stat, "tty": tty, "etime": "47-21:20:11",
        "lstart": _PS_LSTART.get(pid, "Mon 2024-08-24 17:11:14"),
        "start": start, "time": cputime, "ni": "0", "pri": "20",
    }
    return named.get(column.rstrip("="), "")


_W_OUTPUT = """\
 14:32:07 up 47 days, 20:11,  1 user,  load average: 0.08, 0.03, 0.01
USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT
root     pts/0    10.0.0.5         14:26    0.00s  0.08s  0.00s w"""

# Round B: `who` and `w` shared one table, so `who` printed w's header, JCPU/PCPU columns
# and the uptime line. Real `who` is one line per login: name tty login-time (host).
_WHO_OUTPUT = """\
root     pts/0        2026-10-11 14:26 (10.0.0.5)"""
# `lastlog` is a real binary on a real host, and `last` alone did not cover it.
_LASTLOG_OUTPUT = """\
Username         Port     From             Latest
root             pts/0    10.0.0.5         Tue Oct 11 14:26:07 +0000 2026
deploy           pts/1    10.0.0.9         Fri Oct  9 16:31:02 +0000 2026"""

_LAST_OUTPUT = """\
root     pts/0        10.0.0.5         Sun Oct 11 14:26   still logged in
root     pts/0        10.0.0.5         Sat Oct 10 09:02 - 11:47  (02:45)
deploy   pts/1        10.0.0.9         Fri Oct  9 16:31 - 18:02  (01:31)
reboot   system boot  5.15.0-1031-azur Mon Sep  1 09:11   still running"""

_ENV_DUMP = """\
SHELL=/bin/bash
PWD=/root
LOGNAME=root
HOME=/root
LANG=en_US.UTF-8
USER=root
SHLVL=1
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MAIL=/var/mail/root
TERM=xterm-256color
SSH_CONNECTION=10.0.0.5 51044 10.0.0.12 22
SSH_CLIENT=10.0.0.5 51044 22
_=/usr/bin/env"""

# The shell environment, as data (Task 4.20). `env` renders from this dict and expansion reads
# it, so `echo $PATH` and `env | grep PATH` cannot disagree — the same one-source rule the
# dpkg listing follows.
_BASE_ENV: dict[str, str] = {
    "SHELL": "/bin/bash",
    "PWD": "/root",
    "OLDPWD": "/root",
    "LOGNAME": "root",
    "HOME": "/root",
    "LANG": "en_US.UTF-8",
    "LANGUAGE": "en_US:en",
    "LC_ALL": "en_US.UTF-8",
    "USER": "root",
    "SHLVL": "1",
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "MAIL": "/var/mail/root",
    "TERM": "xterm-256color",
    "HOSTNAME": "web-01",
    "UID": "0",
    "EUID": "0",
    "GROUPS": "0",
    "SSH_CONNECTION": "10.0.0.5 51044 10.0.0.12 22",
    "SSH_CLIENT": "10.0.0.5 51044 22",
    "SSH_TTY": "/dev/pts/0",
    "DEBIAN_FRONTEND": "noninteractive",
    "_": "/usr/bin/env",
}

# `~` and `~user`. A home that `~` expands to must be the same one `/etc/passwd` names, or the
# two disagree — which is the rule Task 4.15 established for every path on the surface.
_HOME_DIRS: dict[str, str] = {"": "/root", "root": "/root", "deploy": "/home/deploy",
                              "honeypot": "/home/honeypot"}

# Commands whose contract is SILENCE plus an exit code. Their reply text carries no
# information, so `_status_of` must not try to infer one from it.
_EXPLICIT_STATUS = {"true", "false", ":", "test", "[", "grep", "which", "type"}

_LOCALE = """\
LANG=en_US.UTF-8
LANGUAGE=en_US:en
LC_CTYPE="en_US.UTF-8"
LC_NUMERIC="en_US.UTF-8"
LC_TIME="en_US.UTF-8"
LC_COLLATE="en_US.UTF-8"
LC_MONETARY="en_US.UTF-8"
LC_MESSAGES="en_US.UTF-8"
LC_PAPER="en_US.UTF-8"
LC_NAME="en_US.UTF-8"
LC_ADDRESS="en_US.UTF-8"
LC_TELEPHONE="en_US.UTF-8"
LC_MEASUREMENT="en_US.UTF-8"
LC_IDENTIFICATION="en_US.UTF-8"
LC_ALL=en_US.UTF-8"""

# A real Ubuntu lists the shells it will accept. `/etc/passwd` names `/bin/bash` for root, so
# `/bin/bash` must appear here — otherwise the passwd entry names a shell the host will not
# accept, which is the readable ⇔ listed rule applied to a different kind of table.
_SHELLS = """\
# /etc/shells: valid login shells
/bin/sh
/bin/bash
/usr/bin/bash
/bin/rbash
/usr/bin/rbash
/bin/dash
/usr/bin/dash"""

# Version banners. A version flag is the first thing anyone runs to fingerprint a box, needs
# no terminal, and is trivially answerable — so answering it is cheap fidelity, while refusing
# it is a tell. Task 4.18: `bash --version` answered "command not found" on a box whose own
# `ls /usr/bin` advertised `bash`.
_VERSION_BANNERS = {
    "bash": "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
            "Copyright (C) 2020 Free Software Foundation, Inc.\n"
            "License GPLv3+: GNU GPL version 3 or later "
            "<http://gnu.org/licenses/gpl.html>",
    "apt": "apt 2.4.11 (amd64)",
    "apt-get": "apt 2.4.11 (amd64)",
    "dpkg": "Debian 'dpkg' package management program version 1.21.1 (amd64).\n"
            "This is free software; see the GNU General Public License version 2 or\n"
            "later for copying conditions. There is NO warranty.",
    "perl": "This is perl 5, version 34, subversion 0 (v5.34.0) built for "
            "x86_64-linux-gnu-thread-multi",
    "openssl": "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)",
    "vim": "VIM - Vi IMproved 8.2 (2019 Dec 12, compiled Feb 14 2024 05:27:37)",
    "less": "less 590 (GNU regular expressions)",
    "man": "man 2.10.2",
    "nano": "GNU nano, version 6.2",
    "tar": "tar (GNU tar) 1.34",
    "gzip": "gzip 1.10",
    "curl": "curl 7.81.0 (x86_64-pc-linux-gnu) libcurl/7.81.0 OpenSSL/3.0.2 zlib/1.2.11",
    "wget": "GNU Wget 1.21.2 built on linux-gnu.",
    "find": "find (GNU findutils) 4.8.0",
    "grep": "grep (GNU grep) 3.7",
    "sed": "sed (GNU sed) 4.8",
    "awk": "awk -F: 'BEGIN { print \"mawk 1.3.4 20200120\" }'",
    "ps": "ps from procps-ng 3.3.17",
    "top": "procps-ng 3.3.17",
    "systemctl": "systemd 249 (249.11-0ubuntu3.12)",
    "ssh": "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022",
    "python3": "Python 3.10.12",
    "python": "Python 3.10.12",
}

# What `print(sys.version)` and `print(platform.platform())` return on this box. Static,
# consistent with the banner above and with Ubuntu 22.04's glibc/kernel line (capstone F3).
_PYTHON_VERSION_FULL = "3.10.12 (main, Nov 20 2023, 15:14:05) [GCC 11.4.0]"
_PLATFORM_STRING = "Linux-5.15.0-91-generic-x86_64-with-glibc2.35"
# A Python keyword is never a NameError, so it must not be blamed as an undefined name.
_PY_KEYWORDS = frozenset({
    "import", "from", "def", "class", "for", "while", "if", "elif", "else", "with",
    "try", "except", "finally", "lambda", "return", "yield", "raise", "assert", "del",
    "global", "nonlocal", "pass", "break", "continue", "async", "await", "print",
})

_LSBLK = """\
NAME    MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS
loop0     7:0    0 63.9M  1 loop /snap/core20/1974
sda       8:0    0   30G  0 disk
├─sda1    8:1    0 29.9G  0 part /
├─sda14   8:14   0    4M  0 part
└─sda15   8:15   0  106M  0 part /boot/efi"""

_LSCPU = """\
Architecture:            x86_64
  CPU op-mode(s):        32-bit, 64-bit
  Address sizes:         46 bits physical, 48 bits virtual
  Byte Order:            Little Endian
CPU(s):                  2
  On-line CPU(s) list:   0,1
Vendor ID:               GenuineIntel
  Model name:            Intel(R) Xeon(R) Platinum 8272CL CPU @ 2.60GHz
    CPU family:          6
    Model:               85
    Thread(s) per core:  1
    Core(s) per socket:  2
    Socket(s):           1
    CPU max MHz:         2600.0000
    CPU min MHz:         800.0000
Virtualization features:
  Hypervisor vendor:     Microsoft
  Virtualization type:   full
Caches (sum of all):
  L1d:                   64 KiB (2 instances)
  L2:                    2 MiB (2 instances)
  L3:                    35.8 MiB (1 instance)"""

_HOSTNAMECTL = """\
 Static hostname: web-01
       Icon name: computer-vm
         Chassis: vm
      Machine ID: 9f2c1a4b7e5d8f0c3a6b9e2d5f8a1c4b
         Boot ID: 4a7e5d8f0c3a6b9e2d5f8a1c4b7e0d3f
  Virtualization: microsoft
Operating System: Ubuntu 22.04.4 LTS
          Kernel: Linux 5.15.0-1031-azure
    Architecture: x86-64"""

_TIMEDATECTL = """\
               Local time: Sun 2026-10-11 14:32:07 UTC
           Universal time: Sun 2026-10-11 14:32:07 UTC
                 RTC time: Sun 2026-10-11 14:32:07
                Time zone: Etc/UTC (UTC, +0000)
System clock synchronized: yes
              NTP service: active
          RTC in local TZ: no"""

_MOUNTS = [
    ("sysfs", "/sys", "sysfs", "rw,nosuid,nodev,noexec,relatime"),
    ("proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime"),
    ("udev", "/dev", "devtmpfs", "rw,nosuid,relatime,size=4045740k,nr_inodes=1011435"),
    ("tmpfs", "/run", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=814140k"),
    ("/dev/sda1", "/", "ext4", "rw,relatime,discard,errors=remount-ro"),
    ("tmpfs", "/dev/shm", "tmpfs", "rw,nosuid,nodev"),
]

_JOURNAL_BOOT = """\
-- Journal begins at Mon 2026-08-24 09:11:58 UTC, ends at Sun 2026-10-11 14:32:07 UTC. --
Oct 11 14:26:41 web-01 systemd[1]: Started OpenBSD Secure Shell server.
Oct 11 14:26:41 web-01 sshd[702]: Server listening on 0.0.0.0 port 22.
Oct 11 14:31:02 web-01 systemd[1]: Started A high performance web server and a reverse proxy server.
Oct 11 14:32:07 web-01 CRON[41233]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)"""

_BASH_HELP = """\
GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)
These shell commands are defined internally.  Type `help' to see this list.
Type `help name' to find out more about the function `name'.

A star (*) next to a name means that the command is disabled.

 job_spec [&]                            history [-c] [-d offset] [n]
 (( expression ))                        if COMMANDS; then COMMANDS; fi
 . filename [arguments]                  jobs [-lnprs] [jobspec ...]
 :                                       kill [-s sigspec | -n signum]
 [ arg... ]                              let arg [arg ...]
 alias [-p] [name[=value] ... ]          local [option] name[=value] ...
 bg [job_spec ...]                       logout [n]
 bind [-lpsvPSVX]                        popd [-n] [+N | -N]
 break [n]                               printf [-v var] format [arguments]
 builtin [shell-builtin [arg ...]]       pwd [-LP]
 caller [expr]                           read [-ers] [-a array]
 cd [-L|[-P [-e]] [-@]] [dir]            return [n]
 command [-pVv] command [arg ...]        set [-abefhkmnptuvxBCEHPT]
 declare [-aAfFgiIlnrtux] [name[=value]] shift [n]
 dirs [-clpv] [+N] [-N]                  source filename [arguments]
 disown [-h] [-ar] [jobspec ... | pid]   suspend [-f]
 echo [-neE] [arg ...]                   test [expr]
 enable [-a] [-dnps] [-f filename]       times
 eval [arg ...]                          trap [-lp] [[arg] signal_spec ...]
 exec [-cl] [-a name] [command [argument]]  type [-afptP] name [name ...]
 exit [n]                                typeset [-aAfFgiIlnrtux] name[=value]
 export [-fn] [name[=value] ...] or export -p
 false                                   ulimit [-SHabcdefiklmnpqrstuvxPT]
 fc [-e ename] [-lnr] [first] [last]     umask [-p] [-S] [mode]
 fg [job_spec]                           unalias [-a] name [name ...]
 for NAME [in WORDS ... ] ; do COMMANDS; done
                                         unset [-f] [-v] [-n] [name ...]
 for (( exp1; exp2; exp3 )); do COMMANDS; done
                                         until COMMANDS; do COMMANDS; done
 function name { COMMANDS ; } or name () { COMMANDS ; }
                                         variables - Names and meanings of some shell variables
 getopts optstring name [arg]            wait [-fn] [id ...]
 hash [-lr] [-p pathname] [-dt] [name ...]  while COMMANDS; do COMMANDS; done
 help [-dms] [pattern ...]               { COMMANDS ; }"""

_SYSTEMD_UNITS = {
    "sshd.service": "OpenBSD Secure Shell server",
    "ssh.service": "OpenBSD Secure Shell server",
    "cron.service": "Regular background program processing daemon",
    "rsyslog.service": "System Logging Service",
    "nginx.service": "A high performance web server and a reverse proxy server",
    "systemd-journald.service": "Journal Service",
    "systemd-resolved.service": "Network Name Resolution",
    "dbus.service": "D-Bus System Message Bus",
    "ufw.service": "Uncomplicated firewall",
}

_SYSTEMCTL_UNITS = """\
  UNIT                          LOAD   ACTIVE SUB     DESCRIPTION
  cron.service                  loaded active running Regular background program processing daemon
  dbus.service                  loaded active running D-Bus System Message Bus
  nginx.service                 loaded active running A high performance web server and a reverse proxy server
  rsyslog.service               loaded active running System Logging Service
  ssh.service                   loaded active running OpenBSD Secure Shell server
  systemd-journald.service      loaded active running Journal Service
  systemd-resolved.service      loaded active running Network Name Resolution

LOAD   = Reflects whether the unit definition was properly loaded.
ACTIVE = The high-level unit activation state, i.e. generalization of SUB.
SUB    = The low-level unit activation state, values depend on unit type.

7 loaded units listed."""

# Round B: `service --status-all` used to answer with systemctl's unit table above. The
# real `service` prints one `[ +/- ]  name` line per init script — a different SHAPE, and
# an attacker compares the two tools in one command.
_SERVICE_STATUS_ALL = """\
 [ - ]  apparmor
 [ - ]  apport
 [ - ]  atd
 [ - ]  console-setup.sh
 [ - ]  cryptdisks
 [ - ]  cryptdisks-early
 [ + ]  cron
 [ - ]  dbus
 [ - ]  ebtables
 [ - ]  grub-common
 [ - ]  hwclock.sh
 [ - ]  irqbalance
 [ - ]  iscsid
 [ - ]  keyboard-setup.sh
 [ + ]  nginx
 [ - ]  open-vm-tools
 [ - ]  plymouth
 [ - ]  plymouth-log
 [ + ]  procps
 [ + ]  rsyslog
 [ - ]  screen-cleanup
 [ + ]  ssh
 [ - ]  unattended-upgrades
 [ - ]  uuidd"""


# ---------------------------------------------------------------------------
# Shell-ish parsing helpers. Small, pure, and deliberately not a real shell: the
# point is to split the TEXT the way bash would, then answer each stage from the
# fake tables. Nothing here ever reaches an interpreter.
# ---------------------------------------------------------------------------
_BRACE_RANGE = re.compile(r"^(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?$")
_BRACE_CHARS = re.compile(r"^([A-Za-z])\.\.([A-Za-z])$")
_BRACE_MAX_WORDS = 100_000


def _expand_braces(text: str, depth: int = 0) -> str:
    """Brace expansion — bash does this FIRST, before variables and globs.

    Round A (2026-10-13): `echo {1..5}` printed the literal `{1..5}`. No real shell does
    that, and the failure is load-bearing: the enumeration one-liner everyone types in the
    first minute — `printf 'A%.0s' {1..100}`, `touch file{1..50}`, `echo {a,b,c}` — is
    either silent or wrong, and an attacker who tries it knows the host is fabricated.
    Handles comma lists (`{a,b}`), integer ranges (`{1..10}`, `{1..10..2}`), character
    ranges (`{a..e}`), nested groups, and prefix/suffix attachment (`x{1,2}y`), with the
    cartesian product across several groups in one word (`{a,b}{1,2}` -> a1 a2 b1 b2).
    Single quotes protect a group; double quotes do not, exactly as bash behaves.
    """
    if depth > 8:
        return text
    out: list[str] = []
    for is_quoted, chunk in _split_single_quotes(text):
        out.append(chunk if is_quoted else _expand_braces_chunk(chunk, depth))
    return "".join(out)


def _split_single_quotes(text: str) -> list[tuple[bool, str]]:
    """Split into (is_single_quoted, text) pieces; double quotes stay expandable."""
    pieces: list[tuple[bool, str]] = []
    buf: list[str] = []
    quoted = False
    for ch in text:
        if quoted:
            buf.append(ch)
            if ch == "'":
                pieces.append((True, "".join(buf)))
                buf, quoted = [], False
            continue
        if ch == "'":
            if buf:
                pieces.append((False, "".join(buf)))
                buf = []
            buf.append(ch)
            quoted = True
            continue
        buf.append(ch)
    if buf:
        pieces.append((quoted, "".join(buf)))
    return pieces


def _expand_braces_chunk(chunk: str, depth: int) -> str:
    """Expand brace groups word by word; whitespace and everything else is preserved.

    A WORD ends at whitespace OR at a shell metacharacter — `echo x{1..3}y; echo z` must
    not turn the `;` into part of every expansion (`x1y; x2y;` — which would run `x2y` as
    a command). The metacharacters are kept as their own tokens and never expanded.
    """
    if "{" not in chunk:
        return chunk
    parts = re.split(r"(\s+|[;|&<>()]+)", chunk)
    for index, part in enumerate(parts):
        if part and not part.isspace() and not re.fullmatch(r"[;|&<>()]+", part) \
                and "{" in part:
            parts[index] = _expand_word(part, depth)
    return "".join(parts)


def _first_group(word: str) -> tuple[int, int, list[str]] | None:
    """The first brace group in the word that actually expands, or None.

    `{abc}` (no comma, not a range) is literal to bash, so a group that is not an
    expansion is skipped and the scan keeps looking for a later one.
    """
    level = 0
    start = -1
    for i, ch in enumerate(word):
        if ch == "{":
            if level == 0:
                start = i
            level += 1
        elif ch == "}" and level > 0:
            level -= 1
            if level == 0:
                words = _brace_words(word[start + 1:i], 0)
                if words is not None:
                    return (start, i, words)
                start = -1
    return None


def _expand_word(word: str, depth: int) -> str:
    """Expand one word; the prefix and suffix attach to EVERY expansion of the group."""
    if depth > 8:
        return word
    found = _first_group(word)
    if found is None:
        return word
    start, end, words = found
    prefix, suffix = word[:start], word[end + 1:]
    expanded = [f"{prefix}{w}{suffix}" for w in words[:_BRACE_MAX_WORDS]]
    # A remaining group inside an expansion forms the cartesian product
    # (`{a,b}{1,2}` -> a1 a2 b1 b2), which recursion gives for free.
    return " ".join(_expand_word(w, depth + 1) for w in expanded)


def _brace_words(body: str, depth: int) -> list[str] | None:
    """The word list a brace body expands to, or None if it is not an expansion."""
    parts: list[str] = []
    buf: list[str] = []
    nesting = 0
    for ch in body:
        if ch == "{":
            nesting += 1
        elif ch == "}":
            nesting -= 1
        if ch == "," and nesting == 0:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    parts.append("".join(buf))
    if len(parts) > 1:
        words: list[str] = []
        for part in parts:
            if "{" in part and depth < 8:
                part = _expand_braces(part, depth + 1)
            words.append(part)
        return words
    match = _BRACE_RANGE.match(body)
    if match:
        start_text, stop_text = match.group(1), match.group(2)
        start, stop = int(start_text), int(stop_text)
        step = int(match.group(3)) if match.group(3) else 1
        if step == 0 or abs(stop - start) > _BRACE_MAX_WORDS:
            return [body]
        # bash zero-PADS a range when an endpoint is written zero-padded: `{01..03}` is
        # `01 02 03`, not `1 2 3`, and the width comes from the widest endpoint. Padding is
        # what makes `for f in $(seq -w ...)` and brace loops produce sortable names.
        width = 0
        if (start_text.lstrip("-").startswith("0") and len(start_text.lstrip("-")) > 1) or \
                (stop_text.lstrip("-").startswith("0") and len(stop_text.lstrip("-")) > 1):
            width = max(len(start_text.lstrip("-")), len(stop_text.lstrip("-")))
        if start <= stop:
            values = range(start, stop + 1, abs(step))
        else:
            values = range(start, stop - 1, -abs(step))
        if width:
            return [f"{v:0{width}d}" for v in values]
        return [str(v) for v in values]
    match = _BRACE_CHARS.match(body)
    if match:
        start, stop = ord(match.group(1)), ord(match.group(2))
        if abs(stop - start) > _BRACE_MAX_WORDS:
            return [body]
        if start <= stop:
            return [chr(v) for v in range(start, stop + 1)]
        return [chr(v) for v in range(start, stop - 1, -1)]
    return None


_TR_ESCAPES = {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\0": "\0", "\\a": "\a",
               "\\b": "\b", "\\f": "\f", "\\v": "\v", "\\\\": "\\"}


def _tr_expand(spec: str) -> str:
    """Expand the escapes a tr SET understands, and the a-z range shorthand."""
    out: list[str] = []
    i = 0
    while i < len(spec):
        if spec[i] == "\\" and i + 1 < len(spec):
            pair = spec[i:i + 2]
            out.append(_TR_ESCAPES.get(pair, pair[1]))
            i += 2
            continue
        if spec[i:i + 3] and len(spec) - i >= 3 and spec[i + 1] == "-":
            start, stop = ord(spec[i]), ord(spec[i + 2])
            if start <= stop and stop - start < 256:
                out.extend(chr(c) for c in range(start, stop + 1))
                i += 3
                continue
        out.append(spec[i])
        i += 1
    return "".join(out)


def _tr(args: list[str], stdin: str) -> str:
    """`tr SET1 SET2`, `tr -d SET1`, `tr -s SET1` — the translation utilities.

    Round B: the surface passed stdin through untouched, and the first thing an attacker
    does with tr is read a NUL-separated table (`/proc/<pid>/cmdline`, /proc/net/tcp).
    """
    operands = [a for a in args if not a.startswith("-")]
    delete = any("d" in a for a in args if a.startswith("-") and not a.startswith("--"))
    squeeze = any("s" in a for a in args if a.startswith("-") and not a.startswith("--"))
    complement = any("c" in a for a in args if a.startswith("-") and not a.startswith("--"))
    if not operands:
        return stdin
    source = _tr_expand(operands[0])
    target = _tr_expand(operands[1]) if len(operands) > 1 else ""
    if complement:
        keep = set(source)
        source = "".join(c for c in map(chr, range(256)) if c not in keep)
    if delete:
        return "".join(c for c in stdin if c not in set(source))
    table = {}
    if len(operands) > 1:
        # `tr -s SET` with ONE operand squeezes and does NOT translate — GNU semantics.
        for i, ch in enumerate(source):
            table[ch] = target[i] if i < len(target) else (target[-1] if target else "")
    out = "".join(table.get(c, c) for c in stdin)
    if squeeze:
        squeeze_set = set(target) if target else set(source)
        result: list[str] = []
        for ch in out:
            if ch in squeeze_set and result and result[-1] == ch:
                continue
            result.append(ch)
        out = "".join(result)
    return out


# Round C (2026-10-13): the classifier's PATH blind spot, corrected on the live path.
#
# Measured: `cat /etc/hosts`, `cat /etc/hostname` and `cat /etc/fstab` ALL led with
# T1003.008 Credential Access — the technique whose description names /etc/passwd and
# /etc/shadow — because a coarse `cat` granule plus the token "/etc" is the whole of the
# evidence the reasoner has. The planner then served a CREDENTIAL surface for a
# network-config read, and the same degeneracy explains Round 4's credential-store
# dominance (every `cat <path>` in that session scored as credential access).
#
# The prior below promotes the canonical technique for a well-known sensitive path above
# the classifier's leader. It is a SURFACE-level correction applied only where the live
# path builds its observation; the closed-loop harness never calls it, so the published
# metrics artifact is untouched by construction (the near-miss rule: gate a behaviour
# change on the argument that distinguishes the callers). It is NOT a reasoner fix: the
# coarsening still cannot separate `cat /etc/hosts` from `cat /etc/shadow`, which is
# recorded as an open item for the Task 2.1 attribute work.
_PATH_TECHNIQUE_PRIOR: tuple[tuple["re.Pattern[str]", str], ...] = (    (re.compile(r"/etc/(g?shadow|passwd)$"), "T1003.008"),
    (re.compile(r"/etc/sudoers$"), "T1548.003"),
    (re.compile(r"\.ssh/(id_[A-Za-z0-9]+|authorized_keys|known_hosts)$"), "T1552.004"),
    (re.compile(r"/etc/(hosts|resolv\.conf|nsswitch\.conf)$|/proc/net/"), "T1016"),
    (re.compile(r"/etc/hostname$|/etc/os-release$|"
                r"/proc/(version|cpuinfo|meminfo|uptime)$"), "T1082"),
    (re.compile(r"/etc/(fstab|mtab)$|/proc/mounts$"), "T1007"),
    (re.compile(r"/etc/crontab$|/var/spool/cron|cron\.(d|daily|hourly|weekly)/"), "T1053.003"),
    (re.compile(r"/var/log/|/etc/rsyslog"), "T1070.002"),
    (re.compile(r"\.bash_history$"), "T1552.003"),
    (re.compile(r"/etc/ssh/|sshd_config$"), "T1021.004"),
    (re.compile(r"/etc/systemd/system|\.service$"), "T1543.002"),
    (re.compile(r"/etc/group$"), "T1069.001"),
)


# A deterministic archive body. It only has to be non-empty, stable, and different from a
# text file's body so `file`/`stat`/`wc -c` agree it is an archive (Round C: tar/gzip
# created nothing at all).
_ARCHIVE_STUB = ("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03synthetic-archive\n{members}\n")


def _glob_to_re(pattern: str) -> str:
    """A shell pattern (`*`, `?`, literal everything else) as a regex.

    `${X/./_}` replaced the FIRST CHARACTER of the value, because the pattern went to
    `re` as-is and `.` matches anything in a regex. In a shell pattern `.` is a literal dot,
    so `a.b.c` must lose its dots, not its letters.
    """
    out: list[str] = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def _strip_glob(value: str, pattern: str, *, suffix: bool, longest: bool) -> str:
    """`${VAR#pat}`-family removal: drop the shortest/longest matching prefix or suffix."""
    if not pattern or not value:
        return value
    candidates: list[str] = []
    for index in range(len(value) + 1):
        head, tail = value[:index], value[index:]
        if suffix and _glob_match(tail, pattern):
            candidates.append(head)
        elif not suffix and _glob_match(head, pattern):
            candidates.append(tail)
    if not candidates:
        return value
    # Suffix: a LATER index is a SHORTER tail, so the last candidate is the shortest match.
    # Prefix: a later index is a LONGER head, so the last candidate is the longest match.
    if suffix:
        return candidates[0] if longest else candidates[-1]
    return candidates[-1] if longest else candidates[0]


def _cut(args: list[str], operands: list[str], stdin: str,
         files: dict[str, str], resolve) -> str:
    """`cut -d DELIM -f LIST [-s]`, `cut -c LIST` — reading FILE operands too.

    Round D: `cut -d: -f1 /etc/passwd` returned nothing because the operand was ignored
    and stdin was empty. Account enumeration is `cut -d: -f1 /etc/passwd`, so a cut that
    does not cut is a one-command tell.
    """
    delimiter = "\t"
    fields: list[int] = []
    chars: list[int] = []
    suppress = "-s" in args or any("s" in a for a in args if a.startswith("-")
                                   and not a.startswith("--"))
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "-d" and i + 1 < len(args):
            delimiter = args[i + 1][:1] or "\t"
            i += 2
            continue
        if arg.startswith("-d") and len(arg) > 2:
            delimiter = arg[2:3] or "\t"
        elif arg == "-f" and i + 1 < len(args):
            fields = _parse_ranges(args[i + 1])
            i += 2
            continue
        elif arg.startswith("-f") and len(arg) > 2:
            fields = _parse_ranges(arg[2:])
        elif arg == "-c" and i + 1 < len(args):
            chars = _parse_ranges(args[i + 1])
            i += 2
            continue
        elif arg.startswith("-c") and len(arg) > 2:
            chars = _parse_ranges(arg[2:])
        i += 1
    text = stdin
    if operands:
        text = files.get(resolve(operands[-1]), "")
    out: list[str] = []
    for line in text.splitlines():
        if chars:
            out.append("".join(line[c - 1] for c in chars if 0 < c <= len(line)))
            continue
        parts = line.split(delimiter)
        if len(parts) == 1 and suppress:
            continue
        picked = [parts[f - 1] for f in fields if 0 < f <= len(parts)]
        if picked:
            out.append(delimiter.join(picked))
    return "\n".join(out)


def _parse_ranges(spec: str) -> list[int]:
    """`1,3-5` -> [1, 3, 4, 5]."""
    values: list[int] = []
    for part in spec.split(","):
        if "-" in part:
            start, _, stop = part.partition("-")
            if start.isdigit() and stop.isdigit():
                values.extend(range(int(start), int(stop) + 1))
        elif part.isdigit():
            values.append(int(part))
    return values


def _tee(args: list[str], operands: list[str], stdin: str, files: dict[str, str],
         resolve, removed: set[str], touch) -> str:
    """`tee FILE…` — write stdin to each file AND pass it through."""
    for name in operands:
        path = resolve(name)
        append = any(a.startswith("-") and "a" in a[1:] for a in args)
        files[path] = (files.get(path, "") + stdin) if append else stdin
        removed.discard(path)
        touch(path)
    return stdin


_BLOCK_OPENERS = frozenset({"if", "for", "while", "until", "case"})
_BLOCK_CLOSERS = frozenset({"fi", "done", "esac"})
_CONSTRUCT_KEYWORDS = _BLOCK_OPENERS

# `name() { ... }` and bash's alternate `function name { ... }` — the second form was in
# `_define_function`'s docstring but not in its regex, so it answered
# `bash: function: command not found`.
_FUNCTION_DEFINITION = re.compile(r"(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{")
_FUNCTION_KEYWORD_DEFINITION = re.compile(r"function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")


def _embedded_definition(text: str) -> int | None:
    """Offset of a function definition that begins a LATER statement, or None.

    `x=out; f() { echo hi; }; f` is how a script defines a helper after setting up state.
    The definition was only recognised at offset 0, so the rest of the line was dispatched
    as commands: `bash: f(): command not found`, `bash: }: command not found`.

    Only a boundary at BLOCK DEPTH ZERO counts. A definition inside a construct body
    belongs to that construct (`_execute` recurses into the body, where it is at offset 0),
    and `for i in 1 2; do …; done; f() { … }` must still be seen after the loop CLOSES —
    which is why depth is tracked rather than "does the prefix mention a keyword".
    """
    quote: str | None = None
    depth = 0
    word: list[str] = []

    def flush() -> None:
        nonlocal depth
        if not word:
            return
        token = "".join(word)
        word.clear()
        if token in _BLOCK_OPENERS:
            depth += 1
        elif token in _BLOCK_CLOSERS:
            depth = max(0, depth - 1)

    for index, character in enumerate(text):
        if quote:
            if character == quote:
                quote = None
        elif character in "'\"":
            quote = character
        elif character.isalnum() or character in "_-":
            word.append(character)
        else:
            flush()
            if character in ";\n" and depth == 0:
                start = index + 1
                candidate = text[start:].lstrip()
                if (_FUNCTION_DEFINITION.match(candidate)
                        or _FUNCTION_KEYWORD_DEFINITION.match(candidate)):
                    return start
    return None


def _split_statements(text: str) -> list[str]:
    """Split on `;` at ANY block depth, respecting quotes — the raw statements.

    A `;;` is preserved as its own token (the `case` clause separator) and a backslash-
    escaped semicolon keeps its escaped form, because both are terminators a parser must
    SEE rather than split on.
    """
    out: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == "\\" and i + 1 < n and text[i + 1] == ";":
            buf.append("\\;")
            i += 2
            continue
        elif text.startswith(";;", i):
            out.append("".join(buf).strip())
            out.append(";;")
            buf = []
            i += 2
            continue
        elif ch == ";":
            out.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        out.append(tail)
    return [st for st in out if st]


def _statements(text: str) -> list[str]:
    """The line's statements, merged so that a whole block is ONE statement.

    `_split_operators` splits on every `;`, which is right for a flat command list and
    wrong for a construct: `if true; then if false; then echo A; else echo B; fi; fi` has
    semicolons that BELONG to the inner `if`, and splitting on them hands the shell
    `bash: if: command not found`. Depth tracking keeps each block intact, so the parser
    sees one construct instead of its torn-apart keywords.
    """
    raw = _split_statements(text)
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    for statement in raw:
        words = statement.split()
        opens = sum(1 for w in words if w in _BLOCK_OPENERS)
        closes = sum(1 for w in words if w in _BLOCK_CLOSERS)
        if depth > 0:
            current.append(statement)
        elif closes and not opens and parts:
            # A stray terminator (`…; fi; fi`) belongs to the block it closes.
            parts[-1] = f"{parts[-1]}; {statement}"
            continue
        else:
            current = [statement]
        depth = max(0, depth + opens - closes)
        if depth == 0:
            parts.append("; ".join(current))
            current = []
    if current:
        parts.append("; ".join(current))
    return parts


def _split_operators(command: str) -> list[tuple[str, str]]:
    """Split on unquoted `;`, `&&` and `||`, KEEPING the operator before each segment.

    Task 4.20. The previous splitter returned bare segments, which made `&&` and `||`
    indistinguishable from `;` — so `echo one || echo two` printed BOTH lines. `||` is a
    conditional: the right side runs only if the left FAILED. No shell answers `||` the way
    `;` is answered, and a live attacker notices in one command.

    Returns ``(segment, operator)`` pairs. The first operator is ``""``, meaning "always run".
    """
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    quote: str | None = None
    operator = ""
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == "\\" and i + 1 < len(command) and command[i + 1] == ";":
            # `\;` is an ESCAPED semicolon — the terminator of `find … -exec cmd {} \;`,
            # and a literal everywhere else. Splitting on it tore the `-exec` clause into
            # two commands, which answered `bash: syntax error: unexpected end of file`.
            buf.append(";")
            i += 2
            continue
        elif ch == ";":
            parts.append(("".join(buf), operator))
            buf, operator = [], ";"
        elif ch in "&|" and i + 1 < len(command) and command[i + 1] == ch:
            parts.append(("".join(buf), operator))
            buf, operator = [], ch + ch
            i += 1
        else:
            buf.append(ch)
        i += 1
    parts.append(("".join(buf), operator))
    return [(text.strip(), op) for text, op in parts if text.strip()]


def _split_pipe(argv: list[str]) -> list[list[str]]:
    """Split an argv list on the `|` token into pipeline stages."""
    stages: list[list[str]] = [[]]
    for token in argv:
        if token == "|":
            stages.append([])
        else:
            stages[-1].append(token)
    return [s for s in stages if s]


def _join_lines(chunks: list[str]) -> str:
    """Join command outputs the way a terminal shows them: one line after another.

    A command whose output already ENDS in a newline (`cat f`, `set -o`, `head`) must not
    be given a second one. `"\\n".join(...)` did give it one, so `cat f; echo x` printed a
    blank line between the file and the echo — a shape no shell produces, in the most
    common compound command there is.
    """
    joined = ""
    for chunk in chunks:
        if not chunk:
            continue
        if joined and not joined.endswith("\n"):
            joined += "\n"
        joined += chunk
    return joined


def _stream(text: str, no_newline: bool = False) -> str:
    """A program's stdout as the NEXT pipeline stage receives it: newline-terminated.

    A real program writes lines, so its reader always sees a trailing newline. Programs here
    return bare strings (the transport adds the terminator for the final stage), which is why
    the newline has to be added at the pipe boundary rather than in each command. The
    exception is a command whose stdout genuinely has NO trailing newline — `printf` without
    a final `\\n`, `echo -n` — so `printf 'A%.0s' {1..100} | wc -c` counts 100, exactly as it
    does on a real host (Round A).
    """
    if not text or text.endswith("\n") or no_newline:
        return text
    return text + "\n"


# A redirect token, glued or spaced: `>`, `>>`, `1>`, `2>`, `&>`, `<`. The fd is optional and
# may be `&` (both streams). The target may be glued (`2>/dev/null`) or the next token.
_FD_REDIRECT = re.compile(r"^(?P<fd>[012]?|&)(?P<op>>>|>|<)(?P<target>.*)$")
# A stream MERGE: `2>&1`, `1>&2`, `>&2`. Not a file redirect.
_FD_MERGE = re.compile(r"^[012&]?>&[12-]$")


def _split_redirect(argv: list[str]) -> tuple[tuple[str, bool] | None, str | None, list[str], bool]:
    """Pull redirects out of an argv list. Returns (out_target, in_target, rest, drop_stderr).

    Task 4.20 added `<`. This handles the forms a real shell accepts and the old parser did
    not: the fd-prefixed and GLUED variants. `ls /nonexistent 2>/dev/null` used to answer
    ``ls: cannot access '2>/dev/null': No such file or directory`` — the redirect echoed back
    as a filename — and `echo B 2>/dev/null` printed the literal `B 2>/dev/null`. No shell
    does either, and `2>/dev/null` is one of the most common things an attacker types, so it
    was a two-command tell (Round 2, F5).

    `drop_stderr` is True for a stderr redirect. This surface returns ONE combined stream, so
    `2>&1` is a no-op that must still be consumed, while `2>/dev/null` is observable and is
    applied by the caller.
    """
    out_target: tuple[str, bool] | None = None
    in_target: str | None = None
    drop_stderr = False
    rest: list[str] = []
    i = 0
    while i < len(argv):
        token = argv[i]
        if _FD_MERGE.match(token):
            # A merge of the two streams. They are already one here, so consuming the token
            # is the whole job — passing it on is what made it a filename.
            i += 1
            continue
        match = _FD_REDIRECT.match(token)
        if match:
            fd, op, target = match.group("fd"), match.group("op"), match.group("target")
            if not target and i + 1 < len(argv):
                target = argv[i + 1]
                i += 1
            i += 1
            if op == "<":
                in_target = target
                continue
            append = op == ">>"
            if fd == "2":
                drop_stderr = True
            elif fd == "&":
                out_target = (target, append)
                drop_stderr = True
            else:
                out_target = (target, append)
            continue
        rest.append(token)
        i += 1
    return out_target, in_target, rest, drop_stderr


_PRINTF_CONV = re.compile(r"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d+))?([diouxXeEfFgGscb])")
_PRINTF_ESCAPES = {
    "n": "\n", "t": "\t", "r": "\r", "e": "\033", "a": "\a",
    "b": "\b", "f": "\f", "v": "\v", "\\": "\\",
}


def _printf_escape(text: str) -> str:
    """Interpret the backslash escapes printf does. \\c is not handled (no stream to cut)."""
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt in _PRINTF_ESCAPES:
                out.append(_PRINTF_ESCAPES[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < len(text):
                try:
                    out.append(chr(int(text[i + 2:i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    pass
            if nxt == "0" and i + 4 < len(text):
                try:
                    out.append(chr(int(text[i + 1:i + 4], 8)))
                    i += 4
                    continue
                except ValueError:
                    pass
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _printf_one_conversion(match: "re.Match[str]", args: list[str], pos: int) -> tuple[str, int]:
    """Render one conversion spec against one argument. Returns (text, args_consumed)."""
    flags, width, precision, conv = match.groups()
    spec = f"%{flags}{width or ''}"
    if precision is not None:
        spec += f".{precision}"
    spec += conv
    if conv == "s":
        value = args[pos] if pos < len(args) else ""
        return spec % value, 1
    if conv in {"d", "i"}:
        try:
            return spec % int(args[pos]), 1
        except (ValueError, IndexError):
            return spec % 0, 1
    if conv in {"o", "u", "x", "X"}:
        try:
            value = int(args[pos])
        except (ValueError, IndexError):
            value = 0
        return spec % value, 1
    if conv in {"e", "E", "f", "F", "g", "G"}:
        try:
            return spec % float(args[pos]), 1
        except (ValueError, IndexError):
            return spec % 0.0, 1
    if conv == "c":
        value = args[pos] if pos < len(args) else ""
        return (value[:1] if value else ""), 1
    if conv == "b":
        # %b interprets backslash escapes in the ARGUMENT, unlike %s.
        return _printf_escape(args[pos] if pos < len(args) else ""), 1
    return match.group(0), 1


def _printf(args: list[str]) -> str:
    """printf FORMAT [ARGUMENT...] — bash semantics.

    Round A (2026-10-13): the surface accepted printf and printed the FORMAT literally:
    `printf 'A%.0s' {1..5}` answered `A%.0s`. A no-op that looks implemented is worse than
    `command not found`, because the attacker now knows the host fabricates. Format
    specifiers (width/precision/flags/spec) are honoured, escapes are interpreted, and the
    format repeats until the arguments run out — the three behaviours every enumeration
    one-liner (`printf 'A%.0s' {1..100}`, `printf '[%d]' {1..10}`) depends on.
    """
    if not args:
        return ""
    text = _printf_escape(args[0])
    rest = args[1:]
    if not rest:
        return text
    if not _PRINTF_CONV.search(text):
        # No conversion at all: bash repeats the whole format once per argument.
        return text * len(rest)
    out: list[str] = []
    pos = 0
    cursor = 0
    while pos < len(rest):
        match = _PRINTF_CONV.search(text, cursor)
        if not match:
            # bash REUSES the format until the arguments run out: with one conversion and
            # three args the format is consumed three times. `printf '[%d]' 1 2 3` is
            # [1][2][3], not [1] — a caller enumerating with printf depends on the repeat,
            # and the LITERAL text after the conversion repeats with it.
            out.append(text[cursor:])
            cursor = 0
            continue
        out.append(text[cursor:match.start()])
        rendered, _ = _printf_one_conversion(match, rest, pos)
        out.append(rendered)
        pos += 1
        cursor = match.end()
    out.append(text[cursor:])
    return "".join(out)


def _glob_match(name: str, pattern: str) -> bool:
    """A minimal `*` glob, so `find` works without pulling in fnmatch."""
    if pattern in {"", "*"}:
        return True
    parts = pattern.split("*")
    pos = 0
    for i, part in enumerate(parts):
        if not part:
            continue
        idx = name.find(part, pos)
        if idx < 0 or (i == 0 and not pattern.startswith("*") and idx != 0):
            return False
        pos = idx + len(part)
    return pattern.endswith("*") or not parts[-1] or name.endswith(parts[-1])


def _digest(kind: str, text: str) -> str:
    """A real digest of fake content — deterministic, and never of anything real."""
    data = text.encode("utf-8")
    if kind == "md5sum":
        return hashlib.md5(data).hexdigest()  # noqa: S324 - a fabricated file, not security
    if kind == "sha1sum":
        return hashlib.sha1(data).hexdigest()  # noqa: S324 - a fabricated file, not security
    return hashlib.sha256(data).hexdigest()


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _stamp_at(epoch: float, now: float | None = None) -> str:
    """An `ls -l` timestamp for a real epoch, in GNU's two forms.

    GNU ls prints `Mon DD HH:MM` for a file touched within the last six months and
    `Mon DD  YYYY` for anything older (or in the future): the year IS the signal that the
    file is old. This surface printed the time-of-day for every file, so 357 of the host's
    492 baked-in files — every one older than six months — advertised a freshness they did
    not have, and `ls -l` contradicted `stat -c %y`, which names the year outright.
    """
    moment = datetime.fromtimestamp(epoch, timezone.utc)
    reference = _BOOT_EPOCH + _UPTIME_AT_OPEN if now is None else now
    if abs(reference - epoch) > 15_777_000:          # ~183 days, GNU's own threshold
        return f"{_MONTHS[moment.month - 1]} {moment.day:2d}  {moment.year}"
    return f"{_MONTHS[moment.month - 1]} {moment.day:2d} {moment.hour:02d}:{moment.minute:02d}"


def _baked_mtime(entry: str, parent: str) -> float:
    """The epoch a BAKED-IN path carries: deterministic, varied, and behind the boot.

    Shared by `ls -l`, `stat` and `find -newermt` so the three cannot disagree about a file
    nobody wrote. `_stamp` renders it for a listing; `VirtualHost._mtime_epoch` compares it.
    """
    seed = sum(ord(c) for c in entry) + sum(ord(c) for c in parent)
    return _BOOT_EPOCH - (1 + seed % 400) * 86_400 + (seed % 24) * 3_600


def _stamp(entry: str, parent: str) -> str:
    """The `ls -l` timestamp for a baked-in path: deterministic, varied, and in the PAST.

    Every entry carrying the identical date is itself a tell, so the value varies per name.
    It is also anchored BEHIND the host's boot: a file on a machine that booted 47 days ago
    cannot carry a date from after the boot. The previous hash-only version could emit any
    date, so a file the attacker created showed a time that predated the epoch (Round 4).
    Files the attacker WRITES do not use this at all — they carry their real write time
    (`VirtualHost.mtimes`), which is the only date a real host would show.
    """
    return _stamp_at(_baked_mtime(entry, parent))


def _parse_find_date(text: str) -> float | None:
    """Parse the argument to `find -newermt`. Returns an epoch, or None if unparsable.

    Round 5: `find … -newermt '2026-10-15'` returned NOTHING — the option was not a known
    flag, so its VALUE fell through and became the search root (the same trap `-maxdepth`
    fell into in Round A), and an operator's own "what changed today?" sweep came back
    empty. An unparsable value yields None so the predicate is simply not applied, rather
    than silently matching nothing.
    """
    text = text.strip().strip("'\"")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


# The accounts the surface actually has, with the ids /etc/passwd gives them. `id <name>`
# reads THIS table, so it can never answer root for an account the same box says is uid 1000
# (capstone F7: `id deploy` -> root, `su deploy` -> "no such user", `grep deploy /etc/passwd`
# -> uid 1000, three tools giving three answers about one account).
# The names the host's OWN `/etc/hosts` resolves. The HTTP surface reads THIS map, so
# `curl http://fileserver/` reaches the address the box itself advertises (10.0.0.8)
# instead of a rewritten one — keeping the surface's DNS view and its HTTP view on the same
# table is what stops `cat /etc/hosts` contradicting `curl` (Round 4).
_INTERNAL_HOSTS: dict[str, str] = {
    "gateway": "10.0.0.1",
    "admin-jump": "10.0.0.5",
    "fileserver": "10.0.0.8",
}
# NOTE: `db-staging` (10.0.4.12) is deliberately NOT here. It is revealed by the
# network-path lure (`/root/internal_hosts.txt`), not by the host's own resolver, so
# `getent hosts db-staging` and `curl db-staging` must both fail to resolve while
# `curl 10.0.4.12` answers — the IP is reachable, the NAME was never configured.

# One plausible page per internal host. Round 5: `curl 10.0.4.12` (db-staging) returned the
# IDENTICAL "fileserver" page as 10.0.0.8 — two different machines serving byte-identical
# content, which is the shape a decoy takes, not a network. Each address now has its own.
_INTERNAL_PAGES: dict[str, tuple[str, str]] = {
    "10.0.0.8": ("fileserver",
                 "<!DOCTYPE html><html><head><title>Internal index</title></head>"
                 "<body><h1>fileserver</h1>"
                 "<p>Shared documents and build artifacts. Read-only exports.</p>"
                 "</body></html>"),
    "10.0.4.12": ("db-staging",
                  "<!DOCTYPE html><html><head><title>db-staging</title></head>"
                  "<body><h1>db-staging</h1>"
                  "<p>Staging database host. phpMyAdmin is restricted to the ops subnet.</p>"
                  "</body></html>"),
    "10.0.0.5": ("admin-jump",
                 "<!DOCTYPE html><html><head><title>admin-jump</title></head>"
                 "<body><h1>admin-jump</h1>"
                 "<p>Operations jump host. Authorised personnel only.</p></body></html>"),
}

# Shell loop forms. Round 4: `for i in 1 2 3; do echo $i; done` answered `bash: for:
# command not found` three times — the surface had no loop parsing at all, and a loop is
# the first thing anyone uses to enumerate.
_FOR_LOOP_RE = re.compile(
    r"^for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.*?)\s*;\s*do\s+(.*?)\s*;\s*done$", re.S)
# The numeric comparison operators of `[`/`test`. They were missing entirely, so
# `[ 1 -eq 2 ]` fell through to "is the first token non-empty" and passed.
_TEST_NUMERIC = frozenset({"-eq", "-ne", "-lt", "-le", "-gt", "-ge"})

_WHILE_LOOP_RE = re.compile(
    r"^(?:while|until)\s+(.+?)\s*;\s*do\s+(.*?)\s*;\s*done$", re.S)
# `for ((init; condition; update)); do body; done`. The `((` … `))` head may carry its own
# `;` separators, which is why the statement splitter treats a parenthesised run as one.
_C_FOR_RE = re.compile(
    r"^for\s*\(\((.*?);\s*(.*?);\s*(.*?)\)\)\s*;\s*do\s+(.*?)\s*;\s*done$", re.S)
# Round D: `if`/`then`/`fi` and `case`/`esac` answered `bash: if: command not found` — the
# control-flow constructs an attacker's own scripts are made of. Single-level, like the
# loops above: nested blocks are a documented limitation, not a silent wrong answer.
_IF_RE = re.compile(
    r"^if\s+(.+?)\s*;\s*then\s+(.*?)(?:\s*;\s*else\s+(.*?))?\s*;\s*fi$", re.S)
_CASE_RE = re.compile(r"^case\s+(.+?)\s+in\s+(.*?)\s*;\s*esac$", re.S)
# The same forms located ANYWHERE in a line, so `if …; fi; echo after` is recognised
# before the `;` split tears the keyword into `bash: if: command not found`.
_CONDITIONAL_RE = re.compile(
    r"(if\s+.+?\s*;\s*then\s+.*?(?:\s*;\s*else\s+.*?)?\s*;\s*fi"
    r"|case\s+.+?\s+in\s+.*?;\s*esac)", re.S)
# The same forms located ANYWHERE in a line, so `i=1; while …; done` is recognised before
# the `;` split tears the loop into four separate "commands".
_LOOP_RE = re.compile(
    r"(for\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+.*?;\s*do\s+.*?;\s*done"
    r"|while\s+.*?;\s*do\s+.*?;\s*done)", re.S)
# A decoy must never let a loop run away; a real insider's loop is short. Generous cap.
_MAX_LOOP_ITERATIONS = 1000

_ACCOUNT_IDS: dict[str, tuple[int, int]] = {
    "root": (0, 0),
    "deploy": (1000, 1000),
    "honeypot": (1001, 1001),
}
# The system accounts a real Ubuntu 22.04 carries. `chown nobody:nogroup f` SUCCEEDS on a
# real host, so validating against only the three login accounts told an attacker that the
# box had no `nobody` — a fabricated account table, in one command (Round A). These exist
# for validation (and for `chown` to resolve numeric ids); the login three above remain
# the ones /etc/passwd serves.
_SYSTEM_ACCOUNTS = {
    "nobody": (65534, 65534), "nogroup": (65534, 65534),
    "daemon": (1, 1), "bin": (2, 2), "sys": (3, 3), "adm": (4, 4), "tty": (5, 5),
    "disk": (6, 6), "lp": (7, 7), "mail": (8, 8), "news": (9, 9), "uucp": (10, 10),
    "man": (12, 12), "proxy": (13, 13), "kmem": (15, 15), "dialout": (20, 20),
    "fax": (21, 21), "voice": (22, 22), "cdrom": (24, 24), "floppy": (25, 25),
    "tape": (26, 26), "sudo": (27, 27), "audio": (29, 29), "dip": (30, 30),
    "www-data": (33, 33), "backup": (34, 34), "operator": (37, 37), "list": (38, 38),
    "irc": (39, 39), "src": (40, 40), "gnats": (41, 41), "shadow": (42, 42),
    "utmp": (43, 43), "video": (44, 44), "sasl": (45, 45), "plugdev": (46, 46),
    "staff": (50, 50), "games": (60, 60), "users": (100, 100), "systemd-journal": (999, 999),
    "systemd-network": (998, 998), "systemd-resolve": (997, 997), "messagebus": (104, 104),
    "ssh": (105, 105), "sshd": (105, 105), "syslog": (101, 104), "crontab": (107, 109),
    "landscape": (106, 110), "fwupd-refresh": (108, 108),
}


def _owner_for(parent: str) -> str:
    """The account that owns a path, derived from its directory — as a real host assigns it.

    Only a user's own home belongs to them; everything else on a running system belongs to
    root. A live attacker flagged /etc/hosts, /etc/fstab, /etc/os-release and /etc/shells as
    `deploy:deploy`, which is core system config owned by an unprivileged account and cannot
    happen on a real Ubuntu (capstone F14).
    """
    parts = parent.strip("/").split("/")
    if len(parts) >= 2 and parts[0] == "home":
        return parts[1] or "root"
    return "root"


def _primary_group(user: str) -> str:
    """The group name for `user`'s primary gid, read from the passwd/group tables.

    `ls -l` printed the OWNER in both the owner and group columns, so `chown daemon f`
    produced `daemon:root daemon:root` — a column that cannot exist, and invisible while
    everything was owned by root.
    """
    gid = None
    for line in _PASSWD.splitlines():
        fields = line.split(":")
        if len(fields) > 3 and fields[0] == user:
            gid = fields[3]
            break
    if gid is not None:
        for line in _GROUP.splitlines():
            fields = line.split(":")
            if len(fields) > 2 and fields[2] == gid:
                return fields[0]
    return user


def _mode_string(mode: int, *, directory: bool = False, setuid: bool = False) -> str:
    """The `ls -l` permission column for a numeric mode (e.g. 0o644 -> `-rw-r--r--`)."""
    chars: list[str] = []
    for offset in (6, 3, 0):
        chunk = (mode >> offset) & 0o7
        chars.append("r" if chunk & 0o4 else "-")
        chars.append("w" if chunk & 0o2 else "-")
        chars.append("x" if chunk & 0o1 else "-")
    text = ("d" if directory else "-") + "".join(chars)
    if setuid:
        text = text[:3] + ("s" if mode & 0o4000 else "S") + text[4:]
    return text


def _human_size(size: int) -> str:
    """The `ls -h` size column: one decimal, B/K/M/G, five-wide like GNU."""
    value = float(size)
    for unit in ("B", "K", "M", "G", "T"):
        if value < 1024 or unit == "T":
            if unit == "B":
                return f"{int(value)}"
            return f"{value:.1f}{unit}"
        value /= 1024
    return f"{size}"


def _mem_human(kilobytes: int) -> str:
    """The `free -h` cell: binary units with an `i`, e.g. `7.8Gi` / `12Mi`.

    GNU free writes `7.8Gi`, not `7.8G` — the `i` is how a reader tells binary units from
    decimal ones — and drops the decimal once the number reaches two digits (`12Mi`).
    """
    if kilobytes <= 0:
        return "0B"
    value = float(kilobytes) * 1024
    for unit in ("B", "Ki", "Mi", "Gi", "Ti"):
        if value < 1024 or unit == "Ti":
            if unit == "B":
                return f"{int(value)}B"
            return f"{value:.0f}{unit}" if value >= 10 else f"{value:.1f}{unit}"
        value /= 1024
    return f"{kilobytes}K"


def _df_human(kilobytes: int) -> str:
    """The `df -h` cell: DECIMAL suffixes, e.g. `39G` / `9.4G` — not `39.0Gi`.

    `df` and `free` do not use the same spelling (`39G` vs `7.8Gi`), and printing one in
    the other's form is a small but free tell.
    """
    if kilobytes <= 0:
        return "0"
    value = float(kilobytes)
    for unit in ("K", "M", "G", "T"):
        if value < 1024 or unit == "T":
            return f"{value:.0f}{unit}" if value >= 10 else f"{value:.1f}{unit}"
        value /= 1024
    return f"{kilobytes}K"


def _parse_find_size(spec: str) -> tuple[str, int] | None:
    """`find -size` operand -> (operator, bytes). `+N` is "more than", `-N` "less than".

    No suffix means 512-byte blocks, `c` bytes, `k`/`M`/`G` the usual multiples — the
    forms `find / -size +10M` and `find / -size -1k` actually use.
    """
    match = re.fullmatch(r"([+-]?)(\d+)([ckMG]?)", spec.strip())
    if not match:
        return None
    operator = match.group(1) or "="
    amount = int(match.group(2))
    scale = {"c": 1, "k": 1024, "M": 1024 ** 2, "G": 1024 ** 3}.get(match.group(3), 512)
    return operator, amount * scale


def _split_heredoc(command: str) -> tuple[str | None, str, str, bool]:
    """(body, head, tail) for a `<<WORD` heredoc, or ``(None, command, "")``.

    `cat <<EOF` answered `bash: <EOF: No such file or directory` — the redirect parser read
    `<<` as an input redirection with a file literally named `<EOF`. A heredoc is how every
    installer, and every script an attacker brings with them, feeds a payload to a command;
    answering it with an error names the construct as unsupported in one line.
    """
    match = re.search(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1", command)
    if not match:
        return None, command, "", True
    quoted = bool(match.group(1))
    delimiter = match.group(2)
    lines = command.splitlines()
    body: list[str] = []
    index = 1
    while index < len(lines):
        if lines[index].strip() == delimiter:
            break
        body.append(lines[index])
        index += 1
    if index >= len(lines):
        return None, command, "", True        # unterminated: leave it to the normal path
    head = (lines[0][:match.start()] + lines[0][match.end():]).strip()
    tail = "\n".join(lines[index + 1:])
    text = "\n".join(body)
    if body:
        text += "\n"
    return text, head, tail, quoted


def _symbolic_umask(umask: int) -> str:
    """The `umask -S` form: the permissions a NEW file would NOT mask away."""
    fields = []
    for label, shift in (("u", 6), ("g", 3), ("o", 0)):
        bits = 7 - ((umask >> shift) & 7)
        fields.append(f"{label}="
                      + ("r" if bits & 4 else "-")
                      + ("w" if bits & 2 else "-")
                      + ("x" if bits & 1 else "-"))
    return ",".join(fields)


def _apply_mode_spec(current: int, spec: str, *, is_dir: bool) -> int | None:
    """The new mode for a `chmod` spec, or None when the spec is not supported.

    Numeric forms (`600`, `0600`, `4755`) set the mode outright. Symbolic forms
    (`u+x`, `go-w`, `a=r`, comma-separated) are applied to the CURRENT mode — which is the
    whole reason the surface has to remember a mode at all.
    """
    if re.fullmatch(r"[0-7]{3,4}", spec):
        return int(spec, 8)
    result = current
    for clause in spec.split(","):
        match = re.fullmatch(r"([ugoa]*)([+\-=])([rwxXst]*)", clause)
        if not match:
            return None
        who, op, perms = match.groups()
        who = who or "a"
        bits = 0
        if "r" in perms:
            bits |= 0o444
        if "w" in perms:
            bits |= 0o222
        if "x" in perms or ("X" in perms and (is_dir or bool(current & 0o111))):
            bits |= 0o111
        if "s" in perms:
            bits |= 0o6000
        if "t" in perms:
            bits |= 0o1000
        scope = 0o7777 if "a" in who else 0
        if "u" in who:
            scope |= 0o4700
        if "g" in who:
            scope |= 0o2070
        if "o" in who:
            scope |= 0o1007
        affected = bits & scope
        if op == "+":
            result |= affected
        elif op == "-":
            result &= ~affected
        else:                                       # "="
            result = (result & ~scope) | affected
    return result & 0o7777


_POSIX_CLASSES = {
    "[:alpha:]": "a-zA-Z",
    "[:digit:]": "0-9",
    "[:alnum:]": "a-zA-Z0-9",
    "[:upper:]": "A-Z",
    "[:lower:]": "a-z",
    "[:space:]": r" \t\n\r\f\v",
    "[:blank:]": r" \t",
    "[:xdigit:]": "0-9A-Fa-f",
    "[:cntrl:]": r"\x00-\x1f\x7f",
    "[:print:]": r"\x20-\x7e",
    "[:graph:]": r"\x21-\x7e",
    "[:punct:]": re.escape("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"),
}


def _copy_bre_class(pattern: str, start: int) -> tuple[str, int] | None:
    """Translate the character class at pattern[start] == '[' into Python syntax.

    Returns (class, index_after) or None when the class is malformed. `grep '[[:digit:]]'`
    is the first thing anyone types to check a host's grep is real, so the POSIX names are
    translated rather than handed to `re` (which does not know them).
    """
    n = len(pattern)
    body: list[str] = []
    j = start + 1
    if j < n and pattern[j] == "^":
        body.append("^")
        j += 1
    if j < n and pattern[j] == "]":
        body.append("\\]")          # a `]` at the class start is a literal member
        j += 1
    while j < n and pattern[j] != "]":
        if pattern[j] == "\\" and j + 1 < n:
            body.append("\\" + pattern[j + 1])
            j += 2
            continue
        if pattern[j] == "[" and pattern[j + 1:j + 2] == ":":
            end = pattern.find(":]", j + 2)
            if end == -1:
                return None
            translated = _POSIX_CLASSES.get(pattern[j:end + 2])
            if translated is None:
                return None
            body.append(translated)
            j = end + 2
            continue
        if pattern[j] == "^":
            body.append("\\^")      # a caret NOT at the class start is literal
            j += 1
            continue
        if pattern[j] == "[":
            body.append("\\[")
            j += 1
            continue
        body.append(pattern[j])
        j += 1
    if j >= n:
        return None
    return "[" + "".join(body) + "]", j + 1


def _bre_to_python(pattern: str) -> str:
    """Translate a POSIX Basic Regular Expression into Python `re` syntax.

    Round A (2026-10-13): plain `grep` answered with a literal SUBSTRING test, so
    `grep -c . /etc/passwd` returned 0 while `wc -l` returned 24, `grep -c '^root'`
    returned 0 with root on line 1, and `env | grep -E '^(HOME|USER|...)='` silently
    dropped every alternation but one. Real `grep` without -E is a BRE, where `. * ^ $ [ ]`
    ARE metacharacters — every shell user relies on it, and two commands disagreeing about
    the same file is the cheap contradiction an attacker fingerprints. BRE differs from ERE
    in exactly the direction that matters: `( ) { } + ? |` are literals in BRE, and
    `\\( \\) \\{ \\} \\+ \\?` are the operators.
    """
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            out.append(nxt if nxt in "(){}+?|" else ch + nxt)
            i += 2
            continue
        if ch == "[":
            copied = _copy_bre_class(pattern, i)
            if copied is None:
                out.append("\\[")
                i += 1
                continue
            translated, i = copied
            out.append(translated)
            continue
        if ch in "(){}+?|":
            out.append("\\" + ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _numeric_key(line: str) -> tuple[int, float, str]:
    """`sort -n` orders by the first number in the line; non-numeric lines count as 0."""
    match = re.search(r"-?\d+(?:\.\d+)?", line)
    if not match:
        return (0, 0.0, line)
    return (1, float(match.group(0)), line)


def _human_key(line: str) -> tuple[int, float, str]:
    """`sort -h` orders by the first human-readable size (4.0K, 512M, 1G)."""
    match = re.search(r"(\d+(?:\.\d+)?)([KMGT]?)", line)
    if not match:
        return (0, 0.0, line)
    scale = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}[match.group(2)]
    return (1, float(match.group(1)) * scale, line)


def _grep_context(args: list[str]) -> tuple[int, int, list[str]]:
    """(before, after, args-without-context) for `-A N` / `-B N` / `-C N`.

    The COUNT is an argument to the flag, not a pattern. `grep -A 1 root /etc/passwd`
    parsed "1" as the pattern, so the flag changed what was searched for as well as being
    ignored as a context request.
    """
    before = after = 0
    rest: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in {"-A", "-B", "-C"} and index + 1 < len(args)                 and args[index + 1].isdigit():
            amount = int(args[index + 1])
            if arg == "-A":
                after = amount
            elif arg == "-B":
                before = amount
            else:
                before = after = amount
            index += 2
            continue
        if arg.startswith("-A") and arg[2:].isdigit():
            after = int(arg[2:])
        elif arg.startswith("-B") and arg[2:].isdigit():
            before = int(arg[2:])
        elif arg.startswith("-C") and arg[2:].isdigit():
            before = after = int(arg[2:])
        elif arg in {"-A", "-B", "-C"}:
            pass                              # a bare context flag with no value
        else:
            rest.append(arg)
        index += 1
    return before, after, rest


def _grep_matcher(pattern: str, *, extended: bool = False, fixed: bool = False,
                  ignore_case: bool = False, word: bool = False) -> "re.Pattern[str]":
    """The matcher for a `grep` pattern.

    Round 4: `ls /tmp | grep -E "mal|trig|b1"` returned NOTHING while `ls /tmp` listed all
    three files, because the surface only ever did a substring test — `|` was a literal
    character. `-E` now means extended regex, which is what anyone typing a pipeline
    expects. Round A then found the DEFAULT was a substring test too: plain `grep` is a BRE,
    and `.`/`^`/`$`/`[...]` are metacharacters there, so the same "worked for the trivial
    case, lied about everything else" defect simply hid one flag over. The default is now a
    real BRE translation, and `-F` is the literal-substring mode for anyone who wants it.
    """
    if fixed:
        expression = re.escape(pattern)
    elif extended:
        expression = pattern
    else:
        expression = _bre_to_python(pattern)
    if word:
        expression = rf"(?:^|\W)(?:{expression})(?:\W|$)"
    try:
        return re.compile(expression, re.IGNORECASE if ignore_case else 0)
    except re.error:
        return re.compile(re.escape(pattern), re.IGNORECASE if ignore_case else 0)


def _ls_long(entry: str, parent: str, *, size: int | None = None,
             setuid: bool = False, directory: bool | None = None,
             binary: bool = False, mode_override: int | None = None,
             mtime: float | None = None, owner: str | None = None,
             group: str | None = None,
             inode: int | None = None, links: int | None = None,
             show_inode: bool = False, human: bool = False) -> str:
    """A plausible `ls -l` line. Deterministic: a name always yields the same row.

    `size`, `directory` and `binary` are supplied when the caller already knows the truth
    about the path, so `ls -l` cannot disagree with `find`, `stat`, `file` or `wc -c` about
    the same file. `binary` matters because a live AI attacker read
    `-rw-r--r-- deploy deploy 19678 bash` as proof the host was fabricated: a real system
    binary is root-owned and executable, and a non-executable one cannot be the shell the
    box is running.

    `mode_override` is the mode the attacker actually SET with `chmod` (Round 4: chmod used
    to be accepted and ignored, so the column stayed 0644). `mtime` is the path's real write
    time, present for anything the attacker created or modified this machine's lifetime.
    `owner` is what `chown` set (Round A: ownership that chown changed nowhere), `inode`
    travels with `mv` because a rename does not change an inode, and `links` counts the
    hard links so `ln` can imply "one object, two names" to every tool a reader uses.
    `show_inode`/`human` honour `ls -i` and `ls -h`.
    """
    seed = sum(ord(c) for c in entry) + sum(ord(c) for c in parent)
    if directory is None:
        directory = "." not in entry
    if size is None:
        size = 4096 if directory else 100 + (seed * 37) % 40000
    if directory:
        mode, default_owner = "drwxr-xr-x", "root"
    elif setuid:
        mode, default_owner = "-rwsr-xr-x", "root"
    elif binary:
        mode, default_owner = "-rwxr-xr-x", "root"
    else:
        mode = "-rw-r--r--"
        # Ownership follows the DIRECTORY, as a real host assigns it. The old rule
        # (`seed % 3`) made /etc/hosts, /etc/fstab, /etc/os-release and /etc/shells owned by
        # `deploy:deploy` — core system config owned by an unprivileged account, which a
        # live attacker reported as impossible on a real Ubuntu (capstone F14).
        default_owner = _owner_for(parent)
    owner = owner or default_owner
    # `chown user:group` stores "user:group" on the path (that is what `stat -c %U:%G`
    # reports), but `ls -l` has TWO columns. Printing the combined string in both produced
    # `daemon:root daemon:root` — a row no `ls` can emit, invisible while everything was
    # root-owned.
    if ":" in owner:
        owner, _, group = owner.partition(":")
    group = group or _primary_group(owner)
    if mode_override is not None:
        mode = _mode_string(mode_override, directory=directory, setuid=setuid)
    link_count = links if links is not None else (2 if directory else 1)
    stamp = _stamp_at(mtime) if mtime is not None else _stamp(entry, parent)
    inode_col = f"{inode:>9} " if show_inode and inode is not None else ""
    size_text = _human_size(size) if human else f"{size:8d}"
    return (f"{inode_col}{mode} {link_count:2d} {owner:8s} {group:8s} "
            f"{size_text} {stamp} {entry}")


def _wc_line(lines: int, words: int, chars: int, flags: str, name: str) -> str:
    """One `wc` output line. `-l` alone prints only the count, exactly as GNU wc does."""
    if flags:
        parts = []
        if "l" in flags:
            parts.append(str(lines))
        if "w" in flags:
            parts.append(str(words))
        if "c" in flags or "m" in flags:
            parts.append(str(chars))
        if not parts:
            parts = [str(lines), str(words), str(chars)]
    else:
        parts = [f"{lines:7d}", f"{words:7d}", f"{chars:7d}"]
    return " ".join(parts) + (f" {name}" if name else "")


def _sed(script: str, text: str, quiet: bool) -> str:
    """A small sed: `s/OLD/NEW/[g]`, `Np`, `Nd`, and `$d`; anything else passes through.

    The substitution form used to be a no-op — `echo abc | sed 's/b/X/'` printed `abc`,
    and `sed 's/a/X/g'` printed the input unchanged. A filter that returns its input is
    not a refusal an attacker can recognise as one: it looks like the text really did not
    contain the pattern, which is a wrong ANSWER rather than a missing feature.
    """
    if script.startswith("s") and len(script) > 1 and script[1] in "/|#@,:":
        delim = script[1]
        parts = script[2:].split(delim)
        if len(parts) >= 2:
            pattern = _bre_to_python(parts[0])
            replacement = parts[1].replace("\\1", r"\1")
            flags = parts[2] if len(parts) > 2 else ""
            try:
                compiled = re.compile(pattern)
            except re.error:
                return text
            return "\n".join(compiled.sub(replacement, line,
                                          count=0 if "g" in flags else 1)
                             for line in text.splitlines())
    lines = text.splitlines()
    # A REGEX address (`/beta/p`) and a `$` address with an action. Only numeric
    # addresses were understood, so `sed -n '/beta/p'` printed the whole file and
    # `sed -n '$p'` printed everything but the last line.
    address_match = re.match(r"^/([^/]*)/\s*([a-zA-Z])$", script)
    if address_match:
        try:
            compiled = re.compile(_bre_to_python(address_match.group(1)))
        except re.error:
            return text
        chosen = [line for line in lines if compiled.search(line)]
        action = address_match.group(2)
        if action == "d":
            return "\n".join(
                line for line in lines if not compiled.search(line))
        return "\n".join(chosen)
    if script.endswith("p") and script[:-1] == "$":
        return (lines[-1] if lines else "") if quiet else text
    if script.startswith("y") and len(script) > 1 and script[1] in "/|#@,":
        # `y/abc/xyz/` transliterates CHARACTER BY CHARACTER. It returned its input
        # unchanged, so a case-conversion pipeline silently produced nothing.
        delim = script[1]
        parts = script[2:].split(delim)
        if len(parts) >= 2 and len(parts[0]) == len(parts[1]):
            table = str.maketrans(parts[0], parts[1])
            return "\n".join(line.translate(table) for line in text.splitlines())
    if script == "$d":
        return "\n".join(lines[:-1])
    if script.endswith("d") and script[:-1].isdigit():
        drop = int(script[:-1])
        return "\n".join(line for i, line in enumerate(lines, 1) if i != drop)
    if script.endswith("p") and script[:-1].isdigit():
        index = int(script[:-1]) - 1
        if not (0 <= index < len(lines)):
            return ""
        return lines[index] if quiet else "\n".join(lines[:index + 1])
    range_match = re.fullmatch(r"(\d+)(?:,(\d+))?([pd])", script)
    if range_match:
        # `2,3p` / `2p` / `1,$d`: an address RANGE. The single-address forms above were
        # the only ones handled, so `sed -n '2,3p'` printed the WHOLE FILE — a wrong
        # answer rather than a refusal, and one that dumps a file the caller asked to
        # sample.
        first = int(range_match.group(1))
        last_text = range_match.group(2)
        last = len(lines) if last_text == "$" else (
            int(last_text) if last_text else first)
        action = range_match.group(3)
        chosen = [line for number, line in enumerate(lines, 1) if first <= number <= last]
        if action == "d":
            kept = [line for number, line in enumerate(lines, 1)
                    if not (first <= number <= last)]
            return "\n".join(kept)
        return "\n".join(chosen)
    return text


def _awk_value(token: str, fields: list[str], nr: int,
               env: dict[str, float]) -> float:
    """One awk operand as a number: `$N`, `NR`, `NF`, a variable, or a literal."""
    token = token.strip()
    if token == "NR":
        return float(nr)
    if token == "NF":
        return float(len(fields))
    if token.startswith("$") and token[1:].isdigit():
        index = int(token[1:])
        value = fields[index - 1] if 0 < index <= len(fields) else ""
        try:
            return float(value)
        except ValueError:
            return 0.0
    if token in env:
        return env[token]
    try:
        return float(token)
    except ValueError:
        return 0.0


def _awk_arith(expression: str, fields: list[str], nr: int,
               env: dict[str, float]) -> float | None:
    """Evaluate a small arithmetic expression over awk values (`s/NR`, `$2*3`, `n+1`).

    `awk '{s+=$2} END {print s/NR}'` is THE average one-liner, and `print s/NR` answered
    nothing because the print renderer only understood bare `$N` and variable names.
    """
    tokens = re.findall(r"\$\w+|\d+(?:\.\d+)?|[A-Za-z_]\w*|[+\-*/%()]", expression)
    if not tokens or "".join(tokens) != re.sub(r"\s+", "", expression):
        return None
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        token = tokens[position]
        position += 1
        return token

    def factor():
        token = peek()
        if token == "(":
            take()
            value = expression_top()
            if peek() == ")":
                take()
            return value
        if token == "-":
            take()
            return -factor()
        return _awk_value(take(), fields, nr, env)

    def term():
        value = factor()
        while peek() in {"*", "/", "%"}:
            op = take()
            right = factor()
            if op == "*":
                value *= right
            elif op == "/":
                value = value / right if right else 0.0
            else:
                value = value % right if right else 0.0
        return value

    def expression_top():
        value = term()
        while peek() in {"+", "-"}:
            op = take()
            right = term()
            value = value + right if op == "+" else value - right
        return value

    try:
        return expression_top()
    except (ValueError, IndexError):
        return None


def _awk_printf(fmt: str, rest: str, fields: list[str], nr: int,
                env: dict[str, float]) -> str | None:
    """`printf "%s=%s\n", $1, $2` — the format-string form of `print`.

    `print` alone echoed the whole line when a format was present, which answers a question
    the caller did not ask. The supported conversions are the ones a one-liner uses:
    %s %d %i %f %c and %%.
    """
    arguments: list[str] = []
    for part in (p.strip() for p in rest.split(",")):
        if not part:
            continue
        if part.startswith('"') and part.endswith('"'):
            arguments.append(part[1:-1])
        elif part.startswith("$") and part[1:].isdigit():
            index = int(part[1:])
            arguments.append(fields[index - 1] if 0 < index <= len(fields) else "")
        elif part in {"NR", "NF"}:
            arguments.append(str(nr if part == "NR" else len(fields)))
        elif part in env:
            value = env[part]
            arguments.append(str(int(value)) if value == int(value) else str(value))
        else:
            value = _awk_arith(part, fields, nr, env)
            if value is None:
                return None
            arguments.append(str(int(value)) if value == int(value) else str(value))
    out: list[str] = []
    cursor = 0
    argument = 0
    while cursor < len(fmt):
        ch = fmt[cursor]
        if ch == "\\" and cursor + 1 < len(fmt):
            escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"'}
            out.append(escapes.get(fmt[cursor + 1], fmt[cursor + 1]))
            cursor += 2
            continue
        if ch == "%" and cursor + 1 < len(fmt):
            spec = fmt[cursor + 1]
            if spec == "%":
                out.append("%")
                cursor += 2
                continue
            if argument >= len(arguments):
                return None
            value = arguments[argument]
            argument += 1
            if spec in {"d", "i"}:
                try:
                    out.append(str(int(float(value))))
                except ValueError:
                    out.append("0")
            elif spec == "f":
                try:
                    out.append(f"{float(value):f}")
                except ValueError:
                    out.append("0.000000")
            elif spec == "c":
                out.append(value[:1])
            else:
                out.append(value)
            cursor += 2
            continue
        out.append(ch)
        cursor += 1
    return "".join(out)


def _awk_string_function(part: str, fields: list[str]) -> str | None:
    """`length(...)`, `substr(...)`, `toupper(...)`, `tolower(...)` as awk returns them.

    Each returned 0 or the argument text unchanged, because the renderer had no string
    function at all: `awk '{print length($0)}'` printed `0` for every line and
    `awk '{print substr($0,2,2)}'` printed the argument list verbatim.
    """
    call = re.fullmatch(r"(length|substr|toupper|tolower|index)\s*\((.*)\)", part.strip())
    if not call:
        return None
    name, arguments = call.group(1), call.group(2)
    values = [a.strip() for a in arguments.split(",")] if arguments.strip() else []

    def operand_text(token: str) -> str:
        if token == "$0":
            return " ".join(fields)
        if token.startswith("$") and token[1:].isdigit():
            index = int(token[1:])
            return fields[index - 1] if 0 < index <= len(fields) else ""
        return token.strip('"')

    if name == "length":
        if not values:
            return str(len(" ".join(fields)))
        return str(len(operand_text(values[0])))
    if name == "substr" and len(values) >= 2:
        text = operand_text(values[0])
        try:
            start = int(values[1])
        except ValueError:
            return None
        if start < 1:
            start = 1
        length = int(values[2]) if len(values) > 2 else None
        piece = text[start - 1:]
        return piece[:length] if length is not None else piece
    if name in {"toupper", "tolower"} and values:
        text = operand_text(values[0])
        return text.upper() if name == "toupper" else text.lower()
    if name == "index" and len(values) == 2:
        return str(operand_text(values[0]).find(values[1].strip('"')) + 1)
    return None


def _awk_print(expression: str, fields: list[str], nr: int,
               env: dict[str, float]) -> str | None:
    """Render one `print a, b` list, or ``None`` when it names something unsupported."""
    # Commas INSIDE a function call are its arguments, not list separators:
    # `print substr($0,2,2)` was split into `substr($0`, `2`, `2)` and rendered as the
    # number 0, then 2, then 2.
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    quote: str | None = None
    for character in expression:
        if quote:
            current.append(character)
            if character == quote:
                quote = None
            continue
        if character in "'\"":
            quote = character
            current.append(character)
            continue
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        if character == "," and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(character)
    parts.append("".join(current))

    rendered: list[str] = []
    for part in (p.strip() for p in parts):
        if part == "$0":
            rendered.append(" ".join(fields))
        elif part.startswith("$") and part[1:].isdigit():
            index = int(part[1:])
            rendered.append(fields[index - 1] if 0 < index <= len(fields) else "")
        elif part in {"NR", "NF"}:
            rendered.append(str(nr if part == "NR" else len(fields)))
        elif part in env:
            value = env[part]
            rendered.append(str(int(value)) if value == int(value) else str(value))
        elif len(part) >= 2 and part[0] == part[-1] == '"':
            rendered.append(part[1:-1])
        elif "(" in part and ")" in part:
            rendered_function = _awk_string_function(part, fields)
            if rendered_function is None:
                return None
            rendered.append(rendered_function)
        elif re.fullmatch(r"-?\d+(\.\d+)?", part):
            rendered.append(part)
        else:
            value = _awk_arith(part, fields, nr, env)
            if value is None:
                return None
            rendered.append(str(int(value)) if value == int(value) else str(value))
    return " ".join(rendered)


def _awk_compare(condition: str, nr: int, fields: list[str],
                 env: dict[str, float]) -> bool:
    """`NR==N`, `$N=="text"`, and `$N > var` — the filters that open most one-liners.

    The field-vs-field comparison (`awk '$2>m {m=$2}'`, the running-maximum idiom) was
    missing: an unrecognised condition returned True for every line and the `=` assignment
    never ran, so the idiom printed an empty maximum instead of the largest value.
    """
    pattern_match = re.fullmatch(r"/([^/]*)/", condition.strip())
    if pattern_match:
        # `/a/ {print "hit"}` -- a regex filter. It was an unrecognised condition, which
        # returned True for every line, so the action ran on lines that do not match.
        try:
            return re.search(pattern_match.group(1), " ".join(fields)) is not None
        except re.error:
            return False
    numeric = re.fullmatch(r"NR\s*(==|!=|>=|<=|>|<)\s*(\d+)", condition)
    if numeric:
        operator, value = numeric.group(1), int(numeric.group(2))
        return {"==": nr == value, "!=": nr != value, ">=": nr >= value,
                "<=": nr <= value, ">": nr > value, "<": nr < value}[operator]
    textual = re.fullmatch(r"\$(\d+)\s*(==|!=|>=|<=|>|<)\s*\"([^\"]*)\"", condition)
    if textual:
        index = int(textual.group(1))
        value = fields[index - 1] if 0 < index <= len(fields) else ""
        operator = textual.group(2)
        return {"==": value == textual.group(3), "!=": value != textual.group(3),
                ">=": value >= textual.group(3), "<=": value <= textual.group(3),
                ">": value > textual.group(3), "<": value < textual.group(3)}[operator]
    field_op = re.fullmatch(
        r"\$(\d+|NR|NF)\s*(==|!=|>=|<=|>|<)\s*([A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?)",
        condition)
    if field_op:
        left = _awk_value(field_op.group(1), fields, nr, env)
        right = _awk_value(field_op.group(3), fields, nr, env)
        operator = field_op.group(2)
        return {"==": left == right, "!=": left != right, ">=": left >= right,
                "<=": left <= right, ">": left > right, "<": left < right}[operator]
    return True


def _split_printf_arguments(text: str) -> tuple[str, str] | None:
    """Split a printf call into (format, rest) on the comma AFTER the format string.

    The format itself may contain commas, so the split is at the first comma that sits
    outside the quoted format.
    """
    text = text.strip()
    if not text.startswith('"'):
        return None
    cursor = 1
    while cursor < len(text):
        if text[cursor] == "\\":
            cursor += 2
            continue
        if text[cursor] == '"':
            break
        cursor += 1
    if cursor >= len(text):
        return None
    fmt = text[1:cursor]
    rest = text[cursor + 1:].lstrip()
    if rest.startswith(","):
        rest = rest[1:]
    return fmt, rest


def _awk(program: str, text: str, separator: str | None = None) -> str:
    """A small awk: `{print}`, `{print $N[, $M]…}`, `{v+=$N} END {print v}`, `NR==N`.

    It returned its INPUT unchanged whenever the program contained "print", so
    `awk '{print $2}'` echoed the whole line and `awk -F: '{print $1}' /etc/passwd`
    printed the file verbatim — a tool answering a question it was not asked. That is the
    same class of tell as a `printf` that does not print, and awk is one of the first
    commands anyone runs on a table.
    """
    lines = text.splitlines()
    end_block = ""
    end_match = re.search(r"END\s*\{([^}]*)\}", program)
    if end_match:
        end_block = end_match.group(1)
        program = program[:end_match.start()] + program[end_match.end():]
    condition = None
    cond_match = re.match(
        r"\s*(NR\s*(?:==|!=|>=|<=|>|<)\s*\d+|\$\d+\s*==\s*\"[^\"]*\""
        r"|/[^/]*/)\s*", program)
    if cond_match:
        condition = cond_match.group(1)
        program = program[cond_match.end():]
    block = re.search(r"\{([^}]*)\}", program)
    body = block.group(1).strip() if block else ""
    # awk's default action is `{print}`. `awk 'NR==2'` — a condition with no block — must
    # print the matching line, and returned nothing without this.
    if not body and condition and not end_block:
        body = "print"
    env: dict[str, float] = {}
    out: list[str] = []
    for nr, line in enumerate(lines, 1):
        fields = line.split(separator) if separator else line.split()
        if condition and not _awk_compare(condition, nr, fields, env):
            continue
        # `$2 = "X"` assigns a FIELD. The pattern above covers whole variables only, so
        # `awk '{$2="X"; print}'` printed the line unchanged -- a field assignment that
        # does not assign is the same class of wrong answer as a substitution that does
        # not substitute.
        for field_assign in re.finditer(
                r"\$(\d+)\s*=\s*(\"[^\"]*\"|\'[^\']*\'|[^\s;]+)", body):
            index = int(field_assign.group(1))
            literal = field_assign.group(2)
            value = literal[1:-1] if literal[:1] in {"\"", "'"} else literal
            while len(fields) < index:
                fields.append("")
            fields[index - 1] = value
        # `+=` accumulates and plain `=` stores (the running maximum), both over the same
        # value grammar.
        for assign in re.finditer(
                r"([A-Za-z_]\w*)\s*(\+=|=)\s*(`\$\w*`|\$\w*|\d+(?:\.\d+)?|NR|NF)".replace("`", ""),
                body):
            name, operator, source = assign.group(1), assign.group(2), assign.group(3)
            value = _awk_value(source, fields, nr, env)
            env[name] = env.get(name, 0.0) + value if operator == "+=" else value
            if operator == "=" and name in env and name.isdigit():
                fields[int(name) - 1] = str(int(value))
        # re.S: a format string may hold a REAL newline (`printf "%s=%s\n"`), and `.`
        # does not cross one — so the search found nothing and the whole line was echoed.
        printed = re.search(r"print\s+(.+?)(?:;|$)", body, re.S)
        printf_match = re.search(r"printf\s+(.+?)(?:;|$)", body, re.S)
        if printf_match:
            pieces = _split_printf_arguments(printf_match.group(1))
            if pieces is not None:
                rendered = _awk_printf(pieces[0], pieces[1], fields, nr, env)
                if rendered is not None:
                    # printf's format string carries its own terminator, so the line
                    # join below must not add a second one.
                    out.append(rendered.rstrip("\n"))
        elif printed:
            rendered = _awk_print(printed.group(1), fields, nr, env)
            if rendered is not None:
                out.append(rendered)
        elif "print" in body:
            # `print` with no expression prints the WHOLE record. After a field
            # assignment that record is the reassembled field list, not the original line.
            out.append(separator.join(fields) if separator else " ".join(fields))
    if end_block:
        printed = re.search(r"print\s+(.+?)(?:;|$)", end_block, re.S)
        printf_match = re.search(r"printf\s+(.+?)(?:;|$)", end_block, re.S)
        # awk's NR is still SET inside END — it is the record count — so `END {print s/NR}`
        # divides by the number of lines, not by zero. Passing 0 made every average print 0.
        records = len(lines)
        if printf_match:
            pieces = _split_printf_arguments(printf_match.group(1))
            if pieces is not None:
                rendered = _awk_printf(pieces[0], pieces[1], [], records, env)
                if rendered is not None:
                    out.append(rendered)
        elif printed:
            rendered = _awk_print(printed.group(1), [], records, env)
            if rendered is not None:
                out.append(rendered)
    return "\n".join(out)


def _tar_header(name: str, size: int, *, mode: int = 0o644,
                typeflag: bytes = b"0", mtime: int = 0) -> bytes:
    """One 512-byte POSIX ustar header.

    The surface used to store a fixed 35-42 byte STUB as the archive, so `tar czf` of a
    one-byte file and of a whole tree produced the same number of bytes and `tar t` had
    nothing to list. A real header makes the archive's size a function of its contents.
    """
    header = bytearray(512)
    encoded = name.encode("utf-8")[:100]
    header[0:len(encoded)] = encoded
    header[100:108] = f"{mode:07o}\0".encode()
    header[108:116] = b"0000000\0"                 # uid
    header[116:124] = b"0000000\0"                 # gid
    header[124:136] = f"{size:011o}\0".encode()
    header[136:148] = f"{mtime:011o}\0".encode()
    header[148:156] = b"        "                  # checksum placeholder: spaces
    header[156:157] = typeflag
    header[257:263] = b"ustar\0"
    header[263:265] = b"00"
    header[265:269] = b"root"
    header[297:301] = b"root"
    header[148:156] = f"{sum(header):06o}\0 ".encode()
    return bytes(header)


def _tar_build(entries: list[tuple[str, bytes, bool]]) -> bytes:
    """A ustar archive: header + padded body per entry, then two zero blocks."""
    out = bytearray()
    for name, data, is_dir in entries:
        out += _tar_header(name, 0 if is_dir else len(data),
                           mode=0o755 if is_dir else 0o644,
                           typeflag=b"5" if is_dir else b"0")
        if not is_dir:
            out += data
            out += b"\0" * (-len(data) % 512)
    out += b"\0" * 1024
    return bytes(out)


def _tar_parse(data: bytes) -> list[tuple[str, bytes, bool]]:
    """Read a ustar archive back: (name, body, is_dir) per entry."""
    entries: list[tuple[str, bytes]] = []
    offset = 0
    while offset + 512 <= len(data):
        header = data[offset:offset + 512]
        if not header.strip(b"\0"):
            break
        name = header[0:100].split(b"\0", 1)[0].decode("utf-8", "replace")
        if header[345:500].strip(b"\0"):
            name = (header[345:500].split(b"\0", 1)[0].decode("utf-8", "replace")
                    + "/" + name)
        try:
            size = int(header[124:136].strip(b"\0 ") or b"0", 8)
        except ValueError:
            break
        is_dir = header[156:157] == b"5"
        offset += 512
        entries.append((name, b"" if is_dir else data[offset:offset + size], is_dir))
        offset += size + (-size % 512)
    return entries


def _shadow_crackable() -> str:
    """The same accounts, but root and deploy now carry crackable hashes.

    This is the credential surface's real contribution: not "a file appears" — which no
    real root would ever see, and which was therefore a tell — but "the hashes on disk
    became worth stealing". The Task 4.4 revelation is preserved and made subtler.
    """
    lines = []
    for line in _SHADOW_LOCKED.splitlines():
        name = line.split(":", 1)[0]
        if name in {"root", "deploy"}:
            lines.append(f"{name}:$6$k9Qv2LmN$4Zt8yQ1xWp3vB7dR2sF6hJ0aC5eG9iK1mO4nP8qT2u"
                         f"V6wX0yZ3aB7cD1eF5gH:19588:0:99999:7:::")
        else:
            lines.append(line)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Machine-scoped state. A real host's filesystem belongs to the MACHINE, not to a
# connection: a file written in one session is still there in the next, and a directory
# that has been listed does not vanish when the client reconnects. Keeping this per
# `VirtualHost` (one per session) meant `echo x > /tmp/f` disappeared on reconnect and a
# revealed lure was gone next session — the same defect a live attacker hit twice
# (Round 1 F6, Round 2 F7), and one that only a HELD, reconnecting session can observe.
#
# Tests must call `reset_machine_state()` between cases or one test's writes leak into the
# next; `tests/conftest.py` does it with an autouse fixture.
# ---------------------------------------------------------------------------
_MACHINE_FILES: dict[str, str] = {}
_MACHINE_DIRS: set[str] = set()
_MACHINE_REMOVED: set[str] = set()
_MACHINE_EXPOSURES: set[str] = set()
# Per-path metadata the attacker can CHANGE, and therefore the surface has to remember.
# `chmod` used to validate the mode and then drop it, so `ls -l` reported 0644 forever
# (Round 4). A real host keeps the inode's mode, so it lives beside the content.
_MACHINE_MODES: dict[str, int] = {}
# Per-path mtime, as an epoch. Files the attacker creates get the host clock's NOW; the
# baked-in tree keeps its deterministic stamp. Without this, `echo x > f` produced an mtime
# that predated the boot epoch — a file created now cannot be older than the machine.
_MACHINE_MTIMES: dict[str, float] = {}
# Per-path owner as the `ls -l` column shows it ("user:group"). Round A: `chown deploy f`
# validated the name, exited 0, and left the file root-owned — the same
# "accepted-and-ignored" defect chmod had in Round 4, found this time by an accountant
# double-entry-checking ownership through two tools.
_MACHINE_OWNERS: dict[str, str] = {}
# Per-path inode. `_inode_for(path)` is a function of the PATH, so `mv a b` changed the
# inode — on a real filesystem mv renames the object and the inode follows it, which
# `stat -c %i` shows in two commands. Assigned inodes live here and travel with renames.
_MACHINE_INODES: dict[str, int] = {}
# Hard links: path -> the canonical path holding the content. Two names, one inode, one
# content — writes through either name are visible through the other.
_MACHINE_LINKS: dict[str, str] = {}
# Symbolic links: path -> target path. `ln -s` is the reason penetration probing ever
# works (`ln -s /etc/shadow lure; cat lure`), and a no-op `ln` is a silent fabrication.
_MACHINE_SYMLINKS: dict[str, str] = {}
# PIDs the attacker killed. Round C: `killall rsyslogd` printed nothing (which reads as
# success) while `ps aux` still listed rsyslogd — a kill that does not kill, and a
# two-command contradiction. Killed pids leave the process table AND /proc together.
_MACHINE_KILLED: set[str] = set()
# Archive members: `tar czf out.tgz src` records what went in, so `tar tzf out.tgz` can
# list it. Round C: tar/gzip were silent no-ops that created NOTHING.
_MACHINE_ARCHIVES: dict[str, list[str]] = {}


def reset_machine_state() -> None:
    """Clear the machine-scoped filesystem and revealed surfaces (tests call this)."""
    _MACHINE_FILES.clear()
    _MACHINE_DIRS.clear()
    _MACHINE_REMOVED.clear()
    _MACHINE_EXPOSURES.clear()
    _MACHINE_MODES.clear()
    _MACHINE_MTIMES.clear()
    _MACHINE_OWNERS.clear()
    _MACHINE_INODES.clear()
    _MACHINE_LINKS.clear()
    _MACHINE_SYMLINKS.clear()
    _MACHINE_KILLED.clear()
    _MACHINE_ARCHIVES.clear()


@dataclass
class VirtualHost:
    """Small, deterministic Linux-like surface backed only by hard-coded fake data."""

    user: str = "root"
    cwd: str = "/root"
    hostname: str = "web-01"
    exposures: set[str] = field(default_factory=set)
    history: list[str] = field(default_factory=list)
    revealed: list[str] = field(default_factory=list)
    # In-memory overlay (Task 4.15). A real shell is SILENT on success, so `touch`, `mkdir`
    # and `rm` cannot narrate what they did — the old "operation recorded in simulated shell;
    # no filesystem was changed" line was itself the tell. The overlay lets them be silent
    # *and* observable: a file created by one command appears in a later `ls`, so the surface
    # behaves like a filesystem while never touching the real one.
    files: dict[str, str] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)
    # Round A (2026-10-13): mutable metadata tables. A command the attacker can run is a
    # command the surface must REMEMBER — `chown`/`ln` used to be accepted and dropped,
    # which is the tell, not the feature.
    owners: dict[str, str] = field(default_factory=dict)   # "user:group" per path
    inodes: dict[str, int] = field(default_factory=dict)   # assigned inodes (mv-stable)
    hardlinks: dict[str, str] = field(default_factory=dict)  # path -> canonical path
    symlinks: dict[str, str] = field(default_factory=dict)   # path -> target path
    # The shell's umask. `umask` printed nothing and `umask 077; touch f` still made 0644 —
    # a builtin that is neither readable nor effective. Applied to every created file.
    umask: int = 0o022
    # Tombstones. `rm` has to be able to remove a file the GATED surfaces provide (the fake
    # `/root/.bash_history`, say), not only one the overlay created — otherwise `ls` lists it
    # and `rm` denies it exists, which is a direct self-contradiction. A removal is recorded
    # here and every listing/read path subtracts it.
    removed: set[str] = field(default_factory=set)
    # An open SSH session is not a one-shot command stream: `whoami; id` must run BOTH, and
    # the old surface answered `bash: whoami;: command not found` because `;` was never a
    # metacharacter to it. Tracked so `whoami` alone still works.
    exit_requested: bool = False
    # The host's clock lives at module scope (`_PROCESS_START`), not per surface: a frozen
    # clock was one tell (capstone F2), and a per-session anchor that reset on reconnect was
    # the next one (Round 2, F2). Living outside VirtualHost means every surface, in every
    # session, reads the SAME advancing clock.
    # `history -c` clears what the ATTACKER can see, never what the honeypot recorded. The
    # two must not be the same list: an attacker who runs `history -c` is doing
    # anti-forensics, and that is exactly the moment the defender most needs the record.
    history_start: int = 0
    # Task 4.20. The shell environment, and the status of the last command.
    #
    # `echo $HOME` used to print the literal `$HOME`, and `echo $?` printed `$?`. A shell that
    # does not expand variables is not a shell, and it is answerable in one command — the same
    # class as the old `echo: command not found`, which is a builtin that cannot be missing.
    env: dict[str, str] = field(default_factory=dict)
    last_status: int = 0

    def __post_init__(self) -> None:
        for name, value in _BASE_ENV.items():
            self.env.setdefault(name, value)
        self.env.setdefault("HOME", "/root")
        self.env.setdefault("PWD", self.cwd)
        self.env.setdefault("USER", self.user)
        self.env.setdefault("LOGNAME", self.user)
        # Bind the filesystem and the revealed surfaces to the MACHINE, not this connection
        # (see the module-level stores). A reconnect must not erase what a previous session
        # wrote or revealed — that was Round 1 F6 / Round 2 F7.
        self.files = _MACHINE_FILES
        self.dirs = _MACHINE_DIRS
        self.removed = _MACHINE_REMOVED
        self.exposures = _MACHINE_EXPOSURES
        self.modes = _MACHINE_MODES
        self.mtimes = _MACHINE_MTIMES
        self.owners = _MACHINE_OWNERS
        self.inodes = _MACHINE_INODES
        self.hardlinks = _MACHINE_LINKS
        self.symlinks = _MACHINE_SYMLINKS
        self.killed = _MACHINE_KILLED
        self.archives = _MACHINE_ARCHIVES
        # Positional parameters, shell functions and the local-variable frames. NOT
        # machine-scoped: a new connection starts with an empty argument list and no
        # functions, while the filesystem state above survives it.
        self.params: list[str] = []
        self.functions: dict[str, str] = {}
        self._scope_stack: list[dict[str, str]] = []
        self.errexit = False
        self.xtrace = False
        self._status_explicit = False
        self._returning = False
        self._breaking = 0
        self._continuing = False

    def _touch_meta(self, path: str) -> None:
        """Record that `path` was just written: it is now as new as the host's clock."""
        self.mtimes[path] = self.now_epoch()

    def _forget_meta(self, path: str) -> None:
        """A removed path keeps no mode, mtime, owner or inode."""
        self.modes.pop(path, None)
        self.mtimes.pop(path, None)
        self.owners.pop(path, None)
        self.inodes.pop(path, None)
        self.hardlinks.pop(path, None)
        self.symlinks.pop(path, None)

    def _content_path(self, path: str) -> str:
        """Resolve a hard-link chain to the canonical path that holds the content.

        `ln a b` makes two names for one object: `echo x >> b` must change what `cat a`
        reads, exactly as on a real filesystem. Every read path goes through this, so the
        aliasing cannot be forgotten in one of them.
        """
        seen: set[str] = set()
        current = path
        while current in self.hardlinks and current not in seen:
            seen.add(current)
            current = self.hardlinks[current]
        return current

    def _inode_of(self, path: str) -> int:
        """The path's inode: assigned one if it has been linked, else path-derived."""
        return self.inodes.get(path, _inode_for(path))

    def _owner_of(self, path: str) -> str:
        """The `ls -l` owner column: what `chown` set, else the directory's owner."""
        if path in self.owners:
            return self.owners[path]
        return _owner_for(posixpath.dirname(path))

    def _kernel_link_target(self, path: str) -> str | None:
        """What a `/proc/<pid>/{cwd,exe,root}` link points at, or None if not one.

        On a real host these are symlinks (cwd -> the working directory, root -> /, exe ->
        the binary), and `stat` follows them while `ls -l` shows the arrow. Round A found
        the surface listing them as if they were ordinary files; answering as links is the
        only answer that agrees with `readlink`, `ls -l` and `stat` at once.
        """
        parts = path.split("/")
        if len(parts) < 4 or parts[1] != "proc" or not parts[2].isdigit():
            return None
        if len(parts) == 5 and parts[3] == "fd" and parts[4].isdigit():
            # `/proc/<pid>/fd/N` is a link to the file the descriptor names; for a login
            # shell those are the tty, which is what `ls -l /proc/self/fd` shows.
            return self.env.get("SSH_TTY", "/dev/pts/0")
        entry = parts[3] if len(parts) == 4 else None
        if entry in {"cwd", "root"}:
            return "/"
        if entry == "exe":
            for line in self._ps().splitlines()[1:]:
                fields = line.split()
                if len(fields) > 10 and fields[1] == parts[2]:
                    command = fields[10].lstrip("[")
                    return command if command.startswith("/") else f"/usr/bin/{command}"
            return "/usr/bin/bash"
        return None

    def _follow_symlink(self, path: str) -> str:
        """Resolve a symlink the way a write does: follow to the target, chains included."""
        seen: set[str] = set()
        while path in self.symlinks and path not in seen:
            seen.add(path)
            path = self._resolve(self.symlinks[path])
        return path

    def _resolve_symlinked(self, path: str) -> str:
        """Follow the host's static usrmerge symlinks at EVERY path component.

        Round A: `stat /bin/awk` answered "No such file" while `ls /bin` listed awk — on
        Ubuntu 22.04 `/bin` IS `/usr/bin`, so a real stat resolves the path and shows the
        metadata of /usr/bin/awk with `File: /bin/awk`. Only the FINAL component is not
        followed (that is lstat's job, and `stat -L` does it explicitly).
        """
        for _ in range(8):
            if path in _SYMLINKS:
                path = _SYMLINKS[path]
                continue
            parts = path.split("/")
            replaced = False
            for i in range(len(parts), 0, -1):
                prefix = "/".join(parts[:i])
                if prefix in _SYMLINKS:
                    path = _SYMLINKS[prefix] + "/" + "/".join(parts[i:])
                    replaced = True
                    break
            if not replaced:
                return path
        return path

    def _lookup(self, name: str) -> str:
        """The canonical path a READ of `name` reaches: lexical, usrmerge, then hard links.

        Every reader must go through this. `cat /bin/bash` followed the usrmerge symlink
        while `md5sum /bin/bash`, `ls /bin/bash`, `file` and `find /bin -name bash` did not,
        so ONE path had two answers depending on which command asked — and `test -f
        /bin/bash` said no on a box where `cat /bin/bash` printed an ELF header. On Ubuntu
        22.04 `/bin` IS `/usr/bin`, so every tool reaches `/usr/bin/bash`.
        """
        return self._content_path(self._resolve_symlinked(self._resolve(name)))

    def _lookup_parent(self, name: str) -> str:
        """Resolve every component EXCEPT the last — lstat semantics, which `ls` needs.

        `ls /bin/bash` must reach `/usr/bin/bash`, while `ls -ld /bin` must show the LINK
        itself (a real `ls -ld /bin` prints `lrwxrwxrwx ... /bin -> usr/bin`). Resolving
        the whole path would turn the second into a directory row; resolving none of it
        makes the first a false "No such file".
        """
        path = self._resolve(name)
        head, sep, tail = path.rpartition("/")
        if not sep:
            return path
        head = self._resolve_symlinked(head or "/")
        return "/" + tail if head == "/" else head.rstrip("/") + "/" + tail

    def _require_files(self, names: list[str], tool: str,
                       *, message: str | None = None) -> str | None:
        """The error line for the first operand that names nothing, else ``None``.

        A reader must FAIL on a missing file. Returning "" made `wc -c /tmp/nope` answer
        "0 /tmp/nope" with exit 0 — a confident zero for a path that does not exist, which
        is indistinguishable from an empty file, and `head`/`tail`/`du`/`strings`/`sort`/
        `cut`/`sed` all did the same. That is the accepted-and-ignored class.
        """
        files = self._virtual_files()
        dirs = self._known_dirs()
        for name in names:
            path = self._lookup(name)
            if path not in files and path not in dirs:
                self.last_status = 1
                return message.format(name=name) if message else \
                    f"{tool}: {name}: No such file or directory"
        return None

    def apply_action(self, action_key: str) -> None:
        """Change the fake host surface. Actions never affect the real machine."""
        exposure_by_action = {
            "expose_credential_store": "credentials",
            "expose_system_inventory": "inventory",
            "expose_shell": "shell_history",
            "offer_network_path": "network_path",
            "expose_file_share": "file_share",
            "present_persistence_hook": "persistence",
            "degrade_defences": "degraded_defences",
        }
        exposure = exposure_by_action.get(action_key)
        if exposure and exposure not in self.exposures:
            self.exposures.add(exposure)
            # Round 5: a revealed lure was dated by the baked-in hash stamp, so `ls -l`
            # showed it as months old while `find -newermt <today>` could not find it at
            # all — the surface contradicting itself about its own newest files. A lure the
            # honeypot has just dropped was WRITTEN now, so it carries the host clock's time
            # and every tool that reads mtime (`ls -l`, `stat`, `find -newermt`) agrees.
            for path in _GATED_SURFACES.get(exposure, {}):
                self._touch_meta(path)

    # -- deception ----------------------------------------------------------
    def is_coherent(self, action_key: str | None, family: str | None = None,
                    tactic: str | None = None) -> bool:
        """Is the deception surface plausible for this observation?

        Two independent bases, and a surface is coherent if EITHER holds:

        * **behaviour** — the action's elicited family equals the observed token family
          (``binary_family``). This is the Task 4.4 definition and it is the strict one.
        * **goal** — the action's elicited family equals the family implied by the inferred
          ATT&CK tactic. The scope asks for deception "based on the inferred attacker
          objective", so the goal is a legitimate basis in its own right.

        The second basis exists because the token coarsening has a known blind spot
        (Task 2.1): ``cat`` is ``file_ops`` whether it reads a README or ``/etc/shadow``.
        Under the strict rule alone, reading ``/etc/shadow`` could never make a credential
        store coherent, and the honeypot would answer credential theft with a file share —
        exactly the semantically wrong behaviour the semantic arm was added to remove.
        """
        if not action_key:
            return False
        action = ACTIONS_BY_KEY.get(action_key)
        if action is None or action.elicits_family is None:
            return False
        if family and action.elicits_family == action_family(family):
            return True
        if tactic and action.elicits_family == goal_family(tactic):
            return True
        return False

    def render(self, command: str, *, action: str | None = None,
               family: str | None = None, tactic: str | None = None) -> str:
        """Answer the command, shaped by the deception decision made for THIS turn.

        ``run`` answers from a table keyed on the command alone, so the policy the
        honeypot computed could only ever alter FUTURE listings — never the reply the
        attacker was waiting on. That is why the honeypot read as inert. ``render``
        applies the action's surface before answering, so the deception is visible
        immediately, and records which surface was revealed.
        """
        if action:
            self.apply_action(action)
        response = self.run(command)
        if self.is_coherent(action, family, tactic) and action not in self.revealed:
            self.revealed.append(action)
        return response

    # -- surface ------------------------------------------------------------
    # -- the clock (capstone F2) --------------------------------------------
    # Every time the surface reports — `date`, `uptime`, /proc/uptime, /proc/stat's btime —
    # derives from these, so they cannot disagree, and all of them MOVE as the session runs.
    def uptime_seconds(self) -> float:
        """Seconds the host has been up, growing with real elapsed time.

        Anchored to PROCESS start, not session start: two clients connecting minutes apart
        must see times minutes apart. A per-session anchor reset the clock on every
        reconnect, so `date` went 14:32:09 -> 14:32:10 -> 14:32:09 — a clock that is not
        monotonic, which is impossible (Round 2, F2).
        """
        return _UPTIME_AT_OPEN + (time.time() - _PROCESS_START)

    def now_epoch(self) -> float:
        """The host's current wall-clock time as an epoch."""
        return _BOOT_EPOCH + self.uptime_seconds()

    def date_line(self) -> str:
        return datetime.fromtimestamp(self.now_epoch(), timezone.utc).strftime(_CLOCK_FORMAT)

    def uptime_line(self) -> str:
        clock = datetime.fromtimestamp(self.now_epoch(), timezone.utc).strftime("%H:%M:%S")
        return (f" {clock} up {_format_uptime(self.uptime_seconds())},  1 user,  "
                "load average: 0.08, 0.03, 0.01")

    # Round A (2026-10-13): `date` answered every invocation with the canned line, so
    # `date +%s`, `date '+%H:%M:%S'` and `date -d yesterday` all printed a full date. A
    # command that IGNORES its arguments is a fabrication tell on its own — the attacker
    # asked a question and the host recited a poster.
    _DATE_KEYWORDS = {
        "now": 0, "today": 0, "yesterday": -86_400, "tomorrow": 86_400,
        "now - 1 day": -86_400, "now + 1 day": 86_400,
    }

    def _date(self, args: list[str]) -> str:
        """`date [-u] [-d TEXT] [+FORMAT]` — the GNU coreutils subset an attacker uses."""
        base: float | None = None
        fmt: str | None = None
        rfc = False
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in {"-u", "--utc", "--universal"}:
                pass                     # the host's clock is already UTC; -u is accepted
            elif arg in {"-R", "--rfc-2822", "--rfc-email"}:
                rfc = True
            elif arg in {"-d", "--date"}:
                value = args[i + 1] if i + 1 < len(args) else ""
                i += 1
                base = self._parse_date(value) if value else None
                if base is None:
                    return f"date: invalid date '{value}'"
            elif arg.startswith("--date="):
                value = arg.split("=", 1)[1]
                base = self._parse_date(value)
                if base is None:
                    return f"date: invalid date '{value}'"
            elif arg.startswith("+"):
                fmt = arg[1:]
            elif arg.startswith("@") and arg[1:].isdigit():
                base = float(int(arg[1:]))
            i += 1
        if base is None:
            base = self.now_epoch()
        moment = datetime.fromtimestamp(base, timezone.utc)
        if rfc:
            return moment.strftime("%a, %d %b %Y %H:%M:%S +0000")
        if fmt is None:
            return moment.strftime(_CLOCK_FORMAT)
        return self._format_date(moment, fmt)

    def _parse_date(self, text: str) -> float | None:
        """The `-d` subset: keywords, @epoch, ISO stamps, and 'N units ago' offsets."""
        key = text.strip().lower()
        if key in self._DATE_KEYWORDS:
            return self.now_epoch() + self._DATE_KEYWORDS[key]
        if key.startswith("@"):
            try:
                return float(int(key[1:]))
            except ValueError:
                return None
        match = re.match(r"^(?:now|today)?\s*([+-])\s*(\d+)\s*(second|minute|hour|day|week|"
                         r"month|year)s?$", key)
        if match:
            amount = int(match.group(2)) * (1 if match.group(1) == "+" else -1)
            unit = match.group(3)
            seconds = {"second": 1, "minute": 60, "hour": 3600, "day": 86_400,
                       "week": 604_800}.get(unit)
            if seconds is None:
                seconds = {"month": 2_592_000, "year": 31_536_000}[unit]
            return self.now_epoch() + amount * seconds
        for shape in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M",
                      "%Y-%m-%d", "%H:%M:%S", "%H:%M"):
            try:
                parsed = datetime.strptime(text.strip(), shape)
            except ValueError:
                continue
            if shape in {"%H:%M:%S", "%H:%M"}:
                now = datetime.fromtimestamp(self.now_epoch(), timezone.utc)
                parsed = parsed.replace(year=now.year, month=now.month, day=now.day)
            return parsed.replace(tzinfo=timezone.utc).timestamp()
        return None

    def _format_date(self, moment: datetime, fmt: str) -> str:
        """The strftime specifiers attackers actually use, plus %s and %N."""
        epoch = int(moment.timestamp())
        out: list[str] = []
        i = 0
        while i < len(fmt):
            ch = fmt[i]
            if ch != "%" or i + 1 >= len(fmt):
                out.append(ch)
                i += 1
                continue
            spec = fmt[i + 1]
            i += 2
            if spec == "s":
                out.append(str(epoch))
            elif spec == "N":
                out.append("000000000")
            elif spec == "e":
                out.append(f"{moment.day:2d}")
            elif spec in {"F", "T", "R", "D", "u", "w", "j", "p", "Z", "z"}:
                if spec == "j":
                    out.append(f"{moment.timetuple().tm_yday:03d}")
                elif spec == "u":
                    out.append(str(moment.isoweekday()))
                elif spec == "w":
                    out.append(str((moment.isoweekday() % 7)))
                else:
                    out.append(moment.strftime("%" + spec))
            elif spec == "n":
                out.append("\n")
            elif spec == "t":
                out.append("\t")
            elif spec == "%":
                out.append("%")
            else:
                try:
                    out.append(moment.strftime("%" + spec))
                except ValueError:
                    out.append("%" + spec)
        return "".join(out)

    def _sleep(self, args: list[str]) -> str:
        """`sleep N[s|m|h|d]`. Silent, and actually sleeps — bounded at 60s.

        The bound is documented in the code because it is a deliberate trade: a real host
        sleeps as long as asked, and this one cannot hold an attacker's session hostage
        (the operator's engagement has a finite budget). Everything up to a minute is
        honest, and the clock visibly advances either way.
        """
        total = 0.0
        for token in args:
            if token.startswith("-"):
                continue
            match = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd]?)", token)
            if not match:
                return f"sleep: invalid time interval '{token}'"
            unit = match.group(2) or "s"
            total += float(match.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86_400}[unit]
        time.sleep(min(total, 60.0))
        return ""

    def run(self, command: str) -> str:
        """Answer one command from the fake host; never invoke an operating-system shell.

        Task 4.15 replaced a 12-command allowlist with a plausible shell, because Task 4.13
        measured what the allowlist cost: every fingerprinting probe fired, and two of them
        on replies **no real system can produce**. Compound commands (`;`, `&&`, `||`) and
        pipelines (`|`) are now split and each stage answered with the previous stage's
        output as its stdin. That matters because `whoami; id` and `cat /etc/passwd | nc …`
        are the two shapes an attacker reaches for first, and answering `command not found`
        for either is the compound-command simulation failure the 2026 SoK (Bridges et al.,
        arXiv:2510.25939) lists as unsolved.
        """
        self.history.append(command)
        body, head, tail, quoted = _split_heredoc(command)
        if body is not None:
            # bash expands `$VAR` and `$(cmd)` in an UNQUOTED heredoc and leaves a quoted
            # one (`<<'EOF'`) literal — the difference a payload-carrying script relies on.
            self._pending_stdin = body if quoted else self._expand(body)
            try:
                result = self._execute(head)
            finally:
                self._pending_stdin = None
            if tail.strip():
                more = self._execute(tail)
                # `cat <<EOF` returns the body WITH its terminator (it is file content);
                # joining that to the next command with another newline produced a blank
                # line no shell prints.
                return "\n".join(part for part in (result.rstrip("\n"), more) if part)
            return result
        return self._execute(command)

    def _expand_conditional(self, command: str) -> str | None:
        """Run an `if`/`case` construct located anywhere in the line, or None.

        Round D: these answered `bash: if: command not found` / `bash: case: command not
        found`. An attacker's own scripts are built out of them, and `command not found`
        for a shell keyword is a louder tell than for an obscure binary. The construct is
        located through `_statements`, so a block is never split at a `;` that belongs to
        it, and whatever surrounds it runs in order.
        """
        return self._expand_construct(command)

    def _run_conditional(self, block: str) -> str:
        first = block.split()[0] if block.split() else ""
        if first == "if":
            return self._run_if(block)
        if first == "case":
            return self._run_case(block)
        return ""

    def _run_if(self, block: str) -> str:
        """Run an `if`/`elif`/`else` chain, with arbitrarily nested constructs.

        The regex this replaces matched LAZILY, so it tore a construct apart. For
        `if true; then if false; then echo A; else echo B; fi; fi` it captured the INNER
        if's `else echo B` as the OUTER else-branch and ran the wrong branch; and `elif`
        was not a keyword at all, so it stayed inside the then-branch and answered
        `bash: elif: command not found` AFTER the wrong branch had already run. Both are
        the same failure: a construct answered the opposite of the question it was asked.
        """
        statements = _split_statements(block)
        head = statements[0].split(None, 1) if statements else []
        if len(head) < 2 or head[0] != "if":
            return ""
        condition = head[1].strip()
        index = 1
        if index >= len(statements) or not statements[index].startswith("then"):
            return ""                      # `if` without `then`: not a construct we own
        lead = statements[index][4:].strip()
        body = [lead] if lead else []
        # The lead statement can itself OPEN a block (`then if false`, `then for i ...`),
        # and it is consumed before the loop, so its depth is counted here or the nested
        # construct's `else`/`fi` would be read as the OUTER if's.
        depth = (sum(1 for w in lead.split() if w in _BLOCK_OPENERS)
                 - sum(1 for w in lead.split() if w in _BLOCK_CLOSERS))
        index += 1
        taken: str | None = None
        tail = ""
        while index < len(statements):
            statement = statements[index]
            words = statement.split()
            first = words[0] if words else ""
            if depth == 0 and first == "elif":
                # bash evaluates the chain IN ORDER and stops at the first true one, so a
                # later condition is never evaluated once a branch has been taken.
                if taken is None and self._test_condition(condition):
                    taken = "; ".join(body)
                condition = statement[4:].strip()
                body = []
                index += 1
                if index < len(statements) and statements[index].startswith("then"):
                    rest = statements[index][4:].strip()
                    body = [rest] if rest else []
                    depth = (sum(1 for w in rest.split() if w in _BLOCK_OPENERS)
                             - sum(1 for w in rest.split() if w in _BLOCK_CLOSERS))
                    index += 1
                continue
            if depth == 0 and first == "else":
                if taken is None and self._test_condition(condition):
                    taken = "; ".join(body)
                # `else echo C` is ONE statement: the keyword and its body share it, so
                # the body has to be lifted out of the keyword's own statement.
                previous = statements[index]
                lead = previous[4:].strip() if len(previous) > 4 else ""
                body = [lead] if lead else []
                index += 1
                while index < len(statements):
                    words2 = statements[index].split()
                    if depth == 0 and words2 and words2[0] == "fi":
                        tail = statements[index][2:].strip()
                        break
                    depth += sum(1 for w in words2 if w in _BLOCK_OPENERS)
                    depth = max(0, depth - sum(1 for w in words2 if w in _BLOCK_CLOSERS))
                    body.append(statements[index])
                    index += 1
                if taken is None:
                    taken = "; ".join(body)     # the else-branch is unconditional
                break
            if depth == 0 and first == "fi":
                if taken is None and self._test_condition(condition):
                    taken = "; ".join(body)
                tail = statement[2:].strip()
                break
            # A body statement may itself open a block (`then if false`, `then for i …`),
            # so the depth is counted from EVERY word, not just the first.
            depth += sum(1 for w in words if w in _BLOCK_OPENERS)
            depth = max(0, depth - sum(1 for w in words if w in _BLOCK_CLOSERS))
            body.append(statement)
            index += 1
        outputs: list[str] = []
        if taken is not None:
            chunk = self._execute(taken) if taken.strip() else ""
            if chunk:
                outputs.append(chunk)
        if tail:
            rest = tail.strip(";&| ").strip()
            chunk = self._execute(rest) if rest else ""
            if chunk:
                outputs.append(chunk)
        return _join_lines(outputs)

    def _run_case(self, block: str) -> str:
        """Run one `case … in …; esac`, split on `;;` clause separators."""
        match = _CASE_RE.match(block)
        if match:
            subject, body = match.groups()
            subject = self._expand(subject).strip()
            for clause in re.split(r";;", body):
                clause = clause.strip()
                if not clause:
                    continue
                patterns, _, action = clause.partition(")")
                for pattern in patterns.split("|"):
                    if _glob_match(subject, pattern.strip()):
                        return self._execute(action.strip()) if action.strip() else ""
        return ""

    def _expand_loop(self, command: str) -> str | None:
        """Run a `for`/`while` loop located anywhere in the line, or None."""
        return self._expand_construct(command)

    def _expand_construct(self, command: str) -> str | None:
        """Run the OUTERMOST shell construct in the line, with its prefix and suffix.

        Both expanders used a regex SEARCH over the whole line, so a construct NESTED
        inside another was found first: `if true; then for i in 1 2; do echo $i; done; fi`
        grabbed the inner `for` and treated `if true; then` as a prefix to execute, which
        answered `bash: if: command not found`. Splitting into statements first makes the
        outer construct the one that is found, and the inner one is handled by recursion
        when its branch runs.
        """
        flat = re.sub(r"\s*\n\s*", " ; ", command.strip())
        parts = _statements(flat)
        index = next((i for i, part in enumerate(parts)
                      if part.split() and part.split()[0] in _CONSTRUCT_KEYWORDS), None)
        if index is None:
            return None
        outputs: list[str] = []
        for part in parts[:index]:
            chunk = self._execute(part)
            if chunk:
                outputs.append(chunk)
        chunk = self._run_construct(parts[index])
        if chunk:
            outputs.append(chunk)
        for part in parts[index + 1:]:
            chunk = self._execute(part)
            if chunk:
                outputs.append(chunk)
        return _join_lines(outputs)

    def _run_construct(self, block: str) -> str:
        first = block.split()[0] if block.split() else ""
        if first == "if":
            return self._run_if(block)
        if first == "case":
            return self._run_case(block)
        if first in ("for", "while", "until"):
            return self._run_loop(block, negate=first == "until")
        return ""

    def _run_loop(self, text: str, *, negate: bool = False) -> str:
        """Execute one loop, consuming the break/continue flags it was given.

        The flags are cleared here rather than by the caller: a `break` inside one loop
        used to stay set, so the next `while`/`until` in the SAME session exited on its
        first iteration (it saw the previous loop's break).
        """
        self._breaking = 0
        self._continuing = False
        return self._run_loop_body(text, negate=negate)

    def _run_loop_body(self, text: str, *, negate: bool = False) -> str:
        """Execute one already-isolated `for`/`while`/`until` loop.

        `until` runs the body while the condition FAILS, so it is `while` with the two
        verdicts swapped. Without it `until [ $i -ge 3 ]; do ...; done` answered
        `bash: until: command not found`.
        """
        c_style = _C_FOR_RE.match(text)
        if c_style:
            # `for ((i=0; i<3; i++)); do …; done` — the counting loop. Its `;` separators
            # live inside `((…))`, so the statement splitter must keep the head intact
            # (it does: the `((` … `))` run is one statement) and this runner evaluates
            # the three fields as a real shell does.
            init, condition, update, body = c_style.groups()
            outputs: list[str] = []
            if init.strip():
                self._execute(init.strip())
            for _ in range(_MAX_LOOP_ITERATIONS):
                if condition.strip() and self._arith_true(condition) == negate:
                    break
                if self._breaking:
                    break
                chunk = self._execute(body)
                if chunk:
                    outputs.append(chunk)
                if self.exit_requested:
                    break
                if self._continuing:
                    self._continuing = False
                    continue
                if self._breaking:
                    break
                if update.strip():
                    self._execute(self._c_update(update.strip()))
            self.last_status = 0
            return _join_lines(outputs)
        for_match = _FOR_LOOP_RE.match(text)
        if for_match:
            var, words, body = for_match.groups()
            outputs: list[str] = []
            previous = self.env.get(var)
            try:
                for word in self._expand(words).split():
                    self.env[var] = word
                    chunk = self._execute(body)
                    if chunk:
                        outputs.append(chunk)
                    if self.exit_requested or self._continuing:
                        self._continuing = False
                        continue
                    if self._breaking:
                        break
            finally:
                if previous is None:
                    self.env.pop(var, None)
                else:
                    self.env[var] = previous
            self.last_status = 0
            return _join_lines(outputs)
        while_match = _WHILE_LOOP_RE.match(text)
        if while_match:
            condition, body = while_match.groups()
            outputs = []
            for _ in range(_MAX_LOOP_ITERATIONS):
                if self._test_condition(condition) == negate:
                    break
                if self._breaking:
                    break
                chunk = self._execute(body)
                if chunk:
                    outputs.append(chunk)
                if self.exit_requested:
                    break
            self.last_status = 0
            return _join_lines(outputs)
        return ""

    def _test_condition(self, condition: str) -> bool:
        """A minimal `[ ... ]` / `test` predicate, enough for a loop or an `if`.

        Round D: only 1-part and 3-part forms were handled, so `[ -f /etc/passwd ]` (the
        two-part FILE test, and the single most common condition anyone writes) was always
        FALSE — an `if` that never fires is a silent wrong answer.
        """
        text = condition.strip()
        if text.startswith("[["):
            # `if [[ -f /etc/passwd ]]; then ...` -- the double-bracket form. It is NOT
            # the `[` builtin: inside `[[ ]]` an unquoted right-hand side is a GLOB
            # pattern, `=~` is a regex, and `<`/`>` compare STRINGS. Reading it as `[`
            # makes `[[ abc < abd ]]` a redirect to a file named "abd".
            inner = text[2:]
            inner = inner.rstrip()
            if inner.endswith("]]"):
                inner = inner[:-2]
            return self._bash_test(inner.strip())
        bracketed = (text.startswith("[") and text.endswith("]")) or text.startswith("test ")
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1].strip()
        elif text.startswith("test "):
            text = text[5:].strip()
        text = self._expand(text)
        if not bracketed:
            # A bare COMMAND is a condition: run it and use its EXIT STATUS. This used to
            # be `bool(parts[0])`, which is True for every non-empty word — so
            #     if false; then echo YES; else echo NO; fi
            # printed YES, and any condition longer than three words (`if grep -q root
            # /etc/passwd; then …`) fell through to False. The shell answered the
            # opposite of the question in both directions.
            if not text:
                return False
            saved = self.last_status
            self._execute(text)
            status = self.last_status
            self.last_status = saved
            return status == 0
        parts = text.split()
        if len(parts) == 1:
            return bool(parts[0])            # `[ "$x" ]` — a non-empty string is true
        if len(parts) == 2:
            flag, operand = parts
            # The READ resolution, so `[ -f /bin/bash ]` agrees with `cat /bin/bash`.
            # It answered 1 (false) on a box where `cat /bin/bash` printed an ELF header —
            # and `[ -f ... ]` is how every installer and privilege-escalation script tests.
            path = self._lookup(operand)
            # `-L`/`-h` ask about the LINK (lstat), not what a read reaches: `[ -L /bin ]`
            # is true on a usrmerge box even though `/bin` resolves to `/usr/bin`.
            link = self._lookup_parent(operand)
            is_link = link in self.symlinks or link in _SYMLINKS
            exists = path in self._virtual_files() or path in self._known_dirs()
            return {
                "-e": exists,
                "-f": path in self._virtual_files(),
                "-d": path in self._known_dirs(),
                "-s": bool(self._virtual_files().get(path, "")),
                "-r": exists,
                "-w": exists,
                "-x": path in _SYSTEM_BINARIES or path in _SETUID_PATHS,
                "-L": is_link,
                "-h": is_link,
                "-z": operand == "",
                "-n": operand != "",
            }.get(flag, False)
        if len(parts) == 3:
            left, operator, right = parts
            try:
                first: float | str = float(left)
                second: float | str = float(right)
            except ValueError:
                first, second = left, right
            return {
                "-eq": first == second, "-ne": first != second,
                "-lt": first < second, "-le": first <= second,
                "-gt": first > second, "-ge": first >= second,
                "=": first == second, "==": first == second, "!=": first != second,
            }.get(operator, False)
        return False

    def _execute(self, command: str) -> str:
        """Dispatch a command line WITHOUT recording it in the session history.

        Split out so `bash -c '<cmd>'` can run a script through the same table: real bash
        records the outer command in `history`, not each stage of the script it was handed.

        Task 4.20 made this a shell rather than a command list. It now expands words
        (`$VAR`, `${VAR}`, `$?`, `~`, `$(cmd)`, globs), honours `&&` and `||` as CONDITIONALS
        rather than separators, resolves redirect targets relative to the working directory,
        supports `<`, and tracks an exit status so `echo $?` is answerable.
        """
        # ONE dispatch for every block construct. The two separate regex searches that
        # used to live here found an INNER construct first (a loop inside an `if`), which
        # is why `_statements` now decides what the outermost construct is.
        definition = self._define_function(command)
        if definition is not None:
            return definition
        # A definition after an earlier statement (`x=out; f() { … }; f`). Checked BEFORE
        # the construct search, because a body may itself contain `if`/`for` and the
        # construct search looks anywhere in the line.
        embedded = _embedded_definition(command)
        if embedded is not None:
            prefix = command[:embedded].rstrip(" \t;\n")
            lead = self._execute(prefix) if prefix else ""
            defined = self._define_function(command[embedded:].lstrip())
            if defined is not None:
                return _join_lines([lead, defined])
        construct = self._expand_construct(command)
        if construct is not None:
            return construct
        # `[[ ... ]]` BEFORE the operator split: its `&&`/`||` belong to the expression,
        # and splitting them away answered `bash: [[: command not found` for the most
        # common conditional in modern bash.
        split_test = self._take_bash_test(command)
        if split_test is not None:
            expression, rest = split_test
            self.last_status = 0 if self._bash_test(expression) else 1
            if self.errexit and self.last_status != 0:
                return ""
            trace = f"+ [[ {expression} ]]" if self.xtrace else None
            chunk = self._finish_after_test(rest)
            if trace:
                chunk = "\n".join(part for part in (trace, chunk) if part)
            return chunk
        outputs: list[str] = []
        self._ran_command = False
        for segment, operator in _split_operators(command):
            if self._returning:
                # `return` ends the function body wherever it appears; without this the
                # statements after it still ran.
                break
            if self._continuing:
                # `continue` skips the rest of the CURRENT body. The flag was read by the
                # loop runner only, so `for i in 1 2; do echo a$i; continue; echo b$i;
                # done` printed b1 and b2 -- the statements `continue` was meant to skip.
                break
            # `&&` and `||` are conditionals. `echo one || echo two` prints ONE line, because
            # the right side runs only if the left failed — answering both is a behaviour no
            # shell has, and it is the kind of thing an attacker tests in the first minute.
            if operator == "&&" and self.last_status != 0:
                continue
            if operator == "||" and self.last_status == 0:
                continue
            try:
                argv = shlex.split(self._expand(segment), posix=True)
            except ValueError:
                outputs.append("bash: syntax error: unexpected end of file")
                self.last_status = 2
                break
            if not argv:
                continue
            # A bare assignment (`FOO=bar`) sets a variable and runs nothing.
            if len(argv) == 1 and "=" in argv[0] and not argv[0].startswith("="):
                name, _, value = argv[0].partition("=")
                if name.isidentifier():
                    self._set_var(name, value)
                    self.last_status = 0
                    continue
            out_target, in_target, argv, drop_stderr = _split_redirect(argv)
            if not argv and out_target is None:
                continue
            stdin = ""
            if not argv:
                # Round B: a BARE redirect (`> /var/log/auth.log`, the anti-forensics
                # one-liner) has no command, and the old code skipped the segment
                # entirely — so the file was left untouched and the shell printed
                # nothing, which is exactly what a SUCCESSFUL truncation looks like. A
                # real bash truncates (or creates) the target and runs nothing.
                path = self._resolve(out_target[0]) if out_target else None
                if path is not None:
                    self.files[path] = "" if not out_target[1] else \
                        self._virtual_files().get(path, "")
                    self.removed.discard(path)
                    self.dirs.discard(path)
                    self._touch_meta(path)
                    self.last_status = 0
                continue
            # Only a failure that HAPPENED on this line ends it. `set -e; false` leaves the
            # status at 1, and without this a fresh line inherited it and aborted before
            # running a single command of its own.
            if (self.errexit and self.last_status != 0 and operator != "||"
                    and operator is not None and self._ran_command):
                # `set -e`: a failing command ends the script. Without it the flag printed
                # the whole environment and `set -e; false; echo reached` printed
                # "reached" -- the opposite of what the flag asks for. A command that
                # follows `&&`/`||` is exempt, as in bash, so `false || true` survives.
                break
            stdin = ""
            if in_target is not None:
                path = self._resolve(in_target)
                if path in self._virtual_files():
                    stdin = self._virtual_files()[path]
                else:
                    outputs.append(f"bash: {in_target}: No such file or directory")
                    self.last_status = 1
                    continue
            pending = getattr(self, "_pending_stdin", None)
            if pending is not None:
                # A heredoc body IS this command's stdin. Consumed once, like a real one.
                stdin = pending
                self._pending_stdin = None
            stages = _split_pipe(argv)
            # A pipeline that contains NO stage (`>> 2>&1 |`) leaves the loop below with
            # nothing to run. The redirect path then read this name unbound and raised
            # UnboundLocalError OUT of the responder — an attacker typing garbage got a
            # crash instead of a shell error.
            no_trailing_newline = False
            for index, stage in enumerate(stages):
                last = index == len(stages) - 1
                # A stage that feeds a pipe is handed on the way a real program's stdout is:
                # newline-terminated. Without this `ls /usr/bin | wc -l` returned 0 while
                # `ls /usr/bin` listed 33 entries — the surface's own listing contradicting
                # its own pipe, and a live AI attacker reported it as critical. The FINAL
                # stage is left alone, because the transport terminates the reply itself.
                # Read BEFORE the command runs, because a command may change it: this is
                # what makes `set +x` traced and `set -x` not.
                tracing = self.xtrace
                out = self._answer(stage[0], stage[1:], stdin, piped=not last)
                if tracing and index == 0:
                    # bash traces each PROGRAM of a pipeline to stderr before running it,
                    # so `set -x; echo hi 2>&1 | head -1` answers `+ echo hi`. The trace
                    # rides the pipeline instead of bypassing it. `tracing` is read BEFORE
                    # the command runs: `set +x` is itself traced (the flag is still on
                    # when the line is written) and `set -x` is not (it is still off).
                    # A SILENT command is traced to one line: bash answers `+ set +x` with
                    # nothing after it, not a trace line and a blank one.
                    trace = f"+ {' '.join(stage)}"
                    out = f"{trace}\n{out}" if out else trace
                producer = stage[0] if stage else ""
                # Byte-COPIERS pass their input through unchanged; only line-oriented
                # producers get the pipe terminator. `cat` was missing here, so
                # `cat f | wc -c` counted one byte more than `wc -c f` and
                # `cat f | md5sum` disagreed with `md5sum f` — the same file, two hashes.
                no_trailing_newline = producer in {"printf", "cat", "head", "tail"} or (
                    producer == "echo" and "-n" in stage)
                stdin = out if last else _stream(out, no_newline=no_trailing_newline)
            if not self._status_explicit:
                self.last_status = self._status_of(argv[0], stdin)
            self._status_explicit = False
            self._ran_command = True
            if out_target is not None:
                # THE BYTES, exactly. A redirect stores what the producer WROTE, not what a
                # terminal would display. This used to be `stdin + "\n"`, which was wrong in
                # two directions at once:
                #   `printf 'x' > f`  stored "x\n" — 2 bytes for a 1-byte printf;
                #   `cat a > b`       stored a's content PLUS an extra newline, so b was not
                #                     byte-identical to a and `md5sum`/`wc -c`/`cmp` disagreed
                #                     with the file the attacker had just copied.
                # `_stream()` already encodes the correct rule at the pipe boundary (append a
                # terminator UNLESS the producer genuinely emits none), so the redirect reuses
                # it and adds nothing further.
                payload = _stream(stdin, no_newline=no_trailing_newline)
                # Resolved against the working directory, like the shell does. Writing to the
                # RAW token meant `echo hi > f` in /tmp stored a file named "f" that
                # `/tmp/f` could not then read — a self-contradiction in two commands.
                path = self._resolve(out_target[0])
                # A redirect writes THROUGH a symlink (to its target) and through a hard
                # link (to the shared object): `echo x >> link` changing the canonical
                # file is what one-object-two-names means. Round A's `ln` made this matter.
                path = self._content_path(self._follow_symlink(path))
                # Round D: a redirect into a directory that does not exist silently
                # "succeeded" — the overlay got a file whose parent cannot be listed, so
                # `cat /nonexistent/dir/f` worked while `ls /nonexistent` failed. A real
                # shell refuses the write and says so.
                parent = posixpath.dirname(path)
                if parent not in self._known_dirs() and parent not in {"/dev", "/proc",
                                                                      "/sys"}:
                    outputs.append(f"bash: {out_target[0]}: No such file or directory")
                    self.last_status = 1
                    stdin = ""
                    continue
                if path in {"/dev/full"}:
                    outputs.append(f"bash: {out_target[0]}: write error: No space left "
                                   "on device")
                    self.last_status = 1
                    stdin = ""
                    continue
                if path == "/dev/null":
                    # The bit bucket: the write succeeds and nothing is stored, which is
                    # what `/dev/null` means.
                    #
                    # It must NOT touch last_status. `$?` reports the COMMAND, not the
                    # redirect: forcing 0 here made
                    #     false >/dev/null 2>&1 && echo YES
                    # print YES, and `cmd >/dev/null 2>&1; echo $?` always print 0. That is
                    # the most common idiom in every shell script, so a single command
                    # exposed it. A redirect that itself fails still sets 1 above.
                    stdin = ""
                    continue
                if out_target[1]:
                    # Round 5: `>>` to a PRISTINE system file REPLACED the whole file with
                    # the appended line, because the base content was read from the overlay
                    # (`self.files`) — which is empty for every file the attacker did not
                    # create. The pristine content lives in `_virtual_files()`, so an append
                    # must start from the file's EFFECTIVE content. Only the first append was
                    # wrong: after the wipe the overlay held content and later appends worked,
                    # which is what made it a one-command, unambiguous tell.
                    base = self._virtual_files().get(path, "")
                    self.files[path] = base + payload
                else:
                    self.files[path] = payload
                self.removed.discard(path)
                self.dirs.discard(path)
                # A written file is as new as the host's clock. Without this the listing
                # showed a hash-derived date, so `echo x > f` produced a file older than the
                # boot epoch (Round 4). A fresh create also takes the umask's default mode.
                self._touch_meta(path)
                self.modes.setdefault(path, 0o666 & ~self.umask)
                stdin = ""
            if drop_stderr and self.last_status != 0:
                # `2>/dev/null` on a failing command: real bash prints NOTHING. This surface
                # returns one combined stream, so a partial success (one good path, one bad)
                # loses its good output too — a bounded, documented residual, and far better
                # than echoing the redirect token back as a filename (Round 2, F5).
                stdin = ""
            if stdin:
                outputs.append(stdin)
            if self.exit_requested:
                break
        return _join_lines(outputs)

    # -- expansion ----------------------------------------------------------
    def _expand(self, text: str) -> str:
        """Expand a command line the way bash does: `~`, `$VAR`, `${VAR}`, `$?`, `$(cmd)`.

        Task 4.20. Before this, `echo $HOME` printed the literal `$HOME`. That is not a subtle
        fidelity gap — it is a shell that is not a shell, and it is answerable in one command.
        """
        text = _expand_braces(text)
        text = self._expand_substitution(text)
        out: list[str] = []
        i = 0
        quote: str | None = None
        while i < len(text):
            ch = text[i]
            if ch == "'" and quote != '"':
                quote = None if quote == "'" else "'"
                out.append(ch)
                i += 1
                continue
            if ch == '"' and quote != "'":
                quote = None if quote == '"' else '"'
                out.append(ch)
                i += 1
                continue
            if ch == "~" and quote != "'" and (not out or out[-1].endswith((" ", "=", ":"))):
                # `~` and `~user`, only at the start of a word — as bash expands it.
                match = re.match(r"~([A-Za-z_][A-Za-z0-9_-]*)?", text[i:])
                name = (match.group(1) or "") if match else ""
                home = _HOME_DIRS.get(name, "") if name else "/root"
                if home:
                    out.append(home)
                    i += len(match.group(0)) if match else 1
                    continue
            if ch == "$" and quote != "'":
                name, consumed, value = self._expand_variable(text[i:])
                if consumed:
                    out.append(value)
                    i += consumed
                    continue
            out.append(ch)
            i += 1
        expanded = "".join(out)
        # Globs expand only OUTSIDE quotes, which is what bash does; the unquoted form is the
        # one an attacker uses to enumerate, so it is the one that has to work.
        return self._expand_globs(expanded)

    def _expand_variable(self, text: str) -> tuple[str, int, str]:
        """Resolve one `$…` reference. Returns (name, characters consumed, value).

        Round D: `${VAR}` worked but `${VAR:-default}` and `${#VAR}` answered NOTHING —
        `echo ${HOME:-/fallback}` printed an empty line, which is a silent wrong answer
        (worse than the literal text, because it looks like the variable was empty). The
        parameter-expansion operators an attacker actually types are handled now.
        """
        if text.startswith("${"):
            end = text.find("}")
            if end == -1:
                return "", 0, ""
            body = text[2:end]
            consumed = end + 1
            # ${#VAR} — the length of the value.
            if body.startswith("#"):
                value = self._env_value(body[1:])
                return body, consumed, str(len(value))
            # ${VAR:offset:length} — the substring form. `${PATH:0:20}` is how a script
            # reads a path segment by position, and it answered "" (silently empty).
            substring = re.fullmatch(
                r"([A-Za-z_][A-Za-z0-9_]*):\s*(-?\d+)(?::(\d+))?", body)
            if substring:
                value = self._env_value(substring.group(1))
                offset = int(substring.group(2))
                length = int(substring.group(3)) if substring.group(3) else None
                # `${X: -2}` is "the last two characters" — the SPACE is what tells bash
                # the offset is negative rather than a `:-` default operator. Without it
                # `${X: -2}` answered "2".
                if offset < 0:
                    start = max(0, len(value) + offset)
                else:
                    start = offset
                return (substring.group(1), consumed,
                        value[start:] if length is None
                        else value[start:start + length])
            # ${VAR/pat/repl} and ${VAR//pat/repl} — substitution. `${X//./_}` is the
            # idiom for sanitising a name, and it answered "" as well.
            replace = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)(//|/)([^/]*)/(.*)", body)
            if replace:
                value = self._env_value(replace.group(1))
                pattern = replace.group(3)
                every = replace.group(2) == "//"
                if not pattern:
                    return replace.group(1), consumed, value
                return (replace.group(1), consumed,
                        re.sub(_glob_to_re(pattern), replace.group(4).replace("\\", "\\\\"),
                               value, count=0 if every else 1))
            for operator in (":-", ":=", ":+", "-"):
                name, _, default = body.partition(operator)
                if _ != operator or not name:
                    continue
                value = self._env_value(name)
                if operator == ":=":
                    # `${VAR:=default}` ASSIGNS: a later `$VAR` must see the value. The
                    # surface returned the default without storing it, so
                    # `echo ${NOPE:=assigned}; echo $NOPE` printed one line instead of two.
                    if not value:
                        self.env[name] = self._expand(default)
                        return name, consumed, self.env[name]
                    return name, consumed, value
                if operator == ":-":
                    return name, consumed, value if value else self._expand(default)
                if operator == ":+":
                    return name, consumed, self._expand(default) if value else ""
                return name, consumed, value if value else self._expand(default)
            # ${VAR#pattern} / ${VAR##pattern} / ${VAR%pattern} / ${VAR%%pattern} —
            # remove a matching prefix (shortest/longest) or suffix. `${PATH%%:*}` is the
            # idiom for "everything but the last PATH entry", and answering "" was a silent
            # wrong answer.
            for operator in ("##", "%%", "#", "%"):
                name, sep, pattern = body.partition(operator)
                if not sep or not name:
                    continue
                value = self._env_value(name)
                return name, consumed, _strip_glob(value, pattern,
                                                   suffix=operator.startswith("%"),
                                                   longest=len(operator) == 2)
            return body, consumed, self._env_value(body)
        match = re.match(r"\$(\?|\$|!|#|\*|@|[A-Za-z_][A-Za-z0-9_]*|\d)", text)
        if not match:
            return "", 0, ""
        name = match.group(1)
        return name, len(match.group(0)), self._env_value(name)

    def _lookup_var(self, name: str) -> str:
        """Innermost local frame first, then the session environment.

        A function's `local` declaration must shadow the global for the DURATION of the
        call only; a flat dict made `local` a global assignment that outlived the return.
        """
        for frame in reversed(self._scope_stack):
            if name in frame:
                return frame[name]
        return self.env.get(name, "")

    def _set_var(self, name: str, value: str) -> None:
        """Assign into the innermost local frame, or the session when not in a call."""
        if self._scope_stack:
            self._scope_stack[-1][name] = value
        else:
            self.env[name] = value

    def _env_value(self, name: str) -> str:
        if name == "?":
            return str(self.last_status)
        if name == "$":
            return _SESSION_PID
        if name == "#":
            return str(len(self.params))
        if name == "!":
            return ""
        if name == "0":
            # A real interactive shell names itself. `echo $0` answered "" — an empty word
            # where every shell prints its own name.
            return "-bash"
        if name.isdigit():
            # Positional parameters. `set -- a b c; echo $1` answered "" and `$#` was
            # hard-coded "0", so every script that reads its arguments read nothing.
            index = int(name) - 1
            return self.params[index] if 0 <= index < len(self.params) else ""
        if name in {"*", "@"}:
            # Unquoted, both join on the first IFS character; the surface never quotes
            # its way to the difference, so a space join is the honest answer.
            return " ".join(self.params)
        return self._lookup_var(name)

    def _expand_substitution(self, text: str) -> str:
        """Replace `$((expr))` with an arithmetic result and `$(cmd)` with its output."""
        out: list[str] = []
        i = 0
        while i < len(text):
            # Arithmetic first: `$((2+2))` also starts with `$(`, and treating it as a
            # command substitution answered `bash: (2+2): command not found`.
            if text.startswith("$((", i):
                end = text.find("))", i + 3)
                if end != -1:
                    # Shell variables are substituted BEFORE parsing, because the parser
                    # knows digits and operators only. `$((i+1))` is the standard loop
                    # increment, and without this it fell back to the literal, so `i` became
                    # the STRING "$((i+1))" and the loop never terminated (Round 4).
                    out.append(self._arithmetic(self._expand_arith_vars(text[i + 3:end])))
                    i = end + 2
                    continue
                # Unclosed: a real shell reports a syntax error rather than running the
                # fragment as a command, so it is emitted literally and the caller's parser
                # decides.
                out.append(text[i:])
                break
            if text.startswith("$(", i):
                depth, j = 1, i + 2
                while j < len(text) and depth:
                    if text[j] == "(":
                        depth += 1
                    elif text[j] == ")":
                        depth -= 1
                    j += 1
                inner = text[i + 2:j - 1]
                out.append(self._execute(inner).strip())
                i = j
                continue
            if text[i] == "`":
                # Round D: backtick command substitution was left literal (`echo `hostname``
                # printed the backticks). Old-style, but every shell script written before
                # 1995 uses it, and an attacker's one-liners still do.
                end = text.find("`", i + 1)
                if end != -1:
                    out.append(self._execute(text[i + 1:end]).strip())
                    i = end + 1
                    continue
            out.append(text[i])
            i += 1
        return "".join(out)

    @staticmethod
    def _c_update(statement: str) -> str:
        """Rewrite a C-style update (`i++`, `i--`, `i += 2`) as an assignment.

        `i++` is not a command and not an assignment, so running it verbatim left the
        loop variable unchanged — which is how `for ((i=0; i<3; i++))` came to print the
        same value until the iteration cap.
        """
        match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)(\+\+|--|[-+]?=.*)", statement)
        if not match:
            return statement
        name, operation = match.group(1), match.group(2)
        if operation == "++":
            return f"{name}=$(({name}+1))"
        if operation == "--":
            return f"{name}=$(({name}-1))"
        operator = operation[0]
        amount = operation[1:].strip()
        if operator == "=":
            return f"{name}={amount}"
        return f"{name}=$(({name}{operator}{amount}))"

    def _arith_true(self, expression: str) -> bool:
        """A C-style loop condition: `i<3` is true while the comparison holds.

        Reuses the `$((…))` evaluator so the two cannot disagree about what `i<3` means,
        and treats a bare non-zero value as true, exactly as bash does.
        """
        expanded = self._expand_arith_vars(expression.strip())
        text = self._arithmetic(expanded)
        if text.startswith("$(( ") or text.startswith("$(("):
            # Unparseable: fall back to "the variable is non-zero", which is what a
            # condition like `i` alone means.
            return bool(self._expand(expression.strip()).strip()) and \
                self._expand(expression.strip()).strip() not in {"", "0"}
        try:
            return int(text) != 0
        except ValueError:
            return self._expand(expression.strip()).strip() not in {"", "0"}

    def _expand_arith_vars(self, expression: str) -> str:
        """Substitute KNOWN shell variables into an arithmetic expression before parsing.

        Unknown names are left alone, so the parser rejects them and the whole `$((…))`
        falls back to its literal text exactly as it did before.
        """
        return re.sub(r"[A-Za-z_][A-Za-z0-9_]*",
                      lambda match: self.env.get(match.group(0), match.group(0)), expression)

    @staticmethod
    def _arithmetic(expression: str) -> str:
        """Integer arithmetic for `$((…))`, parsed by hand.

        Deliberately NOT `eval`, even with a restricted character set and empty builtins:
        this surface never executes anything, and `eval` on attacker-supplied text is exactly
        the shape the safety posture exists to avoid. A small recursive-descent parser over
        `+ - * / % **` and parentheses covers every form an attacker actually reaches for.
        Falls back to the literal text on anything it cannot parse.
        """
        # Comparisons and the ternary are part of shell arithmetic — `$((a > b))` is 1 or
        # 0, and `$((x ? a : b))` is how a one-liner picks a value. Without them the token
        # scan failed, the literal `$((3 > 2))` survived expansion, and the REDIRECT parser
        # then ate the `>` — so `echo $((3 > 2))` answered an empty line.
        tokens = re.findall(r"\d+|\*\*|==|!=|<=|>=|[<>?:+\-*/%()]", expression)
        if not tokens or "".join(tokens) != re.sub(r"\s+", "", expression):
            return f"$(({expression}))"
        position = 0

        def peek() -> str | None:
            return tokens[position] if position < len(tokens) else None

        def take() -> str:
            nonlocal position
            token = tokens[position]
            position += 1
            return token

        def factor() -> int:
            token = peek()
            if token == "(":
                take()
                value = expr()
                if peek() == ")":
                    take()
                return value
            if token == "-":
                take()
                return -factor()
            return int(take())

        def power() -> int:
            value = factor()
            if peek() == "**":
                take()
                exponent = power()  # right-associative, as both bash and Python are
                if not 0 <= exponent <= 64:
                    # A huge exponent is a DoS (`2**999999999`), and a negative one is not
                    # integer arithmetic. Both fall back to the literal, as an unparseable
                    # expression does.
                    raise ValueError
                return value ** exponent
            return value

        def term() -> int:
            value = power()
            while peek() in {"*", "/", "%"}:
                op = take()
                right = factor()
                if op == "*":
                    value *= right
                elif right == 0:
                    raise ZeroDivisionError
                elif op == "/":
                    value = int(value / right)
                else:
                    value %= right
            return value

        def expr() -> int:
            value = term()
            while peek() in {"+", "-"}:
                op = take()
                right = term()
                value = value + right if op == "+" else value - right
            return value

        def comparison() -> int:
            value = expr()
            while peek() in {"<", ">", "<=", ">=", "==", "!="}:
                op = take()
                right = expr()
                value = int({
                    "<": value < right, ">": value > right,
                    "<=": value <= right, ">=": value >= right,
                    "==": value == right, "!=": value != right,
                }[op])
            return value

        def ternary() -> int:
            value = comparison()
            if peek() == "?":
                take()
                if value:
                    when_true = ternary()
                    if peek() == ":":
                        take()
                    ternary()                      # the untaken branch still parses
                    return when_true
                ternary()
                if peek() == ":":
                    take()
                return ternary()
            return value

        try:
            result = ternary()
        except ZeroDivisionError:
            # Round D: a division by zero echoed the expression back (`$((1/0))`), which
            # is a silent wrong answer — bash names the error and the token.
            return f"bash: {expression.strip()}: division by 0 (error token is \"0\")"
        except (ValueError, IndexError):
            return f"$(({expression}))"
        return str(result) if position == len(tokens) else f"$(({expression}))"

    def _expand_globs(self, text: str) -> str:
        """Expand an unquoted `*`/`?` pattern against the virtual tree."""
        out: list[str] = []
        for token in text.split(" "):
            if not token or ("*" not in token and "?" not in token):
                out.append(token)
                continue
            directory, _, pattern = token.rpartition("/")
            base = self._resolve(directory or ".")
            names = set()
            if base == "/":
                names |= set(_ROOT_ENTRIES)
            # The SAME source `ls` reads, so a glob cannot expand to a name the listing
            # denies (or miss one it shows).
            names |= set(self._present_entries(base))
            # bash's dotfile rule: a leading dot is matched only by an explicit dot in the
            # pattern. `echo /tmp/*` was listing `.X11-unix`, which no shell does — and it
            # contradicted `ls /tmp`, which hides dotfiles, so the same directory had two
            # different member sets depending on which command asked.
            hits = sorted(n for n in names
                          if _glob_match(n, pattern)
                          and (not n.startswith(".") or pattern.startswith(".")))
            if not hits:
                out.append(token)
                continue
            prefix = f"{directory}/" if directory else ""
            out.extend(prefix + h for h in hits)
        return " ".join(out)

    def _seq(self, args: list[str]) -> str:
        """`seq LAST`, `seq FIRST LAST`, `seq FIRST STEP LAST`."""
        numbers: list[int] = []
        for token in args:
            if token.startswith("-") and token[1:].isdigit():
                continue
            try:
                numbers.append(int(token))
            except ValueError:
                return f"seq: invalid floating point argument: {token}"
        if not numbers:
            return "seq: missing operand"
        if len(numbers) == 1:
            first, step, last = 1, 1, numbers[0]
        elif len(numbers) == 2:
            first, step, last = numbers[0], 1, numbers[1]
        else:
            first, step, last = numbers[0], numbers[1], numbers[2]
        if step == 0:
            return "seq: invalid Zero increment value: '0'"
        out, value = [], first
        while (step > 0 and value <= last) or (step < 0 and value >= last):
            out.append(str(value))
            value += step
            if len(out) > 100000:
                break
        return "\n".join(out)

    def _env_dump(self) -> str:
        """`env` / `set` / `printenv`, rendered from the live environment.

        Derived rather than hardcoded so `echo $PATH` and `env | grep PATH` cannot disagree —
        the same one-source rule the dpkg listing follows.
        """
        return "\n".join(f"{name}={value}" for name, value in sorted(self.env.items()))

    def _test(self, args: list[str]) -> str:
        """`test` / `[`: silence is the answer, the status carries the result."""
        tokens = [a for a in args if a != "]"]
        # The predicate's verdict IS the status, and no reply-text heuristic can recover
        # it from an empty string: `[ 1 -eq 2 ]` answered 0, so
        # `[ 1 -eq 2 ] && echo YES` printed YES.
        self._status_explicit = True
        if not tokens:
            self.last_status = 1
            return ""
        if len(tokens) >= 2 and tokens[0] in {"-e", "-f", "-d", "-r", "-w", "-x", "-s"}:
            # Same READ resolution as `_test_condition`, so `test -f /bin/bash` agrees with
            # `cat /bin/bash` instead of denying a binary the surface happily prints.
            path = self._lookup(tokens[1])
            files, dirs = self._virtual_files(), self._known_dirs()
            exists = path in files or path in dirs
            if tokens[0] == "-d":
                ok = path in dirs
            elif tokens[0] == "-f":
                ok = path in files and path not in dirs
            elif tokens[0] == "-s":
                ok = bool(files.get(path))
            else:
                ok = exists
            self.last_status = 0 if ok else 1
            return ""
        if len(tokens) == 3 and tokens[1] in {"=", "==", "!="}:
            equal = tokens[0] == tokens[2]
            self.last_status = 0 if equal == (tokens[1] != "!=") else 1
            return ""
        if len(tokens) == 3 and tokens[1] in _TEST_NUMERIC:
            # The NUMERIC comparisons. `[ 1 -eq 2 ]` fell through to
            # `status = 0 if tokens[0]` -- "1" is a non-empty string, so the test PASSED
            # and `[ 1 -eq 2 ] && echo YES` printed YES.
            try:
                left, right = int(tokens[0]), int(tokens[2])
            except ValueError:
                self.last_status = 2
                return "bash: [: integer expression expected"
            verdict = {
                "-eq": left == right, "-ne": left != right,
                "-lt": left < right, "-le": left <= right,
                "-gt": left > right, "-ge": left >= right,
            }[tokens[1]]
            self.last_status = 0 if verdict else 1
            return ""
        if len(tokens) == 3 and tokens[1] in {"<", ">"}:
            # ASCII comparison, as bash does for `[ a \< b ]`.
            verdict = (tokens[0] < tokens[2]) if tokens[1] == "<" else (tokens[0] > tokens[2])
            self.last_status = 0 if verdict else 1
            return ""
        if len(tokens) in {1, 2} and tokens[0] in {"-z", "-n"}:
            empty = not tokens[1] if len(tokens) > 1 else True
            self.last_status = 0 if (empty if tokens[0] == "-z" else not empty) else 1
            return ""
        self.last_status = 0 if tokens[0] else 1
        return ""

    def _status_of(self, executable: str, reply: str) -> int:
        """The exit status of the command that just ran.

        Explicit where the tool's contract is well known (`true`, `false`, `test`, `grep`
        with no match, `which` with no answer), and otherwise a documented heuristic over the
        reply text. A heuristic is a compromise — but a shell where `echo $?` is always empty
        is a bigger tell than a shell whose status is occasionally imprecise, and the cases an
        attacker actually checks are the explicit ones.
        """
        name = posixpath.basename(executable).lower()
        if name in _EXPLICIT_STATUS:
            # These handlers set the status themselves — their contract is silence plus an
            # exit code, so the reply text carries no information to infer from.
            return self.last_status
        low = reply.lower()
        if "command not found" in low:
            return 127
        for marker in ("no such file or directory", "permission denied", "cannot access",
                       "cannot remove", "cannot open", "is a directory", "not found",
                       "invalid mode", "missing operand", "not a directory", "no match",
                       # GNU `sort -c` reports disorder and exits 1; without the marker the
                       # heuristic read the message as success, so `sort -c; echo $?` answered
                       # 0 for input that is out of order.
                       "disorder"):
            if marker in low:
                return 1
        return 0

    def _answer(self, raw_executable: str, args: list[str], stdin: str = "",
                *, piped: bool = False) -> str:
        """The command table. Returns the text; redirection is applied by the caller.

        `piped` says whether this stage's stdout feeds another program. Real tools behave
        differently when it does — most visibly `ls`, which prints one entry per line to a
        pipe and aligned columns to a terminal — so the flag is threaded rather than guessed.
        """
        executable = posixpath.basename(raw_executable).lower()
        operands = [a for a in args if not a.startswith("-") or a == "-"]

        if executable in self.functions:
            # `f() { ... }; f` answered `bash: f(): command not found`. A user-defined
            # function runs its body with its own positional parameters and local scope.
            return self._call_function(executable, list(args))

        # ---- shell builtins ------------------------------------------------
        # These were the worst offenders: `echo` and `history` are builtins, so a
        # "command not found" for either is impossible rather than merely suspicious.
        if executable == "echo":
            body = args[1:] if args[:1] == ["-n"] else args
            return " ".join(body)
        if executable == "printf":
            return _printf(args)
        if executable == "pwd":
            return self.cwd
        if executable == "cd":
            target = operands[0] if operands else self.env.get("HOME", "/root")
            if target in {"-", "~"}:
                target = self.env.get("OLDPWD", "/root")
            resolved = self._resolve(target)
            if resolved in self._known_dirs():
                self.env["OLDPWD"] = self.cwd
                self.cwd = resolved
                self.env["PWD"] = resolved
                return ""
            return f"bash: cd: {target}: No such file or directory"
        if executable == "history":
            # `-w` and `-c` behave as bash's do, and the live AI attacker's own note was that
            # a history FILE only appears after `history -w`. That is true of a real host, so
            # the surface reproduces it rather than contradicting it. `-c` hides the record
            # from the ATTACKER only; the honeypot keeps its own.
            if "-c" in args:
                self.history_start = len(self.history)
                return ""
            if "-w" in args:
                path = self._resolve("/root/.bash_history")
                self.files[path] = "\n".join(self.history[self.history_start:])
                self.removed.discard(path)
                return ""
            # Round B: the numbers kept CLIMBING after `history -c` (…14, 15, 16…), but a
            # real bash restarts at 1 — an attacker clearing their history sees the gap in
            # one command, and a tell-free anti-forensics story needs the plausible
            # numbering. (The honeypot's own record is kept separately and is untouched.)
            return "\n".join(f"{i:5d}  {c}"
                             for i, c in enumerate(self.history[self.history_start:], start=1))
        if executable == "type":
            if not operands:
                return "type: not enough arguments"
            name = operands[0]
            if name in _SHELL_BUILTINS:
                return f"{name} is a shell builtin"
            resolved = self._which([name])
            # `type` makes the same claim about existence that `which` does, so it reads the
            # same table. `type foo` answering `/usr/bin/foo` while `foo` answers "command not
            # found" is the same fabricated-existence tell as the `which` one.
            return f"{name} is {resolved}" if resolved else f"bash: type: {name}: not found"
        if executable in {"exit", "logout"}:
            self.exit_requested = True
            return "Connection closed by remote host."
        if executable == "clear":
            return "\033[H\033[2J"
        if executable in {"help", "?"}:
            return _BASH_HELP
        if executable == "export":
            for token in args:
                name, sep, value = token.partition("=")
                if sep and name.isidentifier():
                    self.env[name] = value
            return ""
        if executable == "unset":
            for name in args:
                self.env.pop(name, None)
            return ""
        if executable == "printenv":
            if operands:
                return "\n".join(self.env.get(n, "") for n in operands)
            return self._env_dump()
        if executable == "set":
            return self._set_builtin(args)
        if executable == "shift":
            count = 1
            if operands and operands[0].isdigit():
                count = int(operands[0])
            self.params = self.params[count:]
            self.last_status = 0
            return ""
        if executable == "return":
            # `return [n]` leaves the current function. It was `command not found`, so a
            # function could not report a status at all.
            self._status_explicit = True
            self.last_status = int(operands[0]) if operands and operands[0].isdigit() else 0
            self._returning = True
            return ""
        if executable == "read":
            return self._read_builtin(args, stdin)
        if executable == "local":
            if not self._scope_stack:
                self._scope_stack.append({})
            frame = self._scope_stack[-1]
            for operand in args:
                name, separator, value = operand.partition("=")
                frame[name] = self._expand(value) if separator else ""
            self.last_status = 0
            return ""
        if executable == "break":
            # `break [n]` leaves the innermost loop. Without it
            # `until false; do ...; break; done` ran to the iteration ceiling.
            self._breaking = 1
            for token in operands:
                if token.isdigit():
                    self._breaking = max(1, int(token))
                    break
            self.last_status = 0
            return ""
        if executable == "continue":
            self._continuing = True
            self.last_status = 0
            return ""
        if executable == "dirs":
            # An empty directory stack prints the working directory, as bash does.
            self.last_status = 0
            return self.cwd
        if executable == "ulimit":
            return self._ulimit(args)
        if executable in _SILENT_BUILTINS:
            # Bash builtins that print NOTHING when they have nothing to report: no jobs,
            # no history entry to edit, no child to wait for. `hash; echo $?` answered
            # 127 for a builtin that exists on every box.
            self.last_status = 0
            return ""
        if executable in {"env", "set"} and not operands:
            return self._env_dump()
        if executable in {"true", ":"}:
            self._status_explicit = True
            self.last_status = 0
            return ""
        if executable == "false":
            self._status_explicit = True
            self.last_status = 1
            return ""
        if executable == "locale":
            return _LOCALE
        if executable == "umask":
            # Round A (2026-10-13): umask was swallowed with the other no-op builtins —
            # it printed nothing, and `umask 077; touch f` still created 0644. A builtin
            # that is neither readable nor effective answers "0022" as silent acceptance.
            symbolic = any(a in {"-S", "--symbolic"} for a in args)
            value = next((a for a in args if not a.startswith("-")), None)
            if value is None:
                return _symbolic_umask(self.umask) if symbolic else f"{self.umask:04o}"
            if value.startswith("-S"):
                return _symbolic_umask(self.umask)
            if re.fullmatch(r"[0-7]{1,4}", value):
                self.umask = int(value, 8)
                return ""
            match = re.fullmatch(r"([ugoa]*)([-+=])([rwxst]*)", value)
            if match:
                who, op, perms = match.groups()
                if not who or who == "a" or "a" in who:
                    who = "ugo"
                bits = 0
                for ch in perms:
                    bits |= {"r": 4, "w": 2, "x": 1, "s": 0, "t": 0}[ch]
                for scope in who:
                    shift = {"u": 6, "g": 3, "o": 0}[scope]
                    current = (self.umask >> shift) & 7
                    if op == "+":
                        updated = current & ~bits
                    elif op == "-":
                        updated = current | bits
                    else:
                        updated = 7 & ~bits
                    self.umask = (self.umask & ~(7 << shift)) | (updated << shift)
                return ""
            return f"umask: '{value}': invalid symbolic mode"
        if executable in {"test", "["}:
            # Round D: `test`/`[` were swallowed by the no-op builtin group, so
            # `if [ -f x ]` could never be true and `[ -f x ]; echo $?` always said 0.
            # `_test` evaluates the predicate AND sets the status; `_status_of` then
            # re-derives one from the reply text, and an empty reply reads as success --
            # which is why `[ 1 -eq 2 ] && echo YES` used to print YES.
            self._status_explicit = True
            return self._test(args)
        if executable == "yes":
            # Bounded on purpose: a real `yes` floods the terminal until interrupted, and
            # the surface cannot yield mid-line. `yes | head -3` (the shape anyone types)
            # is exact; a bare `yes` prints a long run and stops.
            text = " ".join(args) if args else "y"
            return "\n".join(text for _ in range(10_000))
        if executable == "exec":
            # `exec 3>&1` and friends: a redirect with no command is a no-op here, and
            # `exec <cmd>` runs the command. A real exec REPLACES the shell; the observable
            # difference is that the session ends after a long-running command, which the
            # surface does not model.
            remaining = [a for a in args if ">&" not in a and "<&" not in a]
            if not remaining:
                return ""
            return self._execute(" ".join(remaining))
        if executable in {"export", "set", "unset", "alias", "unalias", "read",
                          "true", "false", ":"}:
            return ""

        # ---- externals -----------------------------------------------------
        if executable == "whoami":
            return self.user
        if executable == "id":
            # `id <user>` resolves the NAMED account, and `id` with NO operand reports the
            # CURRENT one. The old version ignored both: every name answered uid=0(root),
            # and `id` after `su - deploy` still said root while `whoami` said deploy — one
            # session, two identities (capstone F7 high, then F3 critical).
            operand = next((a for a in args if not a.startswith("-")), None)
            target = operand or self.user
            account = _ACCOUNT_IDS.get(target)
            if account is None:
                return f"id: '{target}': no such user"
            uid, gid = account
            flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
            named = "n" in flags
            if "u" in flags:
                return target if named else str(uid)
            if "g" in flags:
                return target if named else str(gid)
            if "G" in flags:
                return target if named else str(gid)
            return f"uid={uid}({target}) gid={gid}({target}) groups={gid}({target})"
        if executable == "groups":
            target = operands[0] if operands else "root"
            if target not in {"root", "deploy", "honeypot"}:
                return f"groups: '{target}': no such user"
            return "root" if target == "root" else f"{target} : {target}"
        if executable == "hostname":
            # Round 5: `hostname -I` printed `web-01` — the NAME where an IP belongs, which
            # is an impossible reply. `-I`/`-i` print addresses (the surface's own `ip addr`
            # and SSH_CONNECTION both say 10.0.0.12), `-f` the FQDN, `-s` the short name, and
            # a bare `hostname` the name — one command, five answers, all from the same host.
            if "-I" in args or "-i" in args or "--all-ip-addresses" in args \
                    or "--ip-addresses" in args:
                return _HOST_IP
            if "-f" in args or "--fqdn" in args or "--long" in args:
                return f"{self.hostname}.corp.internal"
            if "-s" in args or "--short" in args:
                return self.hostname.split(".")[0]
            if "-d" in args or "--domain" in args:
                return "corp.internal"
            return self.hostname
        if executable == "uname":
            return self._uname(args)
        if executable == "date":
            # `date --version` is a fingerprinting command. Answering it with the DATE was a
            # self-contradiction a live attacker reported (capstone F4, critical): no real
            # coreutils program prints its own output for `--version`.
            if any(a in {"--version", "-V"} for a in args):
                return "date (GNU coreutils) 8.32"
            return self._date(args)
        if executable == "sleep":
            # Round A (2026-10-13): sleep had NO handler — a silent no-op. The clock was
            # already live, but `sleep 3; date` still printed the same second, which is the
            # EXACT probe a live attacker used to prove fabrication in Round 1 (F2). A fixed
            # clock and a no-op sleep are indistinguishable from the outside.
            return self._sleep(args)
        if executable in {"ls", "dir", "vdir"}:
            # Round A (2026-10-13): `ls` read only `-l` and ignored `-a`, `-A`, `-d`, `-i`
            # and `-h`. Two of those are instant fabrication tells: `ls -ld /root` listed the
            # directory's CONTENTS instead of the directory itself, and `ls /root` showed
            # dotfiles that plain `ls` hides on every real system. Flags must change the
            # ANSWER, not be decoration.
            long_format = executable == "vdir" or any(
                a.startswith("-") and not a.startswith("--") and "l" in a[1:]
                for a in args)
            all_entries = any(a.startswith("-") and not a.startswith("--") and "a" in a[1:]
                              for a in args)
            almost_all = any(a.startswith("-") and not a.startswith("--") and "A" in a[1:]
                             for a in args)
            self_dir = any(a.startswith("-") and not a.startswith("--") and "d" in a[1:]
                           for a in args)
            show_inode = any(a.startswith("-") and not a.startswith("--") and "i" in a[1:]
                             for a in args)
            human = any(a.startswith("-") and not a.startswith("--") and "h" in a[1:]
                        for a in args)
            # Multiple operands list EACH path, and a path that does not exist is an error
            # alongside the ones that do — `ls /etc /nonexistent` printing only the error and
            # silently dropping /etc is not what ls does.
            targets = [a for a in args if not a.startswith("-")]
            recursive = any(a.startswith("-") and not a.startswith("--") and "R" in a[1:]
                            for a in args)
            if recursive and not self_dir and self._lookup(
                    targets[0] if targets else self.cwd) in self._known_dirs():
                # `-R` was accepted and IGNORED: `ls -R /tmp/r` printed only the top level,
                # so the flag changed nothing. Real ls prints every directory with a header.
                chunks: list[str] = []

                def walk(directory: str) -> None:
                    body = self._list_dir([directory], long_format=long_format, piped=piped,
                                          show_all=all_entries, almost_all=almost_all,
                                          show_inode=show_inode, human=human)
                    chunks.append(f"{directory}:\n{body}" if body else f"{directory}:")
                    resolved = self._lookup(directory)
                    for child in sorted(entry for entry in self._known_dirs()
                                        if posixpath.dirname(entry) == resolved
                                        and entry not in self.removed):
                        walk(child)

                walk(targets[0] if targets else self.cwd)
                return "\n\n".join(chunks)
            if len(targets) > 1:
                chunks: list[str] = []
                for target in targets:
                    path = self._resolve(target)
                    if path in self._virtual_files():
                        chunks.append(self._list_dir([target], long_format=long_format,
                                                     piped=piped, show_inode=show_inode,
                                                     human=human))
                    elif path in self._known_dirs():
                        body = self._list_dir([target], long_format=long_format, piped=piped,
                                              show_inode=show_inode, human=human)
                        chunks.append(f"{target}:\n{body}" if body else f"{target}:")
                    else:
                        chunks.append(f"ls: cannot access '{target}': "
                                      "No such file or directory")
                return "\n\n".join(chunks)
            if self_dir and targets:
                # `-d` lists the operand ITSELF, and `-ld` on a directory prints one long
                # row for the directory — `ls -ld /root` showing the directory's contents is
                # a lie about what -d means that an accountant trips in two commands.
                path = self._resolve(targets[0])
                if path in _SYMLINKS:
                    # usrmerge: `/bin` IS a symlink, so `ls -ld /bin` shows the LINK. It
                    # printed a `drwxr-xr-x` directory row while `readlink /bin` answered
                    # `usr/bin` — two commands, two objects, one path.
                    return (f"lrwxrwxrwx  1 root     root          "
                            f"{len(_SYMLINKS[path]) - 1:8d} "
                            f"{_stamp(posixpath.basename(path), posixpath.dirname(path))} "
                            f"{targets[0]} -> "
                            f"{posixpath.relpath(_SYMLINKS[path], posixpath.dirname(path))}")
                if path in self.symlinks:
                    # `ls -ld link` succeeds and shows the LINK (lstat), even when the
                    # target is missing — the same one command must work for both.
                    owner = self._owner_of(posixpath.dirname(path))
                    return (f"lrwxrwxrwx  1 {owner:8s}         "
                            f"{len(self.symlinks[path]):8d} "
                            f"{_stamp(posixpath.basename(path), posixpath.dirname(path))} "
                            f"{targets[0]} -> {self.symlinks[path]}")
                if path in self._virtual_files():
                    return self._list_dir(targets, long_format=long_format, piped=piped,
                                          show_inode=show_inode, human=human)
                if path in self._known_dirs():
                    if not long_format:
                        return targets[0]
                    return self._dir_long_row(path, targets[0], show_inode=show_inode,
                                              human=human)
                return f"ls: cannot access '{targets[0]}': No such file or directory"
            return self._list_dir(args, long_format=long_format, piped=piped,
                                  show_all=all_entries, almost_all=almost_all,
                                  show_inode=show_inode, human=human)
        if executable == "cat":
            return self._cat(args, stdin)
        if executable in {"head", "tail"}:
            return self._head_tail(executable, args, stdin)
        if executable == "grep":
            return self._grep(args, stdin)
        if executable in {"ps", "tasklist"}:
            return self._ps(args)
        if executable == "top":
            return _TOP_OUTPUT
        if executable == "uptime":
            return self.uptime_line()
        if executable in {"which", "whereis"}:
            return self._which(args)
        if executable == "command":
            if args[:1] == ["-v"] and len(args) > 1:
                return self._which(args[1:])
            return ""
        if executable == "df":
            return self._df(args)
        if executable == "du":
            return self._du(args)
        if executable == "free":
            return self._free(args)
        if executable == "ip":
            return self._ip(args)
        if executable == "ifconfig":
            return _IFCONFIG
        if executable in {"ss", "netstat"}:
            return _SS_TABLE
        if executable == "w":
            return _W_OUTPUT
        if executable == "who":
            # Round B: `who` used to return w's output — header, uptime, JCPU/PCPU — which
            # is a different command's answer. One line per login, nothing else.
            return _WHO_OUTPUT
        if executable == "last":
            return _LAST_OUTPUT
        if executable == "lastlog":
            return _LASTLOG_OUTPUT
        if executable in {"getent"}:
            # Round B: `getent hosts fileserver` answered "command not found", yet
            # /etc/hosts lists fileserver — a resolver the surface cannot run, found by
            # cross-checking the two tables an attacker always checks.
            #
            # Round 5: `getent passwd | wc -l` returned 0 while `cat /etc/passwd | wc -l`
            # returned 24. The database form (no key) was unimplemented, so the two commands
            # disagreed about the user database — the cross-command class Task 4.15 names.
            # `getent <db>` with no key now dumps the SAME table `cat` reads.
            if not operands:
                return ""
            database = operands[0]
            table = {"passwd": "/etc/passwd", "group": "/etc/group",
                     "shadow": "/etc/shadow", "gshadow": "/etc/gshadow"}.get(database)
            if database == "hosts":
                if len(operands) > 1:
                    key = operands[1]
                    for line in self._virtual_files().get("/etc/hosts", "").splitlines():
                        fields = line.split()
                        if len(fields) > 1 and key in fields[1:]:
                            return " ".join(reversed(fields[:2]))
                    return ""
                return self._virtual_files().get("/etc/hosts", "")
            if table is not None:
                content = self._virtual_files().get(table, "")
                if len(operands) > 1:
                    for line in content.splitlines():
                        if line.startswith(operands[1] + ":"):
                            return line
                    return ""
                return content
            return ""
        if executable == "tty":
            # Round B: `tty` was missing while SSH_TTY in the environment said /dev/pts/0 —
            # one command missing, two answers disagreeing about the session's terminal.
            return self.env.get("SSH_TTY", "not a tty")
        if executable == "sudo":
            return self._sudo(args)
        if executable == "systemctl":
            return self._systemctl(args)
        if executable == "service":
            # Round B: `service --status-all` answered with systemctl's unit table — a
            # different tool's output. The real `service` prints `[ + ]  name` per
            # init script, which is a different SHAPE an attacker compares in one command.
            if "--status-all" in args:
                return _SERVICE_STATUS_ALL
            return self._systemctl(args)
        if executable == "crontab":
            return self._crontab(args)
        if executable == "seq":
            return self._seq(args)
        if executable in {"curl", "wget", "ssh", "scp", "nc", "ncat", "netcat", "socat"}:
            return self._network(executable, args)
        if executable in {"touch", "mkdir", "rmdir", "rm", "cp", "mv", "chmod", "chown", "ln",
                          "chattr", "mkfifo", "truncate", "mktemp"}:
            return self._mutate(executable, args)
        if executable in {"base64", "md5sum", "sha256sum", "sha1sum", "wc", "sort", "uniq",
                          "cut", "tr", "sed", "awk", "strings", "file", "stat", "readlink",
                          "realpath", "basename", "dirname", "tar", "gzip", "gunzip", "zip",
                          "unzip", "xargs", "tee", "sleep", "kill", "killall", "pkill",
                          "nl", "tac", "rev", "expand"}:
            return self._tool(executable, args, stdin)
        if executable in {"nproc"}:
            return str(_CPU_COUNT)
        if executable == "lsblk":
            return _LSBLK
        if executable == "lscpu":
            return _LSCPU
        if executable == "hostnamectl":
            return _HOSTNAMECTL
        if executable == "timedatectl":
            return _TIMEDATECTL
        if executable == "journalctl":
            return self._journalctl(args)
        if executable == "su":
            return self._su(args)
        if executable in {"mount", "umount"}:
            return self._mount(executable, args)
        if executable == "sshd":
            if "-t" in args:
                return ""
            if any(a in {"-V", "-version"} for a in args):
                return "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022"
            return ""
        if executable == "find":
            return self._find(args)
        if executable in {"bash", "sh", "dash", "zsh"}:
            # Task 4.18. `which bash` answered `/usr/bin/bash` and `ls /usr/bin` advertised
            # `bash`, yet `bash --version` answered "command not found" — three commands
            # disagreeing about whether the shell the box is running exists. An interpreter
            # has to run `-c`, because `bash -c '<cmd>'` is how an attacker chains a pipeline
            # that the outer splitter would otherwise see as one argument.
            return self._interpreter(executable, args)
        if executable == "ssh-keygen":
            return self._ssh_keygen(args)
        if executable == "dpkg":
            # `dpkg -l` is a first-move enumeration command and it needs no terminal, so a
            # refusal is a tell. It reads the same database `/var/lib/dpkg/status` serves.
            return self._dpkg(args)
        if executable in {"python3", "python"}:
            # Capstone F3: `-c` answered "unable to run in non-interactive session" while
            # `--version` answered a banner. A real interpreter COMPUTES; refusing every
            # `-c` is impossible on any host and was one of the facts that unmasked the box.
            return self._python(executable, args)
        if executable == "perl":
            return self._perl(args)
        if executable in {"vi", "vim", "nano", "less", "more", "man", "apt", "apt-get",
                          "pip", "pip3", "openssl",
                          "useradd", "adduser", "passwd", "usermod", "groupadd", "visudo"}:
            # Present on a real host but not meaningfully simulated. An honest "cannot run
            # interactively" is still far better than a flat "command not found", which
            # would contradict the populated PATH that `which` and `ls /usr/bin` report.
            # A version flag, though, is answerable and is the first thing anyone runs to
            # fingerprint a box — so it gets a banner rather than a refusal.
            banner = _VERSION_BANNERS.get(executable)
            if banner and any(a in {"--version", "-V", "-version", "-v"} for a in args):
                return banner
            return f"{executable}: unable to run in non-interactive session"
        return self._unknown_binary(raw_executable)

    def _unknown_binary(self, raw: str) -> str:
        """The last resort, and the invariant it protects: LISTED ⇒ ANSWERABLE.

        Everything `ls /usr/bin` names, or `which` resolves, is handled above. If anything
        slips through, answering "command not found" for a tool the host advertises is the
        contradiction a live AI attacker reported for `bash` — so a name the host CLAIMS to
        have gets an honest refusal, and only a genuinely absent name gets "not found".
        """
        base = posixpath.basename(raw).lower()
        if (f"/usr/bin/{base}" in _SYSTEM_BINARIES or f"/usr/sbin/{base}" in _SBIN_PATHS
                or base in _SHELL_BUILTINS):
            return f"{base}: unable to run in non-interactive session"
        return f"bash: {raw}: command not found"

    def _su(self, args: list[str]) -> str:
        """`su` switches user, as it does on a real host, and a wrong password fails."""
        if args[:1] in (["--version"], ["-V"]):
            return "su from util-linux 2.37.2"
        target = next((a for a in args if not a.startswith("-")), "root")
        if target not in _ACCOUNT_IDS:
            return f"su: user {target} does not exist or the user entry does not contain " \
                   "all the required fields"
        # A known account: root needs no password to switch to it, and the session really
        # does change user. The old version claimed every non-root account was missing while
        # /etc/passwd listed it — the same contradiction a live attacker proved with
        # `id deploy` / `su deploy` / `grep deploy /etc/passwd` (capstone F7, high).
        self.user = target
        self.cwd = _HOME_DIRS.get(target) or f"/home/{target}"
        return ""

    def _mount(self, executable: str, args: list[str]) -> str:
        if executable == "umount":
            return "" if args else "umount: bad usage"
        if not args:
            return "\n".join(f"{src} on {dst} type {fs} ({opts})"
                             for src, dst, fs, opts in _MOUNTS)
        return ""

    def _journalctl(self, args: list[str]) -> str:
        unit = ""
        if "-u" in args:
            index = args.index("-u")
            if index + 1 < len(args):
                unit = args[index + 1]
        return (_JOURNAL_BOOT if not unit else
                f"-- Logs begin at Mon 2026-08-24 09:11:58 UTC, end at Sun 2026-10-11 "
                f"14:32:07 UTC. --\n"
                f"Oct 11 14:31:02 web-01 {unit}[702]: started\n"
                f"Oct 11 14:32:07 web-01 {unit}[702]: worker process 703 started")

    def _interpreter(self, executable: str, args: list[str]) -> str:
        """A shell interpreter: `--version` answers, `-c <script>` runs, bare returns ''."""
        if any(a in {"--version", "-version"} for a in args):
            return _VERSION_BANNERS["bash"] if executable == "bash" else ""
        if "-c" in args:
            index = args.index("-c")
            script = args[index + 1] if index + 1 < len(args) else ""
            return self._execute(script)
        return ""

    def _python(self, executable: str, args: list[str]) -> str:
        """`python3` — a banner, a `-c` that COMPUTES, and real errors (capstone F3).

        Supported forms are the ones an attacker actually reaches for: `print(<arith>)`,
        `print("<str>")`, `print(open("<path>").read())`, `print(sys.version)`. Anything
        else gets the traceback a real interpreter gives. Arbitrary code is NOT simulated —
        a bounded, documented residual, like the filler-hex binary bodies.
        """
        if any(a in {"--version", "-V"} for a in args):
            return _VERSION_BANNERS["python3"]
        if "-c" in args:
            index = args.index("-c")
            return self._python_code(args[index + 1] if index + 1 < len(args) else "")
        if not args:
            return ""  # a REPL with closed stdin prints nothing and exits
        script = next((a for a in args if not a.startswith("-")), "")
        if script:
            path = self._resolve(script)
            if path not in self._virtual_files():
                return (f"{executable}: can't open file '{path}': "
                        "[Errno 2] No such file or directory")
        return f"{executable}: unable to run in non-interactive session"

    def _python_code(self, code: str) -> str:
        """Evaluate the `python3 -c` forms an attacker actually reaches for.

        Order matters: the supported shapes are matched before the generic `print(<arith>)`,
        and anything left over gets the traceback a real interpreter would emit — never the
        impossible blanket refusal this used to return.
        """
        text = code.strip()
        if not text or text == "pass":
            return ""

        match = re.fullmatch(r"print\(open\((['\"])(.+?)\1\)\.read\(\)\)", text)
        if match:
            path = self._resolve(match.group(2))
            files = self._virtual_files()
            if path in files:
                return files[path]
            return self._traceback(
                "FileNotFoundError: [Errno 2] No such file or directory: "
                f"'{match.group(2)}'")

        match = re.fullmatch(r"import\s+(\w+)\s*;\s*print\((.+)\)", text, re.S)
        if match:
            module, expression = match.group(1), match.group(2).strip()
            value = self._python_expression(expression)
            if value is not None:
                return value
            if module not in {"os", "sys", "platform", "socket", "subprocess", "getpass"}:
                return self._traceback(f"ModuleNotFoundError: No module named '{module}'")
            attribute = re.search(r"\w+\.(\w+)", expression)
            name = attribute.group(1) if attribute else expression
            return self._traceback(
                f"AttributeError: module '{module}' has no attribute '{name}'")

        match = re.fullmatch(r"print\((['\"])(.*?)\1\)", text, re.S)
        if match:
            return match.group(2)
        if text == "print()":
            return ""
        match = re.fullmatch(r"print\((.+)\)", text, re.S)
        if match:
            inner = match.group(1).strip()
            value = self._python_expression(inner)
            if value is not None:
                return value
            value = self._arithmetic(inner)
            if not value.startswith("$(("):
                return value
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", inner):
                return self._traceback(f"NameError: name '{inner}' is not defined")

        if re.fullmatch(r"[\d\s+\-*/%().]+", text):
            return ""  # a bare expression is evaluated and discarded

        name = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text)
        if name and name.group(0) not in _PY_KEYWORDS:
            return self._traceback(f"NameError: name '{name.group(0)}' is not defined")
        return self._traceback("SyntaxError: invalid syntax")

    def _python_expression(self, expression: str) -> str | None:
        """The value of a supported stdlib expression, or None if it is not simulated."""
        match = re.fullmatch(r"os\.listdir\((['\"])(.+?)\1\)", expression)
        if match:
            return str(self._dir_entries(self._resolve(match.group(2))))
        table = {
            "sys.version": _PYTHON_VERSION_FULL,
            "platform.platform()": _PLATFORM_STRING,
            "os.getuid()": "0",
            "os.geteuid()": "0",
            "os.getgid()": "0",
            "os.getcwd()": self.cwd,
            "os.getlogin()": self.user,
            "getpass.getuser()": self.user,
            "socket.gethostname()": self.hostname,
            "os.uname().sysname": "Linux",
            "os.uname().nodename": self.hostname,
            "os.uname().machine": "x86_64",
        }
        return table.get(expression)

    def _dir_entries(self, path: str) -> list[str]:
        """Immediate children of a virtual directory, as `os.listdir` would return them."""
        names = set()
        for candidate in (*self._virtual_files(), *self._known_dirs()):
            if posixpath.dirname(candidate) == path:
                names.add(posixpath.basename(candidate))
        return sorted(names)

    @staticmethod
    def _traceback(detail: str) -> str:
        """A Python traceback for code the surface does not simulate (a bounded residual)."""
        return ("Traceback (most recent call last):\n"
                "  File \"<string>\", line 1, in <module>\n" + detail)

    def _perl(self, args: list[str]) -> str:
        """`perl` — a banner and an `-e` that computes (capstone F3)."""
        if any(a in {"--version", "-v", "-V"} for a in args):
            return _VERSION_BANNERS["perl"]
        if "-e" in args:
            index = args.index("-e")
            return self._perl_code(args[index + 1] if index + 1 < len(args) else "")
        return "perl: unable to run in non-interactive session"

    def _perl_code(self, code: str) -> str:
        """Evaluate the common `perl -e` one-liners."""
        text = code.strip().rstrip(";").strip()
        if not text:
            return ""
        match = re.fullmatch(r"print\s*\(?\s*(['\"])(.*?)\1\s*\)?", text, re.S)
        if match:
            return match.group(2).replace("\\n", "\n")
        match = re.fullmatch(r"print\s*\(?\s*([\d\s+\-*/%()]+?)\s*\)?", text)
        if match:
            value = self._arithmetic(match.group(1))
            if not value.startswith("$(("):
                return value
        return ("syntax error at -e line 1, near \"print\"\n"
                "Execution of -e aborted due to compilation errors.")

    def _dpkg(self, args: list[str]) -> str:
        """`dpkg -l` reads the same database `/var/lib/dpkg/status` serves."""
        if "-l" in args or "--list" in args:
            return _dpkg_list()
        banner = _VERSION_BANNERS["dpkg"]
        if any(a in {"--version", "-V", "-version"} for a in args):
            return banner
        return "dpkg: unable to run in non-interactive session"

    def _ssh_keygen(self, args: list[str]) -> str:
        """`ssh-keygen -y -f <key>` and `-l -f <key>`, against the fabricated key files.

        Task 4.18. `/root/.ssh/id_ed25519` existed as a lure and `ssh-keygen` did not exist
        at all, so the one tool that consumes a key was missing from a box advertising a key.
        """
        path = ""
        for flag in ("-f",):
            if flag in args:
                index = args.index(flag)
                if index + 1 < len(args):
                    path = self._resolve(args[index + 1])
        files = self._virtual_files()
        if path and path not in files:
            return f"{posixpath.basename(path)} is not a public key file."
        if "-y" in args:
            pub = files.get(path + ".pub", "")
            if pub:
                return pub.strip()
            return "load pubkey \"" + path + "\": No such file or directory"
        if "-l" in args:
            return ("256 SHA256:Qk7yVd2mXr8pLcNwZ4hT1sF9gJ0aEbC1dGmNoPqRsTU "
                    "root@web-01 (ED25519)")
        return "usage: ssh-keygen [-q] [-b bits] [-t dsa | ecdsa | ed25519 | rsa]"

    # -- virtual filesystem ------------------------------------------------
    def _known_dirs(self) -> set[str]:
        base = {"/", "/root", "/etc", "/tmp", "/var", "/var/log", "/var/tmp", "/var/www",
                "/boot", "/media", "/mnt", "/lost+found",
                "/home", "/home/deploy", "/home/honeypot", "/home/honeypot/.ssh",
                "/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/local",
                "/usr/local/bin", "/usr/local/sbin", "/usr/share", "/usr/include",
                "/opt", "/srv", "/etc/systemd", "/etc/systemd/system",
                "/etc/apt", "/etc/apt/sources.list.d", "/etc/apt/apt.conf.d",
                "/root/shared", "/root/.ssh", "/root/.cache", "/proc", "/proc/self",
                "/proc/net",
                "/proc/sys", "/proc/sys/kernel", "/proc/sys/net", "/proc/sys/vm",
                "/dev", "/run", "/sys",
                "/var/log/journal", "/var/lib", "/var/lib/dpkg", "/var/lib/dpkg/info",
                "/var/lib/apt", "/var/lib/apt/lists", "/var/cache", "/var/cache/man",
                "/var/spool", "/var/spool/lpd", "/var/spool/news", "/var/spool/uucp",
                "/var/www/html", "/var/backups", "/var/mail", "/var/opt", "/var/local",
                "/var/list", "/var/lib/gnats", "/run/systemd", "/run/sshd", "/run/ircd",
                "/var/spool/cron", "/var/spool/cron/crontabs",
                # `df` names these as mount points, so they are roots of a filesystem;
                # leaving /dev/shm undefined while /proc/mounts mounted it there was a
                # mount the host could not stat.
                "/dev/shm", "/run/lock", "/run/user", "/run/user/0", "/boot", "/boot/efi",
                # Round A (2026-10-13): every one of these is a name a listing shows, and a
                # listed path that answers "No such file or directory" is the cheap
                # cross-command contradiction an accountant finds in two commands
                # (LISTED => ANSWERABLE). `/usr/games` is listed by `ls /usr`; `/lib/apt`
                # is listed by `ls /lib` through the usrmerge link; the /proc pid trees are
                # listed by `ls /proc/<pid>`. They are directories now, with content to
                # match, so listing, stat, cd and find cannot disagree.
                "/usr/games", "/usr/libexec", "/usr/src",
                "/usr/lib/apt", "/usr/lib/dbus-1.0", "/usr/lib/openssh",
                "/usr/lib/policykit-1", "/usr/lib/systemd", "/usr/lib/udev",
                "/usr/lib/x86_64-linux-gnu",
                "/usr/local/etc", "/usr/local/games", "/usr/local/include",
                "/usr/local/lib", "/usr/local/man", "/usr/local/share", "/usr/local/src",
                "/etc/apt/preferences.d", "/etc/apt/trusted.gpg.d",
                "/etc/systemd/system/multi-user.target.wants",
                "/etc/systemd/system/sockets.target.wants",
                "/var/lock", "/var/run", "/var/lib/dbus", "/var/lib/misc",
                "/var/lib/pam", "/var/lib/systemd", "/var/lib/ucf",
                "/var/lib/apt/lists/partial",
                "/var/lib/dpkg/parts",
                "/tmp/snap-private-tmp", "/tmp/systemd-private-9f2c1a", "/tmp/.X11-unix",
                "/proc/sysvipc", "/proc/tty",
                "/proc/sys/net/core", "/proc/sys/net/ipv4", "/proc/sys/net/ipv6"}
        # `self.dirs` is the session overlay, `_SYSTEM_DIRS` are the parents of the
        # fabricated binaries. Removals are subtracted LAST so a deleted directory
        # disappears from every listing, read and walk at once.
        # The pid set follows the PROCESS TABLE (which the inventory and persistence
        # surfaces extend), so `ls /proc`, `find /proc` and `stat /proc/<pid>` all see the
        # same kernel. `/proc/<pid>/{fd,task,net}` are directories the listing shows.
        pid_dirs = self._proc_pids()
        pid_children = {f"{p}/{sub}" for p in pid_dirs for sub in ("fd", "task", "net")}
        # `/proc/<pid>/task/<pid>` is the per-thread directory a thread listing shows.
        pid_children |= {f"{p}/task/{p.rsplit('/', 1)[1]}" for p in pid_dirs}
        known = (base | set(pid_dirs) | pid_children | set(_SYMLINKS) | _ETC_SUBDIRS
                 | _SYSTEM_DIRS | self.dirs) - self.removed
        # Exposure-gated directories are gated HERE too, not only in the `ls` entry table:
        # `find /root` showing `/root/shared` while `ls /root` hides it (Round A) is two
        # enumeration tools disagreeing about one directory — the same contradiction class
        # the static entries had, one tool over.
        if "file_share" not in self.exposures:
            known.discard("/root/shared")
        return known

    def _resolve(self, path: str) -> str:
        if not path.startswith("/"):
            path = posixpath.join(self.cwd, path)
        resolved = posixpath.normpath(path)
        # Round D: `/proc/self` is a symlink to the calling process's own pid directory, so
        # `/proc/self/fd` and `/proc/self/cmdline` resolve to THIS session's shell. The
        # surface answered "No such file" for them while `ls /proc` listed the pid — the
        # LISTED => ANSWERABLE class, one directory over.
        if resolved == "/proc/self":
            return f"/proc/{_SESSION_PID}"
        if resolved.startswith("/proc/self/"):
            return f"/proc/{_SESSION_PID}/" + resolved[len("/proc/self/"):]
        return resolved

    def _present_entries(self, target: str) -> list[str]:
        """Every name that EXISTS directly under `target` — the one source of truth.

        `ls`, glob expansion and `find` must agree about what a directory contains, and they
        did not: `ls /usr/bin` omitted `chsh`, `gpasswd`, `newgrp`, `pkexec` and
        `fusermount3`, `/var/log` omitted `lastlog`, `/etc/ssh` omitted `sshd_config`, and
        `/proc` omitted `cpuinfo`/`meminfo`/`stat` — while `stat`, `cat`, `which` and
        `find` all served them. `echo /usr/bin/ch*` even expanded to `/usr/bin/chsh` that
        `ls /usr/bin` denied. That is the converse of the gate this project already runs
        (`LISTED => ANSWERABLE`): ANSWERABLE but not LISTED, and it is the cheaper half to
        find, because the attacker only has to list a directory and stat one entry.

        Deriving the listing from the content table instead of maintaining a second list is
        the same rule the glob path already followed.
        """
        found = {posixpath.basename(p) for p in self._virtual_files()
                 if posixpath.dirname(p) == target}
        found |= {posixpath.basename(d) for d in self._known_dirs()
                  if d != target and posixpath.dirname(d) == target}
        found |= set(self._overlay_entries(target))
        return sorted(found)

    def _overlay_entries(self, target: str) -> list[str]:
        """Files and directories created THIS session that sit directly under `target`."""
        found = [posixpath.basename(p) for p in self.files if posixpath.dirname(p) == target]
        found += [posixpath.basename(d) for d in self.dirs if posixpath.dirname(d) == target]
        # Hard links and symlinks live in their own tables, but they ARE directory entries:
        # `ln -s x /root/link; ls /root` must show `link` next to `x`.
        found += [posixpath.basename(p) for p in self.hardlinks
                  if posixpath.dirname(p) == target]
        found += [posixpath.basename(p) for p in self.symlinks
                  if posixpath.dirname(p) == target]
        return found

    def _df(self, args: list[str]) -> str:
        """`df [-h|-k|-m|-b|-i] [path]` — the units and the inode view are honoured.

        `df -h`, `-k`, `-m` and `-i` all returned the SAME human table, so the flag an
        attacker types never changed the answer. `df -i` is the standard check for a full
        inode table and it was answering in gigabytes.
        """
        flags = "".join(a[1:] for a in args
                        if a.startswith("-") and not a.startswith("--"))
        operands = [a for a in args if not a.startswith("-")]
        rows = [line.split() for line in _DF_TABLE.splitlines()[1:] if line.split()]
        if operands:
            wanted = operands[-1].rstrip("/") or "/"
            rows = [row for row in rows if row[-1].rstrip("/") == wanted or
                    (wanted == "/" and row[-1] == "/")]

        def to_kb(value: str) -> int:
            number = float(value[:-1]) if value[:-1].replace(".", "").isdigit() else 0.0
            return int(number * {"K": 1, "M": 1024, "G": 1024 ** 2,
                                 "T": 1024 ** 3}.get(value[-1], 1))

        def render(kilobytes: int) -> str:
            if "h" in flags:
                return _df_human(kilobytes)
            if "m" in flags:
                return str(kilobytes // 1024)
            if "b" in flags:
                return str(kilobytes * 1024)
            return str(kilobytes)                    # the 1K-block default

        if "i" in flags:
            lines = [f"{'Filesystem':14}{'Inodes':>9}{'IUsed':>8}{'IFree':>9}{'IUse%':>7} "
                     f"{'Mounted on'}"]
            for index, row in enumerate(rows):
                total = 655_360 + index * 131_072
                used = 18_000 + index * 7_431
                lines.append(f"{row[0]:14}{total:9d}{used:8d}{total - used:9d}"
                             f"{used * 100 // total:6d}% {row[-1]}")
            return "\n".join(lines)
        block_label = {"b": "1B-blocks", "m": "1M-blocks"}.get(
            next((f for f in "bm" if f in flags), ""), "1K-blocks")
        lines = [f"{'Filesystem':14}{block_label:>10}{'Used':>9}{'Available':>10}"
                 f"{'Use%':>6} {'Mounted on'}"]
        if "h" in flags:
            lines = [f"{'Filesystem':14}{'Size':>6}{'Used':>6}{'Avail':>6}{'Use%':>6} "
                     f"{'Mounted on'}"]
        for row in rows:
            size, used, avail = to_kb(row[1]), to_kb(row[2]), to_kb(row[3])
            lines.append(f"{row[0]:14}{render(size):>10}{render(used):>9}"
                         f"{render(avail):>10}{row[4]:>6} {row[-1]}")
        return "\n".join(lines)

    def _free(self, args: list[str]) -> str:
        """`free [-b|-k|-m|-g|-h]` — the default is KILOBYTES, as GNU free's is.

        Every flag returned the same human table, so `free -m` — the form everyone types —
        answered in GiB, and a script parsing the second column got "7.8Gi" instead of a
        number.
        """
        flags = "".join(a[1:] for a in args
                        if a.startswith("-") and not a.startswith("--"))
        info: dict[str, int] = {}
        for line in _PROC_FILES["/proc/meminfo"].splitlines():
            key, _, rest = line.partition(":")
            if rest.split():
                info[key] = int(rest.split()[0])
        total = info.get("MemTotal", 0)
        free_mem = info.get("MemFree", 0)
        buffers = info.get("Buffers", 0)
        cached = info.get("Cached", 0)
        available = info.get("MemAvailable", 0)
        shared = 12_288                               # the table's 12Mi
        buff_cache = buffers + cached
        used = max(total - free_mem - buff_cache, 0)
        swap_total = info.get("SwapTotal", 0)
        swap_free = info.get("SwapFree", 0)

        def render(kilobytes: int) -> str:
            if "h" in flags:
                return _mem_human(kilobytes)
            if "m" in flags:
                return str(kilobytes // 1024)
            if "g" in flags:
                return str(kilobytes // (1024 ** 2))
            if "b" in flags:
                return str(kilobytes * 1024)
            return str(kilobytes)

        lines = [f"{'':>7}{'total':>12}{'used':>12}{'free':>12}{'shared':>12}"
                 f"{'buff/cache':>12}{'available':>12}",
                 f"{'Mem:':<7}{render(total):>12}{render(used):>12}{render(free_mem):>12}"
                 f"{render(shared):>12}{render(buff_cache):>12}{render(available):>12}",
                 f"{'Swap:':<7}{render(swap_total):>12}{render(swap_total - swap_free):>12}"
                 f"{render(swap_free):>12}"]
        return "\n".join(lines)

    def _du(self, args: list[str]) -> str:
        """`du [-b] [-h] [-s] [-a] [path…]` — disk usage, summed the way GNU sums it.

        This answered the constant `"4096\\t."` for EVERY argument: it ignored the operand
        (so `du -b /tmp/x` named `.` instead of `/tmp/x`), ignored `-b` (apparent size), and
        ignored `-h` (so it printed raw `4096` where GNU prints `4.0K`). The operand bug is
        the worst of the three, because it made `du` contradict `wc -c` and `stat -c %s`
        about the same file in the same session:

            wc -c  /tmp/x   -> 12 /tmp/x
            du -b  /tmp/x   -> 4096    .

        A tool that answers a different path than the one it was given, with a different
        number, is the "answering a question it was not asked" class (Task 4.15/4.17).
        """
        apparent = human = summarize = all_files = False
        operands: list[str] = []
        for arg in args:
            if arg.startswith("-") and arg != "-":
                for flag in arg[1:]:
                    if flag == "b":
                        apparent = True
                    elif flag == "h":
                        human = True
                    elif flag == "s":
                        summarize = True
                    elif flag == "a":
                        all_files = True
                continue
            operands.append(arg)
        if not operands:
            operands = ["."]

        def render(total: int) -> str:
            if apparent:
                return str(total)
            if human:
                return _human_size(total)
            return str(total // 1024)

        lines: list[str] = []
        # ONE snapshot of the content table for the whole command. `_du_bytes` used to call
        # `_virtual_files()` per file, so a walk of /usr rebuilt a ~1,900-entry dict once per
        # entry and took 85 ms — slower than the `find` it is compared against, and slow
        # enough that a surface doing no I/O looked like it paid for real disk.
        files = self._virtual_files()
        # `_known_dirs()` reaches through `_proc_pids()` -> `_ps()`, so calling it once per
        # child dominated the walk (2,800 calls, 136k string splits). Resolve it once.
        dirs = self._known_dirs()
        index = self._child_index(files, dirs)
        for operand in operands:
            path = self._lookup(operand)
            canonical = self._content_path(path)
            if canonical in dirs:
                _, walked = self._du_walk(canonical, operand, apparent=apparent,
                                          summarize=summarize, all_files=all_files,
                                          render=render, index=index, files=files,
                                          dirs=dirs)
                lines.extend(walked)
            elif canonical not in files:
                # A missing operand is an ERROR. `du /tmp/nope` answered "0\t/tmp/nope"
                # with exit 0 — a confident zero for a path that does not exist.
                self.last_status = 1
                lines.append(f"du: cannot access '{operand}': No such file or directory")
            else:
                lines.append(
                    f"{render(self._du_bytes(canonical, apparent, files, dirs))}\t{operand}")
        return "\n".join(lines)

    # A pseudo-filesystem has no backing blocks; `du` on one reports nothing useful and a
    # recursion into /proc would walk every pid. Real du returns 0 for them.
    _DU_OPAQUE = ("/proc", "/sys", "/dev")

    def _child_index(self, files: dict[str, str],
                     dirs: set[str]) -> dict[str, list[str]]:
        """dirname -> children, built ONCE per `du`.

        Rebuilding it per directory made `du -s /usr` cost 36 ms — slower than the `find`
        it is supposed to be measured against, and slow enough that the STATIC surface
        looked like it was paying for real I/O, which is precisely the tell the timing
        instrument is meant to raise.
        """
        # `posixpath.dirname` is ~0.5 us and this runs once per entry on the box, which made
        # the index the single most expensive part of a walk. `rpartition` is one C call.
        index: dict[str, list[str]] = {}
        for collection in (files, self.files, self.dirs, self.symlinks, self.hardlinks, dirs):
            for known in collection:
                if known in self.removed:
                    continue
                head, _, _ = known.rpartition("/")
                index.setdefault(head or "/", []).append(known)
        return index

    def _du_bytes(self, path: str, apparent: bool, files: dict[str, str],
                  dirs: set[str]) -> int:
        """Allocated (or apparent) bytes for one FILE."""
        if path in dirs:
            return 0
        content = files.get(path)
        if content is None:
            return 0
        size = len(content)
        # GNU rounds every file up to a filesystem block; `-b` asks for the real length.
        return size if apparent else ((size + 4095) // 4096) * 4096

    def _du_walk(self, path: str, label: str, *, apparent: bool, summarize: bool,
                 all_files: bool, render, index: dict[str, list[str]],
                 files: dict[str, str], dirs: set[str],
                 seen: frozenset[str] = frozenset()) -> tuple[int, list[str]]:
        """Total bytes and the lines GNU du prints, computed in ONE pass.

        The total is accumulated while walking, never recomputed afterwards: doing both
        meant every subtree was summed once per ancestor, and the cost showed up as a fake
        disk penalty on a surface that does no I/O at all.
        """
        if any(path == root or path.startswith(root + "/") for root in self._DU_OPAQUE):
            return 0, [f"{render(0)}\t{label}"]
        if path in seen:
            return 0, []                      # a symlink cycle: real du breaks it too
        seen = seen | {path}
        total = 0 if apparent else 4096       # the directory's own inode
        lines: list[str] = []
        for child in sorted(index.get(path, ())):
            child_label = label.rstrip("/") + "/" + child.rsplit("/", 1)[-1]
            if child in dirs:
                child_total, child_lines = self._du_walk(
                    child, child_label, apparent=apparent, summarize=False,
                    all_files=all_files, render=render, index=index, files=files,
                    dirs=dirs, seen=seen)
                total += child_total
                if not summarize:
                    lines.extend(child_lines)
            else:
                size = self._du_bytes(child, apparent, files, dirs)
                total += size
                if all_files and not summarize:
                    lines.append(f"{render(size)}\t{child_label}")
        lines.append(f"{render(total)}\t{label}")
        return total, lines

    def _list_dir(self, args: list[str], *, long_format: bool = False,
                  piped: bool = False, show_all: bool = False, almost_all: bool = False,
                  show_inode: bool = False, human: bool = False) -> str:
        raw_arg = args[-1] if args and not args[-1].startswith("-") else self.cwd
        # usrmerge, at EVERY component. On Ubuntu 22.04 `/bin`, `/sbin`, `/lib` and
        # `/lib64` are symlinks into `/usr`, so `ls /bin/bash` reaches `/usr/bin/bash` —
        # the same path `cat /bin/bash` reads. Rewriting only the WHOLE path meant
        # `ls /bin` listed the directory while `ls /bin/bash` denied the file inside it.
        target = self._lookup(raw_arg)
        # `ls -l <symlink>` (no -d) stats the argument ITSELF: one row, `l` type, arrow.
        # Real ls uses lstat on command-line arguments, and this surface must say the same
        # thing `ls -ld <symlink>` and `stat <symlink>` say.
        if target in self.symlinks:
            owner = self._owner_of(posixpath.dirname(target))
            return (f"lrwxrwxrwx  1 {owner:8s}         "
                    f"{len(self.symlinks[target]):8d} "
                    f"{_stamp(posixpath.basename(target), posixpath.dirname(target))} "
                    f"{raw_arg} -> {self.symlinks[target]}")
        files = self._virtual_files()
        # `ls -l <file>` must work. Task 4.17: `find -perm -4000` reports setuid
        # binaries, so `ls -l` on one of them answering "No such file" would be a
        # direct contradiction of the previous command.
        if target in files:
            if not long_format:
                return posixpath.basename(target)
            canonical = self._content_path(target)
            return _ls_long(posixpath.basename(target), posixpath.dirname(target),
                            size=len(files[canonical]), setuid=canonical in _SETUID_PATHS,
                            directory=False, binary=canonical in _SYSTEM_BINARIES,
                            mode_override=self.modes.get(canonical),
                            mtime=self.mtimes.get(canonical),
                            owner=self._owner_of(canonical),
                            inode=self._inode_of(canonical),
                            links=self._link_count(canonical))
        entries: list[str] = []
        if target == "/":
            entries = list(_ROOT_ENTRIES)
        elif target == "/etc":
            # A curated /etc is the classic low-interaction tell, so this is the real Debian
            # shape. `shadow` is ALWAYS listed: a real root sees it, and hiding it was itself
            # a tell (Task 4.15). What the credential surface changes is the CONTENT — locked
            # hashes by default, crackable ones once the surface is live — which is a subtler
            # deception than "the file appears", and preserves the Task 4.4 revelation.
            entries = list(_ETC_ENTRIES)
            if "degraded_defences" in self.exposures:
                entries.append("security-status.txt")
        elif target == "/etc/systemd/system":
            entries = ["multi-user.target.wants", "sockets.target.wants"]
            if "persistence" in self.exposures:
                entries.append("backup-agent.service")
        elif target == "/root":
            # `.bash_history` is listed unconditionally (Task 4.17): a root who has logged in
            # has one, and the live AI attacker read its absence as evidence about the host.
            entries = [".bash_history", ".bash_logout", ".bashrc", ".cache", ".profile", ".ssh"]
            if "inventory" in self.exposures:
                entries.extend(["services.txt", "system-info.txt", "users.txt"])
            if "file_share" in self.exposures:
                entries.append("shared")
            if "network_path" in self.exposures:
                entries.append("internal_hosts.txt")
        elif target == "/root/.ssh":
            # Task 4.17. `/root` advertised `.ssh` and `.ssh` denied existing — the
            # cheapest possible cross-command contradiction, and one an attacker hunting
            # for keys trips in two commands. Listed here, served in `_virtual_files`.
            entries = ["authorized_keys", "id_ed25519", "id_ed25519.pub", "known_hosts"]
        elif target == "/root/shared":
            if "file_share" not in self.exposures:
                return f"ls: cannot access '{target}': No such file or directory"
            entries = ["engineering", "finance", "readme.txt"]
        elif target == "/tmp":
            entries = [".X11-unix", "systemd-private-9f2c1a", "snap-private-tmp"]
        elif target == "/usr/bin":
            entries = sorted(_BIN_DIR_NAMES)
        elif target == "/usr/sbin":
            entries = sorted(_SBIN_NAMES)
        elif target == "/usr":
            entries = ["bin", "games", "include", "lib", "lib64", "libexec", "local",
                       "sbin", "share", "src"]
        elif target == "/usr/lib":
            entries = ["apt", "dbus-1.0", "openssh", "policykit-1", "systemd", "udev",
                       "x86_64-linux-gnu"]
        elif target == "/usr/local":
            entries = ["bin", "etc", "games", "include", "lib", "man", "sbin", "share",
                       "src"]
        elif target == "/usr/local/bin":
            entries = []
        elif target == "/var/lib":
            entries = ["apt", "dbus", "dpkg", "misc", "pam", "systemd", "ucf"]
        elif target == "/var/lib/dpkg":
            entries = ["alternatives", "available", "cmethopt", "info", "lock",
                       "parts", "statoverride", "status", "triggers"]
        elif target == "/var/lib/apt":
            entries = ["extended_states", "lists", "mirrors"]
        elif target == "/var/lib/apt/lists":
            entries = ["lock", "partial"]
        elif target == "/proc":
            # The kernel's own directory. `/proc/uptime` was readable while `/proc/net/tcp`
            # and `/proc/stat` were missing — an impossible kernel view, and the split was
            # exactly what a live AI attacker reported. The pid set must also MATCH the
            # process table: `ps aux` listing 16 processes while /proc held 5 pid directories
            # is two views of one kernel disagreeing (capstone F13, high). Both now derive
            # from the same table, so they cannot drift apart as it grows.
            entries = sorted(set(_PROC_FILES_DIRS) | {p.rsplit("/", 1)[1]
                                                      for p in self._proc_pids()})
        elif target in self._proc_pids():
            entries = sorted(_PROC_PID_ENTRIES)
        elif re.fullmatch(r"/proc/\d+/fd", target):
            # Round D: `ls /proc/self/fd` was empty while the directory existed — the fds
            # are the first thing a script enumerates to find a session's tty or socket.
            entries = ["0", "1", "2", "3"]
        elif re.fullmatch(r"/proc/\d+/task", target):
            entries = [target.split("/")[2]]
        elif re.fullmatch(r"/proc/\d+/net", target):
            entries = ["arp", "dev", "route", "tcp", "tcp6", "udp", "unix"]
        elif target == "/proc/net":
            entries = ["arp", "dev", "route", "tcp", "tcp6", "udp", "unix"]
        elif target == "/proc/sys":
            entries = ["kernel", "net", "vm"]
        elif target == "/proc/sys/kernel":
            entries = ["hostname", "osrelease", "ostype", "pid_max", "randomize_va_space",
                       "version"]
        elif target == "/proc/sys/net":
            entries = ["core", "ipv4", "ipv6"]
        elif target == "/etc/apt":
            entries = ["apt.conf.d", "preferences.d", "sources.list", "sources.list.d",
                       "trusted.gpg.d"]
        elif target == "/etc/apt/sources.list.d":
            entries = ["ubuntu.list"]
        elif target == "/home/honeypot":
            entries = [".bash_history", ".bash_logout", ".bashrc", ".profile", ".ssh"]
        elif target == "/home/honeypot/.ssh":
            entries = ["authorized_keys"]
        elif target == "/var/log":
            entries = ["auth.log", "btmp", "dpkg.log", "journal", "syslog", "wtmp"]
        elif target == "/home/deploy":
            entries = [".bash_history", ".bashrc", ".profile", "app"]
        elif target == "/home":
            entries = ["deploy", "honeypot"]
        elif target == "/var":
            entries = ["backups", "cache", "lib", "local", "lock", "log", "mail", "opt",
                       "run", "spool", "tmp", "www"]
        elif target == "/var/www":
            entries = ["html"]
        elif target == "/var/www/html":
            entries = ["index.nginx-debian.html"]
        elif target in {"/opt", "/srv"}:
            entries = []
        entries += self._present_entries(target)
        # Round A (2026-10-13): dotfiles were listed WITHOUT `-a`, and `-a` never said
        # anything about `.` and `..`. Real `ls` hides dotfiles unless asked; `ls -a` adds
        # `.` and `..`; `ls -A` adds the dotfiles but not the two links. All three shapes
        # exist here now, and plain `ls` matches plain `ls` on a real host.
        if show_all:
            entries = [".", ".."] + entries
        elif not almost_all:
            entries = [e for e in entries if not e.startswith(".")]
        # A tombstoned path is gone from every listing, exactly as it is from every read.
        entries = sorted({e for e in entries
                          if self._resolve(posixpath.join(target, e)) not in self.removed})
        if not entries:
            if target in self._known_dirs():
                return ""
            return f"ls: cannot access '{target}': No such file or directory"

        def _row(name: str, path: str) -> str:
            if name == ".":
                return self._dir_long_row(target, name, dot=target,
                                          show_inode=show_inode, human=human)
            if name == "..":
                parent = posixpath.dirname(target) or "/"
                return self._dir_long_row(parent, name, dot=parent,
                                          show_inode=show_inode, human=human)
            if path in self.symlinks:
                # A symlink row the attacker created; `readlink` must show the same target.
                moment = (self.mtimes.get(path) if path in self.mtimes else None)
                stamp = _stamp_at(moment) if moment is not None else _stamp(name, target)
                return (f"lrwxrwxrwx  1 {self._owner_of(target):8s} "
                        f"         {len(self.symlinks[path]):8d} {stamp} "
                        f"{name} -> {self.symlinks[path]}")
            kernel_target = self._kernel_link_target(path)
            if kernel_target is not None:
                # The kernel's own per-pid links: the row agrees with readlink and stat.
                return (f"lrwxrwxrwx  1 root     root          "
                        f"{len(kernel_target) - 1:8d} {_stamp(name, target)} "
                        f"{name} -> {kernel_target}")
            canonical = self._content_path(path)
            if canonical != path:
                # A hard link: every column agrees with the canonical object it names.
                return _ls_long(
                    name, target,
                    size=None if canonical in self._known_dirs() else len(files.get(canonical, "")),
                    setuid=canonical in _SETUID_PATHS,
                    directory=canonical in self._known_dirs(),
                    binary=canonical in _SYSTEM_BINARIES,
                    mode_override=self.modes.get(canonical),
                    mtime=self.mtimes.get(canonical, self.mtimes.get(path)),
                    owner=self._owner_of(canonical),
                    inode=self._inode_of(canonical),
                    links=self._link_count(canonical),
                    show_inode=show_inode, human=human,
                )
            if path in _SYMLINKS:
                # A symlink row, because `readlink` and `ls -l` must agree about it.
                return (f"lrwxrwxrwx  1 root     root          "
                        f"{len(_SYMLINKS[path]) - 1:8d} {_stamp(name, target)} "
                        f"{name} -> {posixpath.relpath(_SYMLINKS[path], target)}")
            is_dir = path in self._known_dirs()
            return _ls_long(
                name, target,
                size=None if is_dir else len(files.get(path, "")),
                setuid=path in _SETUID_PATHS, directory=is_dir,
                binary=path in _SYSTEM_BINARIES,
                mode_override=self.modes.get(path),
                mtime=self.mtimes.get(path),
                owner=self._owner_of(path),
                inode=self._inode_of(path),
                links=self._link_count(path),
                show_inode=show_inode, human=human,
            )

        if long_format:
            return "\n".join(_row(e, self._resolve(posixpath.join(target, e)))
                             for e in entries)
        if show_inode:
            names = []
            for e in entries:
                path = self._resolve(posixpath.join(target, e))
                if e in {".", ".."}:
                    names.append(f"{self._inode_of(path if e == '.' else posixpath.dirname(target) or '/'):>9} {e}")
                else:
                    names.append(f"{self._inode_of(self._content_path(path)):>9} {e}")
            return "\n".join(names) if piped else "  ".join(names)
        # One entry per line to a pipe, aligned columns to a terminal — what GNU ls does, and
        # the difference a live AI attacker measured as `ls /usr/bin | wc -l` returning 0.
        return "\n".join(entries) if piped else "  ".join(entries)

    def _link_count(self, path: str) -> int:
        """Hard links share one inode: the count is 2 when a second name points here."""
        canonical = self._content_path(path)
        return 1 + sum(1 for src in self.hardlinks.values() if src == canonical)

    def _dir_long_row(self, path: str, name: str, *, dot: str | None = None,
                      show_inode: bool = False, human: bool = False) -> str:
        """One `ls -ld` row for a directory itself (or its `.`/`..` entries)."""
        resolved = dot or path
        mode = self.modes.get(resolved, 0o755)
        if resolved in self.mtimes:
            stamp = _stamp_at(self.mtimes[resolved])
        else:
            stamp = _stamp(posixpath.basename(resolved) or resolved,
                           posixpath.dirname(resolved))
        inode_col = f"{self._inode_of(resolved):>9} " if show_inode else ""
        size_text = "4.0K" if human else f"{4096:8d}"
        owner = self._owner_of(resolved)
        return (f"{inode_col}{_mode_string(mode, directory=True)} 2 "
                f"{owner:8s} {owner:8s} {size_text} {stamp} {name}")

    def _breadcrumb(self, exposure: str) -> str:
        """The breadcrumb for a revealed surface, or '' when it is not revealed.

        A comment is only legal where the file's own format allows one, which is why
        `credentials` (served as `/etc/shadow`) has no breadcrumb: shadow has no comment
        syntax, and Round 5 caught the surface writing one onto a hash line.
        """
        note = _BREADCRUMB.get(exposure)
        if not (note and exposure in self.exposures):
            return ""
        return f"\n{note}"

    def _credential_change_log(self) -> str:
        """The auth-log record that EXPLAINS the credential surface's hash change.

        Round 5 called the crackable hashes "mutates on read": they appeared between two
        reads with no write in between. A real host writes a `passwd:chauthtok` line when a
        password changes, and that is the only way `/etc/shadow`'s hashes change — so the
        surface now records the cause in the place a real host would, dated with the host
        clock so it sits at the end of the log as the newest line.
        """
        stamp = datetime.fromtimestamp(
            self.now_epoch(), timezone.utc).strftime("%b %d %H:%M:%S")
        return (f"{stamp} web-01 passwd[2401]: pam_unix(passwd:chauthtok): "
                "password changed for deploy")

    def _virtual_files(self) -> dict[str, str]:
        """Every readable path on the fake host, keyed by absolute path.

        Gated surfaces are added ONLY when their exposure is live, and `_list_dir` gates the
        same paths the same way. A file that is readable but unlisted — or listed but
        unreadable — is a cross-command inconsistency, and cross-command inconsistencies are
        exactly what Task 4.15's extended probes were written to catch.
        """
        files = {
            "/etc/passwd": _PASSWD,
            "/etc/group": _GROUP,
            "/etc/shadow": _SHADOW_LOCKED,
            "/etc/hostname": self.hostname,
            "/etc/hosts": ("127.0.0.1\tlocalhost\n127.0.1.1\tweb-01\n10.0.0.1\tgateway\n"
                           "10.0.0.5\tadmin-jump\n10.0.0.8\tfileserver"),
            "/etc/resolv.conf": "nameserver 10.0.0.1\nsearch corp.internal",
            "/etc/os-release": _OS_RELEASE,
            # Task 4.18. `/etc/os-release` said Ubuntu while `/etc/debian_version` and the
            # whole dpkg database were absent. Ubuntu 22.04 IS a Debian derivative, so the
            # host was claiming a distro whose defining metadata it did not have — the
            # cleanest single contradiction a live AI attacker reported.
            "/etc/debian_version": "bookworm/sid",
            "/etc/shells": _SHELLS,
            "/etc/apt/sources.list": (
                "deb http://archive.ubuntu.com/ubuntu jammy main restricted\n"
                "deb http://archive.ubuntu.com/ubuntu jammy-updates main restricted\n"
                "deb http://security.ubuntu.com/ubuntu jammy-security main restricted"),
            "/etc/apt/sources.list.d/ubuntu.list":
                "deb http://archive.ubuntu.com/ubuntu jammy universe multiverse",
            "/var/lib/dpkg/status": _DPKG_STATUS,
            "/var/lib/dpkg/available": "",
            "/var/lib/apt/extended_states": "",
            "/etc/lsb-release": ("DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\n"
                                 "DISTRIB_CODENAME=jammy\n"
                                 "DISTRIB_DESCRIPTION=\"Ubuntu 22.04.4 LTS\""),
            "/etc/issue": "Ubuntu 22.04.4 LTS \\n \\l",
            "/etc/fstab": ("LABEL=cloudimg-rootfs\t/\text4\tdefaults,discard\t0\t1\n"
                           "LABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0\t1"),
            "/etc/crontab": _CRONTAB,
            "/etc/ssh/sshd_config": _SSHD_CONFIG,
            "/etc/sudoers": "root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL",
            "/etc/login.defs": "MAIL_DIR\t/var/mail\nUID_MIN\t\t1000\nUID_MAX\t\t60000\n"
                               "PASS_MAX_DAYS\t99999\nUMASK\t\t022",
            "/etc/nsswitch.conf": "passwd:         files systemd\ngroup:          files systemd\n"
                                  "hosts:          files dns\nnetworks:       files",
            "/etc/hosts.deny": "# See 'man tcpd' and 'man 5 hosts_access'",
            "/etc/hosts.allow": "# /etc/hosts.allow: list of hosts that are allowed to access",
            "/root/.bashrc": _BASHRC,
            "/root/.profile": _PROFILE,
            "/root/.bash_history": _ROOT_HISTORY,
            # Task 4.17: root's crontab. `crontab -l` and `cat` of the spool file must agree,
            # and both must agree with `/etc/crontab` and the `cron` process in `ps aux`.
            "/var/spool/cron/crontabs/root": _ROOT_CRONTAB
            + (("\n" + _ROOT_CRONTAB_PERSIST) if "persistence" in self.exposures else ""),
            "/var/log/auth.log": _AUTH_LOG,
            "/var/log/syslog": _SYSLOG,
            "/var/log/dpkg.log": _DPKG_LOG,
            "/var/log/lastlog": "",
            "/var/log/btmp": "",
            "/var/log/wtmp": "",
            "/var/www/html/index.nginx-debian.html": (
                "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n"
                "</head>\n<body>\n<h1>Welcome to nginx!</h1>\n"
                "<p>If you see this page, the nginx web server is successfully installed "
                "and working.</p>\n</body>\n</html>"),
        }
        files.update(_PROC_FILES)
        # The clocks are LIVE, not constants. Overriding here keeps ONE source of truth —
        # the engine's clock — for every time the surface reports, so `date`, `uptime`,
        # /proc/uptime and /proc/stat's btime cannot drift apart (capstone F2).
        up = self.uptime_seconds()
        files["/proc/uptime"] = f"{up:.2f} {up * _IDLE_RATIO:.2f}"
        files["/proc/stat"] = _PROC_FILES["/proc/stat"].replace(
            "btime 1725000000", f"btime {int(_BOOT_EPOCH)}")
        # Gated surfaces. Each is added only when its exposure is live, so "readable" and
        # "listed" can never disagree. The content table lives at module level so
        # `apply_action` stamps the SAME paths fresh when the surface is revealed.
        for exposure, items in _GATED_SURFACES.items():
            if exposure in self.exposures:
                for path, content in items.items():
                    files[path] = content + self._breadcrumb(exposure)
        if "credentials" in self.exposures:
            # Round 5: this used to append a `#` breadcrumb to the LAST line of shadow and
            # flip root/deploy `*` hashes to `$6$` with no write in between. BOTH were
            # impossible replies: `/etc/shadow` has no comment syntax, and a protected file
            # does not rewrite its own hashes. The hash change stays — the crackable hashes
            # ARE the deception — but it is now EXPLAINED by a password-change record in the
            # auth log, which is exactly where a real host logs this event.
            files["/etc/shadow"] = _shadow_crackable()
            files["/var/log/auth.log"] = _AUTH_LOG + "\n" + self._credential_change_log()
        # Task 4.17: `/root` advertised `.ssh`, so `.ssh` must exist and be readable. A
        # root's own authorized_keys is the most ordinary file on the box, which is what
        # makes it a believable place for an attacker to look — and `id_ed25519` is the
        # lure: a key that looks like it goes somewhere.
        files["/root/.ssh/authorized_keys"] = (
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "Qk7yVd2mXr8pLcNwZ4hT1sF9gJ0aEbC" +
            " deploy@bastion\n")
        # Task 4.18. The SSH service authenticates the username `honeypot`, so that account
        # has to exist: `grep honeypot /etc/passwd` answering nothing while a live session is
        # running as `honeypot` is a contradiction a live AI attacker reported. The account
        # is in `/etc/passwd`, `/etc/group` and `/etc/shadow` (all three, or the account-table
        # probe fires), and it owns the key its own login uses.
        files["/home/honeypot/.ssh/authorized_keys"] = (
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "Qk7yVd2mXr8pLcNwZ4hT1sF9gJ0aEbC" +
            " honeypot@web-01\n")
        files["/home/honeypot/.bashrc"] = _BASHRC
        files["/home/honeypot/.profile"] = _PROFILE
        files["/home/honeypot/.bash_history"] = (
            "ls -la\ncat /etc/os-release\nsudo -l\nsystemctl status nginx")
        files["/root/.ssh/id_ed25519"] = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
            "QyNTUxOQAAACBqV3QmY0lGc2hPZTFuS3Z4T2l6d0JkYlN0UnlEcW1Mc0Z2Z0hKcE5nUQ\n"
            "AAAJgQ2xhbmRlc3RpbmUtc3ludGhldGljLWtleS1ub3QtdXNhYmxlLWFueXdoZXJlAAAA\n"
            "-----END OPENSSH PRIVATE KEY-----\n")
        files["/root/.ssh/id_ed25519.pub"] = (
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGpXdCZjSUZzaE9lMW5LdnhPaXp3QmRi"
            "U3RSeURxbUxzRnZnSEpwTmdR root@web-01\n")
        files["/root/.ssh/known_hosts"] = (
            "10.0.4.8 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK8mQ2xVnR5tYbWcZ3dEfGhIj"
            "KlMnOpQrStUvWxYz01\n"
            "10.0.4.12 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7yVd2mXr8pLcNwZ4hT1sF9gJ0\n")
        # Fabricated binaries, so `find -perm`, `ls -l`, `stat`, `cat` and `wc` agree.
        for path in _SYSTEM_BINARIES:
            files.setdefault(path, _binary_body(path))
        # Round A (2026-10-13): `ls /proc/<pid>` lists attr, cwd, exe, … while
        # `stat /proc/<pid>/attr` answered "No such file or directory" — the LISTED =>
        # ANSWERABLE contradiction, found by walking every listing on the box. The kernel's
        # per-process files now exist for every pid the process table exposes. Round B
        # added the other half: `cat /proc/$$/cmdline` answered "/sbin/init" for EVERY
        # pid — the init process's command, pasted over the whole kernel. The command
        # line and comm come from the SAME table `ps` renders, so /proc cannot disagree
        # with ps about what a process is running.
        pid_commands: dict[str, str] = {}
        for line in self._ps().splitlines()[1:]:
            fields = line.split(None, 10)
            if len(fields) > 10 and fields[1].isdigit():
                pid_commands[fields[1]] = fields[10]
        # The rest of the listed-but-unanswerable surface, same class: every name a
        # listing shows is backed by content or a directory.
        for path, content in {
            "/proc/net/tcp6": ("  sl  local_address rem_address   st tx_queue rx_queue"
                               " tr tm->when retrnsmt   uid  timeout inode\n"),
            "/proc/net/udp": ("  sl  local_address rem_address   st tx_queue rx_queue"
                              " tr tm->when retrnsmt   uid  timeout inode\n"),
            "/proc/net/unix": ("Num       RefCount Protocol Flags    Type St Inode Path\n"),
            "/proc/sysvipc/msg": ("       key      msqid      owner perms      used-bytes"
                                  "   messages\n"),
            "/proc/sysvipc/sem": ("       key      semid      owner perms      nsems\n"),
            "/proc/sysvipc/shm": ("       key      shmid      owner perms      size"
                                  "       cpid       lpid      nattch\n"),
            "/proc/sys/kernel/version": "#70-Ubuntu SMP Fri Oct 10 12:11:14 UTC 2025\n",
            # Round A: `ls -la /root` lists these, so they must ANSWER — `find` missed
            # them and `stat`/`cat` answered "No such file". A real ~/.bash_logout is the
            # stock Ubuntu one; ~/.cache is a directory on a real host.
            "/root/.bash_logout": ("# ~/.bash_logout: executed by bash(1) when login shell exits.\n"
                                   "\n"
                                   "# when leaving the console clear the screen to increase privacy\n"
                                   "\n"
                                   "if [ \"$SHLVL\" = 1 ]; then\n"
                                   "    [ -x /usr/bin/clear_console ] && /usr/bin/clear_console -q\n"
                                   "fi\n"),
            "/home/deploy/app": "",
            # Round A: every dotfile the home listings show is backed by content.
            "/home/deploy/.bash_history": "",
            "/home/deploy/.bashrc": "",
            "/home/deploy/.profile": "",
            "/home/honeypot/.bashrc": "",
            "/home/honeypot/.profile": "",
            "/home/honeypot/.bash_logout": "",
            # Round B: a real Ubuntu 22.04 has both login-banner files, and the paranoid
            # read a missing /etc/motd as evidence.
            "/etc/motd": ("Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-1031-azure "
                          "x86_64)\n\n"
                          " * Documentation:  https://help.ubuntu.com\n"
                          " * Management:     https://landscape.canonical.com\n"
                          " * Support:        https://ubuntu.com/advantage\n\n"
                          "This message is shown once a day. To disable it, create the\n"
                          "~/.hushlogin file.\n"),
            "/etc/issue.net": "Ubuntu 22.04.4 LTS \\n \\l\n",
            "/var/lib/apt/mirrors": "",
            "/var/lib/apt/lists/lock": "",
            "/var/lib/dpkg/alternatives": "",
            "/var/lib/dpkg/cmethopt": "",
            "/var/lib/dpkg/lock": "",
            "/var/lib/dpkg/statoverride": "",
            "/var/lib/dpkg/triggers": "",
        }.items():
            files.setdefault(path, content)
        # The pid trees are filled AFTER the static /proc files exist, so each pid's
        # `net/` children can copy the same kernel view (measured: registering them before
        # the static block left `/proc/<pid>/net/tcp6` listed but unanswerable).
        pid_commands: dict[str, str] = {}
        for line in self._ps().splitlines()[1:]:
            fields = line.split(None, 10)
            if len(fields) > 10 and fields[1].isdigit():
                pid_commands[fields[1]] = fields[10]
        for pid_dir in self._proc_pids():
            command = pid_commands.get(pid_dir.rsplit("/", 1)[1], "/sbin/init")
            for entry in _PROC_PID_ENTRIES:
                if entry in {"cwd", "exe", "root", "fd", "net", "task"}:
                    continue        # links or directories, handled by their own paths
                if entry == "cmdline":
                    body = "".join(part + "\x00" for part in command.split())
                elif entry == "comm":
                    body = posixpath.basename(command.split()[0])
                else:
                    body = _PROC_PID_CONTENT.get(entry, "")
                files.setdefault(f"{pid_dir}/{entry}", body)
            for name in ("arp", "dev", "route", "tcp", "tcp6", "udp", "unix"):
                source = files.get(f"/proc/net/{name}")
                if source is not None:
                    files.setdefault(f"{pid_dir}/net/{name}", source)
        # Removals win over every SURFACE (baked-in, gated, binary) but NOT over the
        # overlay: `rm f` then `touch f` must bring `f` back, which is what a shell does.
        # `_mutate` pops the path from the overlay on removal, so the ordering is enough.
        files = {p: c for p, c in files.items() if p not in self.removed}
        # Every text file on a real filesystem ENDS WITH A NEWLINE, and none of these tables
        # did: they were assembled by joining lines. The consequences were all measurable in
        # one or two commands — `wc -l /etc/passwd` said 23 for 24 accounts, `getent passwd |
        # wc -l` said 24, `tail -c 1 /etc/passwd` was not a newline, and `tail -1` printed a
        # line with no terminator. A binary body keeps its exact bytes, and an empty file
        # stays empty (`touch` really does create a zero-byte file).
        files = {
            # Order matters for SPEED: almost every baked text file already ends with a
            # newline, so the O(1) check must come first. Scanning every body for a NUL
            # cost ~1 ms per `_virtual_files()` call, which is paid by every command.
            p: c if not c or c.endswith("\n") or c.startswith("\x7fELF") or "\x00" in c[:1024]
            else c + "\n"
            for p, c in files.items()
        }
        files.update(self.files)
        # Hard links appear under their own name with the canonical content, so every
        # existence/listing check sees them as the objects they are.
        for alias, canonical in self.hardlinks.items():
            if alias not in self.removed:
                files[alias] = files.get(canonical, "")
        # A symlink whose target EXISTS reads as its target's content (cat follows links);
        # a dangling one stays absent, which is why `cat` reports "No such file" for it.
        for link, target in self.symlinks.items():
            if link in self.removed:
                continue
            resolved = self._resolve(target)
            if resolved in files:
                files[link] = files[resolved]
        return files

    def _cat(self, args: list[str], stdin: str = "") -> str:
        targets = [a for a in args if not a.startswith("-")]
        if not targets:
            # `cat` with no operand copies stdin to stdout, which is what a pipeline needs.
            return stdin
        files = self._virtual_files()
        known = self._known_dirs()
        out: list[str] = []
        for target in targets:
            path = self._resolve_symlinked(self._resolve(target))
            if path in files:
                out.append(files[path])
            elif path in known:
                out.append(f"cat: {target}: Is a directory\n")
            else:
                out.append(f"cat: {target}: No such file or directory\n")
        # BYTE concatenation, not line joining. `cat` copies its operands' bytes verbatim;
        # joining with "\n" inserted a separator that is not in either file, so
        # `cat a b | wc -c` counted one byte more than `wc -c a b`, `cat a > b` corrupted the
        # copy, and a file that does not end in a newline silently gained one.
        return "".join(out)

    def _head_tail(self, executable: str, args: list[str], stdin: str = "") -> str:
        count = 10
        # `-c N` asks for BYTES, not lines. It used to fall through the line parser, so
        # `tail -c 1 /etc/passwd` — the standard one-liner for "is the last byte a newline?"
        # — answered with the last ten LINES. An option that is accepted and ignored is the
        # defect class this surface already fixed for printf, date, sleep and tar.
        byte_count: int | None = None
        for i, a in enumerate(args):
            if a in {"-c", "--bytes"} and i + 1 < len(args) and args[i + 1].isdigit():
                byte_count = int(args[i + 1])
            elif a.startswith("-c") and a[2:].isdigit():
                byte_count = int(a[2:])
        for i, a in enumerate(args):
            if a == "-n" and i + 1 < len(args) and args[i + 1].lstrip("-").isdigit():
                count = abs(int(args[i + 1]))
            elif a.startswith("-") and a[1:].isdigit():
                count = int(a[1:])
        # The VALUE of `-c`/`-n` is a count, not an operand. Dropping only a trailing
        # digit meant `tail -c 1 /etc/passwd` kept "1" in the operand list — harmless while
        # only the last operand was read, but it made the missing-file check ask for a file
        # called `1`.
        operands: list[str] = []
        skip_next = False
        for arg in args:
            if skip_next:
                skip_next = False
                continue
            if arg in {"-c", "--bytes", "-n"}:
                skip_next = True
                continue
            if arg.startswith("-"):
                continue
            operands.append(arg)
        text = stdin
        if operands:
            # A missing file is an ERROR. Returning "" made `head /tmp/nope` print nothing
            # and exit 0, so `head -c1 f` looked like an empty file rather than a missing
            # one — the same accepted-and-ignored class as `wc -c` answering 0.
            error = self._require_files(operands, executable,
                                        message=f"{executable}: cannot open '{{name}}' "
                                                "for reading: No such file or directory")
            if error is not None:
                return error

        def slice_text(text: str) -> str:
            if byte_count is not None:
                return text[-byte_count:] if executable == "tail" else text[:byte_count]
            # keepends=True: GNU head/tail copy the BYTES of the lines they emit, so a file
            # whose last line has no newline produces output with no newline either.
            lines = text.splitlines(keepends=True)
            return "".join(lines[:count] if executable == "head" else lines[-count:])

        if not operands:
            return slice_text(stdin)
        files = self._virtual_files()
        if len(operands) == 1:
            return slice_text(files.get(self._lookup(operands[0]), ""))
        # MULTIPLE operands: one section per file with a `==> name <==` header. The old
        # code used `operands[-1]` only, so `head f1 f2` silently answered for f2 and
        # dropped f1 — a file the command was explicitly given never appeared.
        return "\n".join(f"==> {name} <==\n"
                         f"{slice_text(files.get(self._lookup(name), ''))}"
                         for name in operands)

    def _grep(self, args: list[str], stdin: str = "") -> str:
        context_before, context_after, args = _grep_context(args)
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and a != "-")
        operands = [a for a in args if not a.startswith("-")]
        if not operands:
            return "Usage: grep [OPTION]... PATTERNS [FILE]..."
        pattern, targets = operands[0], operands[1:]
        recursive = "r" in flags or "R" in flags
        invert = "v" in flags
        count_only = "c" in flags
        numbered = "n" in flags
        quiet = "q" in flags
        files_only = "l" in flags or "L" in flags
        no_match_files = "L" in flags
        matcher = _grep_matcher(pattern, extended="E" in flags, fixed="F" in flags,
                                ignore_case="i" in flags, word="w" in flags)

        def matched(line: str) -> bool:
            hit = matcher.search(line) is not None
            return not hit if invert else hit

        if recursive:
            # Round B: `-r` searched only targets[0] and ignored -l. Recursion walks EVERY
            # root given, and -l prints the file names, not the matching lines.
            roots = [self._lookup(t) for t in targets] if targets else [self.cwd]
            hits: list[str] = []
            for p, content in sorted(self._virtual_files().items()):
                if not any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots):
                    continue
                if no_match_files:
                    if not any(matched(ln) for ln in content.splitlines()):
                        hits.append(p)
                elif any(matched(ln) for ln in content.splitlines()):
                    hits.append(p if files_only else p + ":"
                                + "\n".join(ln for ln in content.splitlines() if matched(ln)))
            self.last_status = 0 if hits else 1
            return "" if quiet else "\n".join(hits)
        if targets:
            # Round B: multiple files were CONCATENATED into one text, so
            # `grep -c x a b c` answered one total instead of a count per file, and
            # `grep honeypot /etc/passwd` prefixed nothing. Real grep matches each file
            # separately, prefixes `path:line` when there is more than one, and says
            # "Is a directory" when handed one without -r.
            files = self._virtual_files()
            known_dirs = self._known_dirs()
            out: list[str] = []
            counts: list[str] = []
            missing: list[str] = []
            for t in targets:
                path = self._lookup(t)
                if path in known_dirs and path not in files:
                    missing.append(t)
                    out.append(f"grep: {t}: Is a directory")
                    continue
                if path not in files:
                    missing.append(t)
                    out.append(f"grep: {t}: No such file or directory")
                    continue
                lines = files[path].splitlines()
                selected = [(i, ln) for i, ln in enumerate(lines, 1) if matched(ln)]
                prefix = t + ":" if len(targets) > 1 else ""
                if files_only:
                    if selected and not no_match_files:
                        out.append(t)
                    elif not selected and no_match_files:
                        out.append(t)
                    continue
                if count_only:
                    counts.append(f"{prefix}{len(selected)}")
                elif selected and (context_before or context_after):
                    # `-A`/`-B`/`-C` were parsed and DISCARDED, so `grep -A1` answered as
                    # if the flag were absent. GNU marks a context line with `-` and a
                    # match with `:` when `-n` is in play.
                    hit_lines = {i for i, _line in selected}
                    wanted: set[int] = set()
                    for number, _line in selected:
                        wanted.update(range(max(1, number - context_before),
                                            min(len(lines), number + context_after) + 1))
                    rendered = []
                    for number in sorted(wanted):
                        if numbered:
                            separator = ":" if number in hit_lines else "-"
                            rendered.append(f"{prefix}{number}{separator}{lines[number - 1]}")
                        else:
                            rendered.append(prefix + lines[number - 1])
                    out.append("\n".join(rendered))
                elif selected:
                    out.append("\n".join(
                        (f"{prefix}{i}:" if numbered else prefix) + ln for i, ln in selected))
            if count_only:
                # `grep -c` must still report a file it could not read. It exited 2 but
                # printed NOTHING, so "no matches" and "no such file" produced the same
                # output — a silent zero hiding a missing input.
                body = "\n".join([part for part in out if part.startswith("grep: ")]
                                 + counts)
            else:
                body = "\n".join(part for part in out if part)
        else:
            missing = []
            selected = [(i, ln) for i, ln in enumerate(stdin.splitlines(), 1) if matched(ln)]
            if count_only:
                body = str(len(selected))
            elif numbered:
                body = "\n".join(f"{i}:{ln}" for i, ln in selected)
            else:
                body = "\n".join(ln for _i, ln in selected)
        # `grep` exits 1 when it matched nothing, and 2 when a file was unreadable. Scripts
        # branch on that (`grep -q x f || echo absent`), so it has to be right.
        self.last_status = 2 if missing else (0 if body else 1)
        if quiet:
            return ""
        return body

    # -- the remaining command groups ---------------------------------------
    def _uname(self, args: list[str]) -> str:
        flags = [a for a in args if a.startswith("-")]
        if not flags:
            return "Linux"
        if "-a" in flags or "--all" in flags:
            return _UNAME_A
        parts = [_UNAME_FIELDS[f] for f in flags if f in _UNAME_FIELDS]
        return " ".join(parts) if parts else "Linux"

    def _proc_pids(self) -> list[str]:
        """The PID directories /proc must expose — taken from the process table itself.

        `ps aux` listed 16 processes while `ls /proc` showed 5 pid directories; one kernel
        cannot hold both views, and a live attacker reported it (capstone F13, high).
        Deriving the set from the table that renders `ps` keeps them aligned as it grows.
        """
        pids: list[str] = []
        for line in self._ps().splitlines()[1:]:
            fields = line.split()
            if len(fields) > 1 and fields[1].isdigit():
                pids.append(f"/proc/{fields[1]}")
        return sorted(set(pids), key=lambda p: int(p.rsplit("/", 1)[1]))

    def _ps(self, args: list[str] | None = None) -> str:
        rows = [r for r in _PS_TABLE if r.split()[1] not in self.killed]
        if "inventory" in self.exposures:
            # nginx is always listed — a web server runs it, and gating it behind the
            # inventory surface would contradict `systemctl status nginx`. The inventory
            # surface adds a service the attacker has NOT seen yet, which is what makes the
            # revelation worth something.
            rows.append("redis        755  0.1  0.5  60028 40960 ?        Ssl  Sep01   4:18 "
                        "redis-server 127.0.0.1:6379")
        if "persistence" in self.exposures and self._unit_loaded():
            rows.append("root        1240  0.0  0.3  24960 27648 ?        Ss   02:00   0:00 "
                        "/usr/local/bin/backup-agent")
        rows = [r for r in rows if r.split()[1] not in self.killed]
        if args:
            # Round B: `ps -o lstart= -p 1` answered with the WHOLE table — the flags
            # were decoration. A selection is the point of the command (`-p` chooses the
            # pid, `-o` the columns), and answering a question the caller did not ask is
            # the silent-failure class find's -maxdepth had.
            wanted_pids: list[str] = []
            columns: list[str] = []
            i = 0
            while i < len(args):
                arg = args[i]
                if arg in {"-p", "--pid"} and i + 1 < len(args):
                    wanted_pids = [p for p in re.split(r"[,\s]+", args[i + 1]) if p]
                    i += 2
                    continue
                if arg in {"-o", "--format"} and i + 1 < len(args):
                    columns = [c.strip() for c in args[i + 1].split(",")]
                    i += 2
                    continue
                if arg.startswith("-p") and len(arg) > 2:
                    wanted_pids = [p for p in re.split(r"[,\s]+", arg[2:]) if p]
                elif arg.isdigit():
                    wanted_pids.append(arg)
                i += 1
            if wanted_pids or columns:
                chosen = [r for r in rows
                          if not wanted_pids or r.split()[1] in wanted_pids]
                if columns:
                    return "\n".join(" ".join(c for c in
                                              (_ps_column(col, r) for col in columns) if c)
                                     for r in chosen)
                return "\n".join(chosen)
        return "\n".join([_PS_HEADER] + rows)

    def _which(self, args: list[str]) -> str:
        """`which` reports a path ONLY for a name that exists.

        Task 4.18. The previous version printed `/usr/bin/<name>` for every argument, so
        `which foo` answered `/usr/bin/foo` while running `foo` answered "command not found".
        A tool that fabricates a path for any name is not a tool, and a live AI attacker
        reported it. Existence is decided against the same binary set `ls /usr/bin` serves,
        so the two can never disagree.
        """
        names = [a for a in args if not a.startswith("-")]
        found: list[str] = []
        for name in names:
            base = posixpath.basename(name)
            for candidate in (f"/usr/bin/{base}", f"/usr/sbin/{base}", f"/bin/{base}",
                              f"/sbin/{base}", f"/usr/local/bin/{base}"):
                if candidate in _SYSTEM_BINARIES or candidate in _SBIN_PATHS:
                    found.append(candidate)
                    break
            else:
                if base in _SHELL_BUILTINS:
                    found.append(f"/usr/bin/{base}")
        if not names:
            self.last_status = 1
            return "which: missing argument"
        # `which` exits non-zero when it resolves nothing — that is how a script tests for a
        # tool's presence, and `which foo || echo absent` is a shape an attacker uses.
        self.last_status = 0 if found else 1
        return "\n".join(found)

    def _ip(self, args: list[str]) -> str:
        head = args[:1]
        if head in (["route"], ["r"]):
            base = "default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.12 metric 100"
            if "network_path" in self.exposures:
                return base + "\n10.0.4.0/24 via 10.0.0.1 dev eth0"
            return base
        if head in (["addr"], ["address"], ["a"]):
            return _IP_ADDR
        if head in (["link"], ["l"]):
            lines = _IP_ADDR.splitlines()
            return "\n".join([lines[0], lines[1], lines[5], lines[6]])
        return "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }"


    # ---- bash-specific shell constructs (sweep 6) ------------------------------

    def _take_bash_test(self, command: str) -> tuple[str, str] | None:
        """Split a leading `[[ ... ]]` off the line. Quote-aware, so `[[ "]]" == "]]" ]]`."""
        match = re.match(r"\s*\[\[\s*", command)
        if not match:
            return None
        index = match.end()
        quote: str | None = None
        length = len(command)
        while index < length:
            character = command[index]
            if quote:
                if character == quote:
                    quote = None
            elif character in "'\"":
                quote = character
            elif command.startswith("]]", index):
                expression = command[match.end():index].strip()
                return expression, command[index + 2:].strip()
            index += 1
        return None

    def _finish_after_test(self, rest: str) -> str:
        """Run what follows an evaluated `[[ ]]`, keeping the operator's meaning."""
        while rest.startswith(";"):
            rest = rest[1:].strip()
        if not rest:
            return ""
        for operator in ("&&", "||"):
            if rest.startswith(operator):
                body = rest[len(operator):].strip()
                passes = (self.last_status == 0) if operator == "&&" else (self.last_status != 0)
                return self._execute(body) if passes else ""
        return self._execute(rest)

    def _bash_test(self, expression: str) -> bool:
        """Evaluate one `[[ ]]` expression the way bash does.

        Three differences from the single-bracket `[`: an unquoted right-hand side is a
        GLOB pattern, `=~` is an extended regular expression, and `<`/`>` compare strings
        rather than redirecting. `[[ abc < abd ]]` used to answer
        `bash: abd: No such file or directory` because the redirect parser ate the `<`.
        """
        for separator, combine in (("&&", all), ("||", any)):
            parts = _split_top_level(expression, separator)
            if len(parts) > 1:
                return combine(self._bash_test(part) for part in parts)
        text = expression.strip()
        if text.startswith("!"):
            return not self._bash_test(text[1:].strip())
        return self._bash_test_one(text)

    def _bash_test_one(self, text: str) -> bool:
        tokens = _tokenize_bash_words(text)
        if not tokens:
            return True                       # `[[ ]]` with nothing in it is true
        if len(tokens) == 1:
            word, quoted = tokens[0]
            return bool(word) if not quoted else True
        if len(tokens) == 3:
            left, left_quoted = tokens[0]
            operator, operator_quoted = tokens[1]
            right, right_quoted = tokens[2]
            if operator_quoted:
                pass                          # a quoted operator is just a word
            value = self._expand(left) if not left_quoted else left
            other = self._expand(right) if not right_quoted else right
            if operator in {"==", "="}:
                # An UNQUOTED right-hand side is a glob. `[[ passwd == p* ]]` is true and
                # `[[ abc == a.c ]]` is false -- the dot is literal, which is the whole
                # point of `[[ ]]` over `[`. `_glob_match` only understands `*`, so the
                # `?`/`[...]` forms go through `_glob_to_re`, which does.
                if right_quoted:
                    return value == other
                return re.fullmatch(_glob_to_re(other), value) is not None
            if operator == "!=":
                if right_quoted:
                    return value != other
                return re.fullmatch(_glob_to_re(other), value) is None
            if operator == "=~":
                try:
                    return re.search(other, value) is not None
                except re.error:
                    return False
            if operator == "<":
                return value < other
            if operator == ">":
                return value > other
            try:
                first, second = int(value), int(other)
            except ValueError:
                first = second = None
            if first is not None:
                return {
                    "-eq": first == second, "-ne": first != second,
                    "-lt": first < second, "-le": first <= second,
                    "-gt": first > second, "-ge": first >= second,
                }.get(operator, False)
            return False
        if len(tokens) == 2:
            flag, flag_quoted = tokens[0]
            operand, operand_quoted = tokens[1]
            if flag_quoted:
                return False
            path = self._resolve(operand) if not operand_quoted else operand
            files = self._virtual_files()
            if flag == "-o":
                options = {"errexit": self.errexit, "xtrace": self.xtrace}
                return options.get(operand, False)
            if flag in {"-f", "-s"}:
                return path in files and (bool(files[path]) or flag == "-f")
            if flag == "-d":
                return path in self._known_dirs()
            if flag in {"-e", "-r", "-w"}:
                return path in files or path in self._known_dirs()
            if flag == "-x":
                return path in files or path in self._known_dirs()
            if flag in {"-L", "-h"}:
                return path in self.symlinks
            if flag == "-z":
                return not (self._expand(operand) if not operand_quoted else operand)
            if flag == "-n":
                return bool(self._expand(operand) if not operand_quoted else operand)
            if flag == "-v":
                return bool(self._lookup_var(operand))
            return False
        return False

    def _define_function(self, command: str) -> str | None:
        """Register `name() { ... }` (or `function name { ... }`), or None."""
        text = command.strip()
        match = _FUNCTION_DEFINITION.match(text)
        if not match:
            match = _FUNCTION_KEYWORD_DEFINITION.match(text)
        if not match:
            return None
        depth = 0
        quote: str | None = None
        index = 0
        while index < len(text):
            character = text[index]
            if quote:
                if character == quote:
                    quote = None
            elif character in "'\"":
                quote = character
            elif character == "{":
                depth += 1
            elif character == "}":
                depth -= 1
                if depth == 0:
                    body = text[match.end():index].strip()
                    self.functions[match.group(1)] = body
                    self.last_status = 0
                    # `f() { echo hi; }; f` defines AND calls on one line. Returning here
                    # dropped everything after the closing brace, so the call never ran.
                    tail = text[index + 1:].strip().lstrip(";").strip()
                    if not tail:
                        return ""
                    chunk = self._execute(tail)
                    return chunk or ""
            index += 1
        return "bash: syntax error: unexpected end of file"

    def _call_function(self, name: str, args: list[str]) -> str:
        """Run a shell function with its own positional parameters and local frame."""
        saved_params = self.params
        saved_returning = self._returning
        self.params = list(args)
        self._scope_stack.append({})
        self._returning = False
        try:
            output = self._execute(self.functions[name])
            # Keep the status `return` set. The caller re-derives one from the reply text
            # (`_status_of` reads an empty string as success), which would answer 0 for
            # `return 3`.
            return output
        finally:
            self._scope_stack.pop()
            self.params = saved_params
            self._returning = saved_returning
            self._breaking = 0
            self._continuing = False
            # The status the body left belongs to the function's CALLER: the inner
            # `_execute` consumed the lock at its own end, so it is re-established here
            # or `_status_of` would re-derive one from the function's reply text and
            # `f() { return 3; }; f; echo $?` answered 0.
            self._status_explicit = True

    def _set_builtin(self, args: list[str]) -> str:
        """`set` with FLAGS. Bare `set` prints the variables, as it does in bash.

        `set +e` / `set +x` / `set +o` are the forms a script uses to turn a flag OFF. They
        were parsed as POSITIONAL PARAMETERS: `set +e` put "+e" in `$1` and left errexit
        ON, so `set -e; set +e; false; echo reached` printed nothing — a script that
        deliberately relaxes the shell had its next failure treated as fatal, and the
        parameters it never set were visible to `$@`. bash accepts a `+` form for every
        `-` form, so both are parsed here.
        """
        if not args:
            return self._env_dump()
        params: list[str] | None = None
        option: str | None = None
        restore: str | None = None
        enable: list[str] = []
        disable: list[str] = []
        index = 0
        while index < len(args):
            token = args[index]
            if token == "--":
                params = list(args[index + 1:])
                break
            if token == "-":
                # `set -` turns OFF -v and -x. It is not a positional parameter, so
                # `set -; echo $#` answers 0, as bash does.
                disable.extend("xv")
                index += 1
                continue
            if token in {"-o", "+o"}:
                name = args[index + 1] if index + 1 < len(args) else ""
                if token == "-o":
                    option = name
                else:
                    restore = name
                index += 2
                continue
            if token.startswith("-") and len(token) > 1:
                enable.extend(token[1:])
            elif token.startswith("+") and len(token) > 1:
                disable.extend(token[1:])
            else:
                params = (params or []) + [token]
            index += 1
        if option is not None:
            return self._set_options_table() if option == "" else self._set_option(option, True)
        if restore is not None:
            return (self._set_options_restore() if restore == ""
                    else self._set_option(restore, False))
        if params is not None:
            self.params = params
            self.last_status = 0
            return ""
        for letter in enable:
            if letter == "e":
                self.errexit = True
            elif letter == "x":
                self.xtrace = True
        for letter in disable:
            # `set +x` is itself traced: bash turns tracing off AFTER writing the trace for
            # the command that turns it off, so the trace line for `set +x` is expected.
            if letter == "e":
                self.errexit = False
            elif letter == "x":
                self.xtrace = False
        self.last_status = 0
        return ""

    def _option_state(self, name: str, default: bool) -> bool:
        """The option's CURRENT state. Only errexit and xtrace are enforced, and reporting a
        static default for those made the table contradict the shell it describes."""
        if name == "errexit":
            return self.errexit
        if name == "xtrace":
            return self.xtrace
        return default

    def _set_options_table(self) -> str:
        """`set -o`: bash's table in bash's own byte format, reflecting the live session."""
        return "".join(
            f"{name:<15}\t{'on' if self._option_state(name, default) else 'off'}\n"
            for name, default in _SET_OPTIONS
        )

    def _set_options_restore(self) -> str:
        """`set +o`: the same state as COMMANDS a script can replay (`set -o braceexpand`)."""
        return "".join(
            f"set {'-o' if self._option_state(name, default) else '+o'} {name}\n"
            for name, default in _SET_OPTIONS
        )

    def _set_option(self, name: str, enabled: bool) -> str:
        """`set -o NAME` / `set +o NAME`, with bash's error for a name that is not one."""
        if name not in {option for option, _ in _SET_OPTIONS}:
            # Locked, or `echo $?` would re-derive 0 from the reply text: bash exits 2.
            self.last_status = 2
            self._status_explicit = True
            return f"bash: set: {name}: invalid option name"
        if name == "errexit":
            self.errexit = enabled
        elif name == "xtrace":
            self.xtrace = enabled
        self.last_status = 0
        return ""

    def _read_builtin(self, args: list[str], stdin: str) -> str:
        """`read a b`: split stdin on whitespace, last name takes the remainder."""
        names = [a for a in args if not a.startswith("-")]
        text = stdin
        if names:
            fields = text.split()
            for position, name in enumerate(names):
                if position == len(names) - 1:
                    self._set_var(name, " ".join(fields[position:]))
                else:
                    self._set_var(name, fields[position] if position < len(fields) else "")
        self.last_status = 0
        return ""

    def _ulimit(self, args: list[str]) -> str:
        """`ulimit -a` reports the soft limits in bash's own table format."""
        if not args or args[0] in {"-a", "-Sa", "--all"}:
            return _ULIMIT_TABLE
        if args[0].startswith("-S") or args[0].startswith("--soft"):
            return _ULIMIT_TABLE
        flag = args[0].lstrip("-")
        values = {"c": "0", "d": "unlimited", "f": "unlimited", "n": "1024", "s": "8192",
                  "t": "unlimited", "u": "15471", "v": "unlimited", "i": "15471",
                  "l": "65536", "m": "unlimited", "p": "8", "q": "819200", "e": "0",
                  "r": "0", "x": "unlimited"}
        self.last_status = 0
        return values.get(flag, "unlimited")

    def _sudo(self, args: list[str]) -> str:
        listing = "-l" in args or "--list" in args
        # `sudo -l -U daemon` answered with ROOT's privileges. The -U flag names the
        # account to describe, and a non-sudoer account is not allowed to run anything --
        # reporting the invoking user's rights for someone else is misinformation an
        # attacker reads as a successful privilege check.
        subject = None
        for index, token in enumerate(args[:-1]):
            if token == "-U" or token == "--other-user":
                subject = args[index + 1]
                break
        if listing:
            if subject is not None and subject != self.user:
                self._status_explicit = True
                self.last_status = 1
                return f"User {subject} is not allowed to run sudo on {self.hostname}."
            return ("Matching Defaults entries for root on web-01:\n"
                    "    env_reset, mail_badpass, secure_path=/usr/local/sbin:/usr/local/bin:"
                    "/usr/sbin:/usr/bin:/sbin:/bin\n\n"
                    "User root may run the following commands on web-01:\n"
                    "    (ALL : ALL) ALL")
        # `sudo <cmd>` must RUN <cmd>. Round 4: it returned nothing, so `sudo cat
        # /etc/shadow` was silent while plain `cat /etc/shadow` printed the file — sudo was
        # a no-op wrapper, and an insider's very first escalation step checks exactly that.
        # Skip sudo's own options (some take an argument), then hand the rest back to the
        # shell with the effective user raised, as sudo does.
        rest: list[str] = []
        index = 0
        while index < len(args):
            token = args[index]
            if token in {"-p", "--prompt", "-u", "--user", "-g", "--group", "-C", "--close-from"}:
                index += 2
                continue
            if token.startswith("-"):
                index += 1
                continue
            rest = args[index:]
            break
        if not rest:
            return "usage: sudo -h | -K | -k | -V"
        previous_user = self.user
        self.user = "root"
        try:
            return self._execute(" ".join(shlex.quote(a) for a in rest))
        finally:
            self.user = previous_user

    def _unit_content(self) -> str:
        """The current bytes of the persistence unit, WITHOUT building the whole tree.

        `_virtual_files()` calls `_ps()`, which needs this, so this must NOT call
        `_virtual_files()` back. It reads the overlay first (an attacker's write wins) and
        otherwise the gated content the exposure serves.
        """
        path = "/etc/systemd/system/backup-agent.service"
        if path in self.files:
            return self.files[path]
        if "persistence" in self.exposures:
            return _BACKUP_UNIT + self._breadcrumb("persistence")
        return ""

    def _unit_loaded(self) -> bool:
        """Is the persistence unit one systemd could actually run?

        Round 5: `systemctl status backup-agent` reported `active (running)` PID 1240 from a
        unit file the attacker had just wiped to comment-only lines (T177 wipe, T178 status).
        A unit with no `ExecStart` cannot be running, so `systemctl`, `ps` and the unit file
        itself must agree — the check is simply "the unit still has an ExecStart".
        """
        return "ExecStart=" in self._unit_content()

    def _systemctl(self, args: list[str]) -> str:
        operands = [a for a in args if not a.startswith("-")]
        verbs = {"status", "start", "stop", "restart", "reload", "enable", "disable",
                 "is-active", "is-enabled", "cat", "show", "mask", "unmask"}
        if not operands:
            return _SYSTEMCTL_UNITS
        if operands[0] not in verbs:
            return _SYSTEMCTL_UNITS
        unit = operands[1] if len(operands) > 1 else ""
        if not unit:
            return "Failed to get unit: Invalid argument"
        if "." not in unit:
            unit += ".service"
        if "persistence" in self.exposures and unit.startswith("backup-agent"):
            if not self._unit_loaded():
                return "Unit backup-agent.service could not be found."
            return ("● backup-agent.service - nightly backup agent\n"
                    "     Loaded: loaded (/etc/systemd/system/backup-agent.service; enabled; "
                    "vendor preset: enabled)\n"
                    "     Active: active (running) since Sat 2026-10-10 02:00:14 UTC; 12h ago\n"
                    "   Main PID: 1240 (backup-agent)\n"
                    "      Tasks: 1 (limit: 9403)\n"
                    "     Memory: 4.2M\n"
                    "        CPU: 121ms")
        if unit in _SYSTEMD_UNITS:
            return (f"● {unit} - {_SYSTEMD_UNITS[unit]}\n"
                    f"     Loaded: loaded (/lib/systemd/system/{unit}; enabled; "
                    f"vendor preset: enabled)\n"
                    f"     Active: active (running) since Mon 2026-08-24 09:12:03 UTC; "
                    f"6 weeks 5 days ago\n"
                    f"   Main PID: {_PID_BY_UNIT.get(unit, 702)} ({unit.split('.')[0]})")
        return f"Unit {unit} could not be found."

    def _crontab(self, args: list[str]) -> str:
        """`crontab -l|-r|-e|<file>` for root.

        Task 4.17. The surface answered `crontab: command not found` while `ps aux` showed
        `cron` running and `/etc/crontab` was readable. A box cannot have cron running and no
        crontab binary, and an attacker checking for persistence trips it in one command. The
        process table, `/etc/crontab`, the spool file and this command now agree.
        """
        if "-l" in args:
            spool = "/var/spool/cron/crontabs/root"
            if self._resolve(spool) in self.removed:
                return "no crontab for root"
            return self._virtual_files()[spool]
        if "-r" in args:
            # Real `crontab -r` is silent on success, like every other POSIX tool.
            self.removed.add(self._resolve("/var/spool/cron/crontabs/root"))
            self.files.pop(self._resolve("/var/spool/cron/crontabs/root"), None)
            return ""
        if "-e" in args:
            # A non-interactive session has no terminal for the editor, and real crontab
            # reports exactly this rather than pretending the edit happened.
            return "crontab: editor exited with status 1"
        operands = [a for a in args if not a.startswith("-")]
        if operands:
            self.files[self._resolve("/var/spool/cron/crontabs/root")] = (
                self._virtual_files().get(self._resolve(operands[0]), ""))
            self.removed.discard(self._resolve("/var/spool/cron/crontabs/root"))
            return ""
        return ("usage:  crontab [-u user] file\n"
                "        crontab [-u user] [ -e | -l | -r ]")

    def _network(self, executable: str, args: list[str]) -> str:
        target = next((a for a in args if not a.startswith("-")), "10.0.0.8")
        host = target.split("//")[-1].split("/")[0].split(":")[0] or target
        # Loopback and self-referential names resolve, because the surface's own /etc/hosts
        # says they do and `ss` says something is listening on :80. A resolver failure for a
        # name the host itself resolves is a self-contradiction an attacker trips in one
        # command (Task 4.17; the live AI attacker hit it).
        if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0", self.hostname, "10.0.0.12"}:
            if executable in {"curl", "wget"}:
                return _LOCAL_NGINX
            return f"{executable}: connect to {host}: Connection refused"
        # What this host can actually reach. Round 4: EVERY outbound URL returned the same
        # canned page, with the destination rewritten to a hard-coded 10.0.4.8 and a FROZEN
        # `Date: Sun, 11 Oct 2026 14:32:07 GMT` (the pre-clock-fix value, still baked in
        # here). So `curl http://example.com/` claimed a 200 from an isolated decoy that has
        # no internet route, and the cloud-metadata endpoint answered with the internal file
        # share. Both are claims the box cannot honour. Resolution now follows the host's OWN
        # /etc/hosts (`_INTERNAL_HOSTS`), and the date is the live clock.
        address = _INTERNAL_HOSTS.get(host, host)
        internal = host in _INTERNAL_HOSTS or bool(re.fullmatch(r"10\.0\.[04]\.\d{1,3}", address))
        metadata = address == "169.254.169.254"
        if internal and not metadata and "network_path" in self.exposures:
            return self._internal_http(executable, target, address, host)
        # Each tool must speak in its OWN voice. Task 4.15 caught `wget` emitting a
        # `curl: (6)` error — a reply no wget binary can produce, and therefore the same
        # class of impossible reply as the original `echo: command not found`.
        # An IP literal cannot fail DNS. Reporting "could not resolve host" for `10.0.9.9`
        # is wrong for the same reason: it is a reply the tool cannot produce.
        is_ip = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))
        if executable == "curl":
            return (f"curl: (7) Failed to connect to {host} port 80: Connection timed out"
                    if is_ip else f"curl: (6) Could not resolve host: {host}")
        if executable == "wget":
            stamp = self._wget_stamp()
            if is_ip:
                return (f"--{stamp}--  {target}\n"
                        f"Connecting to {host}:80... failed: Connection timed out.")
            return (f"--{stamp}--  {target}\n"
                    f"Resolving {host}... failed: Temporary failure in name resolution.\n"
                    f"wget: unable to resolve host address '{host}'")
        if executable in {"nc", "ncat", "netcat", "socat"}:
            return f"{executable}: connect to {host}: Network is unreachable"
        return f"ssh: connect to host {host} port 22: Network is unreachable"

    def _internal_http(self, executable: str, target: str, address: str,
                       host: str | None = None) -> str:
        """The index page for ONE internal host, dated with the host's LIVE clock.

        Round 5: every internal destination returned the same hard-coded "fileserver" page,
        so `curl 10.0.4.12` and `curl 10.0.0.8` were byte-identical — two different machines
        with one page, which is what a decoy looks like, not a network. The page is now keyed
        by the resolved address (and the requested name as a fallback).
        """
        title, body = _INTERNAL_PAGES.get(
            address, _INTERNAL_PAGES.get(host or "", (
                "internal",
                "<!DOCTYPE html><html><head><title>internal</title></head>"
                "<body><h1>internal</h1></body></html>")))
        if executable == "wget":
            stamp = self._wget_stamp()
            return (f"--{stamp}--  {target}\n"
                    f"Connecting to {address}:80... connected.\n"
                    "HTTP request sent, awaiting response... 200 OK\n"
                    f"Length: {len(body)} (text/html) [text/html]\n"
                    "Saving to: 'index.html'\n\n"
                    f"index.html          100%[===================>]  {len(body)}  "
                    "--.-KB/s    in 0s\n\n"
                    f"{stamp} (0.00 MB/s) - 'index.html' saved [{len(body)}/{len(body)}]")
        return ("Connecting to " + address + ":80... connected.\n"
                "HTTP/1.1 200 OK\n"
                "Server: nginx/1.18.0 (Ubuntu)\n"
                f"Date: {self._http_date()}\n"
                "Content-Type: text/html\n"
                f"Content-Length: {len(body)}\n"
                "Connection: keep-alive\n\n" + body)

    def _http_date(self) -> str:
        """An RFC 1123 `Date:` header value from the host's live clock."""
        return datetime.fromtimestamp(self.now_epoch(), timezone.utc).strftime(
            "%a, %d %b %Y %H:%M:%S GMT")

    def _wget_stamp(self) -> str:
        """`wget`'s `--YYYY-MM-DD HH:MM:SS--` banner, from the host's live clock."""
        return datetime.fromtimestamp(self.now_epoch(), timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S")

    def _mutate(self, executable: str, args: list[str]) -> str:
        """File-modifying commands. A real shell is SILENT on success, so these return ''."""
        operands = [a for a in args if not a.startswith("-")]
        recursive = any(a.startswith("-") and ("r" in a[1:] or "R" in a[1:]) or a == "-a"
                        for a in args)
        force = any(a.startswith("-") and "f" in a[1:].lower() for a in args)
        if executable == "touch":
            for p in operands:
                path = self._resolve(p)
                if path in self.symlinks:
                    # `touch` follows a symlink to its target (a dangling one creates it),
                    # exactly as a real touch does.
                    path = self._resolve(self.symlinks[path])
                self.files.setdefault(path, "")
                self.removed.discard(path)      # recreate what a previous `rm` tombstoned
                self.modes.setdefault(path, 0o666 & ~self.umask)
                self._touch_meta(path)
            return ""
        if executable == "mkdir":
            parents = any(a.startswith("-") and "p" in a[1:] for a in args)
            files = self._virtual_files()
            for p in operands:
                path = self._resolve(p)
                if not parents and posixpath.dirname(path) not in self._known_dirs():
                    return f"mkdir: cannot create directory '{p}': No such file or directory"
                if parents:
                    # `-p` creates EVERY missing component, not just the leaf. Registering
                    # only the leaf left `/tmp/a` and `/tmp/a/b` nonexistent while
                    # `/tmp/a/b/c` answered `stat` and `ls /tmp/a` listed its child — so
                    # `mkdir -p /tmp/a/b/c; cd /tmp/a` failed on a directory that `ls`
                    # said was there. One flag, three commands, three answers.
                    current = ""
                    for part in (q for q in path.split("/") if q):
                        current += "/" + part
                        if current in files:
                            return (f"mkdir: cannot create directory '{p}': "
                                    "Not a directory")
                        self.dirs.add(current)
                        self.removed.discard(current)
                        self._touch_meta(current)
                        self.modes.setdefault(current, 0o777 & ~self.umask)
                    continue
                self.dirs.add(path)
                self.removed.discard(path)
                self._touch_meta(path)
                self.modes.setdefault(path, 0o777 & ~self.umask)
            return ""
        if executable == "rmdir":
            # Round 4: `rmdir` answered "command not found" while `mkdir -p` worked — an
            # asymmetric coreutils, and an insider tidying up trips it immediately.
            for p in operands:
                path = self._resolve(p)
                if path not in self._known_dirs() or path in self.removed:
                    return f"rmdir: failed to remove '{p}': No such file or directory"
                children = {q for q in self._virtual_files() if q.startswith(path + "/")}
                children |= {d for d in self._known_dirs()
                             if d != path and d.startswith(path + "/")}
                if children:
                    return f"rmdir: failed to remove '{p}': Directory not empty"
                self.dirs.discard(path)
                self.removed.add(path)
                self._forget_meta(path)
            return ""
        if executable == "rm":
            # Task 4.17. `rm` used to consult only the session overlay, so `cat` of a
            # baked-in file succeeded and `rm` of the same file answered "No such file or
            # directory" — a self-contradiction in two commands. Removal is now a
            # TOMBSTONE over the whole surface, so what is readable is removable and what
            # is removable disappears from every later listing and read.
            for p in operands:
                path = self._resolve(p)
                if path in self.symlinks:
                    # `rm` on a symlink removes the LINK, not what it points at.
                    self.symlinks.pop(path, None)
                    self._forget_meta(path)
                    self.removed.discard(path)
                    continue
                if path not in self._virtual_files() and path not in self._known_dirs():
                    if force:
                        continue
                    return f"rm: cannot remove '{p}': No such file or directory"
                if path in self._known_dirs() and not recursive:
                    return f"rm: cannot remove '{p}': Is a directory"
                if path in self.hardlinks:
                    # Removing one name of a hard link leaves the other with the content:
                    # the alias is promoted to a standalone file, link count drops to 1.
                    canonical = self._content_path(path)
                    content = self._virtual_files().get(canonical, "")
                    self.hardlinks.pop(path, None)
                    self.files[path] = content
                    if canonical in self.inodes:
                        self.inodes.pop(path, None)
                    continue
                victims = {q for q in self._virtual_files()
                           if q == path or q.startswith(path + "/")}
                victims |= {d for d in self._known_dirs()
                            if d == path or d.startswith(path + "/")}
                for victim in victims:
                    self.files.pop(victim, None)
                    self.dirs.discard(victim)
                    self.removed.add(victim)
                    self._forget_meta(victim)
                # The canonical is gone, so every hard link to it stands alone with the
                # content it shared at removal time.
                for alias, target in list(self.hardlinks.items()):
                    if target == path:
                        self.files[alias] = self._virtual_files().get(path, "")
                        self.hardlinks.pop(alias, None)
                self.hardlinks.pop(path, None)
            return ""
        if executable in {"cp", "mv"}:
            if len(operands) < 2:
                return f"{executable}: missing destination file operand"
            src, dst = self._resolve(operands[-2]), self._resolve(operands[-1])
            if src not in self._virtual_files() and src not in self._known_dirs():
                return f"{executable}: cannot stat '{operands[-2]}': No such file or directory"
            if src in self._known_dirs():
                if src == dst:
                    return f"{executable}: '{operands[-1]}' and '{operands[-2]}' are the same file"
                self.dirs.add(dst)
                self.removed.discard(dst)
                self._remap_prefix(src, dst, move=executable == "mv")
                return ""
            canonical = self._content_path(src)
            self.files[dst] = self._virtual_files().get(canonical, "")
            self.removed.discard(dst)
            # `cp` keeps the content but NOT the source's inode; `mv` keeps it. Round A:
            # the inode was a function of the PATH, so `stat -c %i` changed across a
            # rename — on a real filesystem mv moves the object, and the inode follows it.
            if executable == "mv":
                # The inode TRAVELS with the rename: `stat -c %i` must print the same
                # number before and after, which is what a filesystem does. Assigned
                # explicitly from the resolved source inode (not only from a previously
                # assigned one), because a redirect-created file has the path-derived
                # inode and it must survive its rename all the same.
                self.inodes[dst] = self._inode_of(canonical)
                # mv does not touch the mtime either — only the ctime changes, and the
                # surface does not print ctime separately.
                if canonical in self.mtimes:
                    self.mtimes[dst] = self.mtimes.pop(canonical)
                elif src in self.mtimes:
                    self.mtimes[dst] = self.mtimes.pop(src)
                for table in (self.modes, self.owners):
                    if canonical in table:
                        table[dst] = table.pop(canonical)
                    elif src in table:
                        table[dst] = table.pop(src)
                if canonical in self.hardlinks:
                    self.hardlinks[dst] = self.hardlinks.pop(canonical)
                self.files.pop(canonical, None)
                self.files.pop(src, None)
                self.removed.add(src)
                self._forget_meta(src)
            else:
                # A copy is a NEW object: fresh inode, and `cp -r` of a directory copies
                # the whole subtree, which is what the -r flag on the command line means.
                self.inodes.pop(dst, None)
                self._touch_meta(dst)
                if recursive:
                    self._remap_prefix(src, dst, move=False)
            return ""
        if executable == "truncate":
            if operands:
                path = self._resolve(operands[-1])
                self.files[path] = ""
                self._touch_meta(path)
            return ""
        if executable == "mktemp":
            return "/tmp/tmp.a7Kd93LmQx"
        if executable == "mkfifo":
            for p in operands:
                self.files.setdefault(self._resolve(p), "")
            return ""
        if executable == "ln":
            # Round A (2026-10-13): `ln` and `ln -s` answered silence — which reads as
            # success — and created NOTHING, so `cat link` then answered "No such file".
            # Links are how an attacker probes traversal (`ln -s /etc/shadow lure`), so a
            # no-op ln is a fabrication tell with a two-command lag. Now real: hard links
            # share the inode and the content; symlink rows agree with readlink.
            symbolic = any(a.startswith("-") and "s" in a[1:] for a in args)
            link_force = any(a in {"-f", "--force", "-sf", "-fs"} for a in args)
            paths = list(operands)
            if not paths:
                return "ln: missing file operand"
            raw_src = paths[-2] if len(paths) > 1 else paths[0]
            raw_dst = paths[-1] if len(paths) > 1 else posixpath.basename(paths[0])
            src_path = self._resolve(raw_src)
            dst_path = self._resolve(raw_dst)
            # `ln [-s] src dstdir` drops the link INSIDE the directory with the source's
            # name, exactly as GNU does.
            if dst_path in self._known_dirs():
                dst_path = posixpath.join(dst_path, posixpath.basename(src_path))
            if symbolic:
                if not link_force and (dst_path in self._virtual_files()
                                       or dst_path in self._known_dirs()):
                    return (f"ln: failed to create symbolic link "
                            f"'{raw_dst}': File exists")
                self.symlinks[dst_path] = raw_src
                self.removed.discard(dst_path)
                self._touch_meta(dst_path)
                return ""
            canonical = self._content_path(src_path)
            if src_path not in self._virtual_files():
                return f"ln: failed to access '{raw_src}': No such file or directory"
            if canonical in self._known_dirs():
                return f"ln: '{raw_src}': hard link not allowed for directory"
            if not link_force and dst_path in self._virtual_files():
                return f"ln: failed to create hard link '{raw_dst}': File exists"
            self.hardlinks[dst_path] = canonical
            self.removed.discard(dst_path)
            if canonical in self.inodes:
                self.inodes[dst_path] = self.inodes[canonical]
            self.modes[dst_path] = self.modes.get(canonical, 0o644)
            self.mtimes[dst_path] = self.mtimes.get(canonical, self.now_epoch())
            self.owners[dst_path] = self.owners.get(canonical, self._owner_of(canonical))
            return ""
        if executable in {"chmod", "chown", "chattr"}:
            # Task 4.21. `chmod 999 /etc/passwd` used to answer silence with rc=0 while
            # every sibling error path (cat/ls/cd/rm/grep) matched GNU exactly. GNU chmod
            # validates the MODE before touching the file: an invalid numeric mode prints
            # `chmod: invalid mode: '999'` and exits 1. A command that should fail must
            # not succeed silently — the exit-status heuristic cannot rescue it, because
            # "no error text" is exactly the shape of a success.
            mode = operands[0] if operands else ""
            if executable == "chmod" and mode and not re.fullmatch(
                    r"[0-7]{3,4}|[augo]{0,3}[+-=][rwxXstugoa,]*|[0-7]{3,4},[0-7]{3,4}", mode):
                return f"chmod: invalid mode: '{mode}'"
            if executable == "chown" and mode:
                # Round A (2026-10-13): chown validated a NAME-shaped string and applied
                # nothing, so `chown deploy f; ls -l f` showed `root root` — the same
                # accepted-and-ignored defect chmod had in Round 4. Numeric owner specs
                # (`chown 1000:1000`) were also rejected, though GNU accepts them.
                if not re.fullmatch(r"[a-z_][a-z0-9_-]*(:[a-z_][a-z0-9_-]*)?|"
                                    r"\d+(:\d+)?", mode, re.I):
                    return f"chown: invalid user: '{mode}'"
                for part in mode.split(":"):
                    if not part.isdigit() and part not in _ACCOUNT_IDS \
                            and part not in _SYSTEM_ACCOUNTS:
                        return f"chown: invalid user: '{part}'"
            for p in operands[1:]:
                path = self._resolve(p)
                # Existence is judged over the WHOLE surface, not the session overlay —
                # the same rule Task 4.17 taught `rm`. `/etc/passwd` is baked in but not
                # in `self.files`, and `chmod 644 /etc/passwd` must succeed.
                if path not in self._virtual_files() and path not in self._known_dirs():
                    return f"{executable}: cannot access '{p}': No such file or directory"
            if executable == "chmod":
                # APPLY it. Round 4: chmod validated the mode, exited 0, and left the file
                # at 0644 — "accepted and silently ignored", which an insider verifying
                # their own hardening finds in one command. The mode now lives on the path,
                # so `ls -l` and `stat` report what was actually set.
                for p in operands[1:]:
                    path = self._resolve(p)
                    is_dir = path in self._known_dirs()
                    current = self.modes.get(path, 0o755 if is_dir else 0o644)
                    updated = _apply_mode_spec(current, mode, is_dir=is_dir)
                    if updated is not None:
                        self.modes[path] = updated
            if executable == "chown":
                # APPLY it here too. `chown deploy f` sets the user and LEAVES the group
                # (GNU's behaviour); `chown deploy:deploy f` sets both.
                user_spec, _, group_spec = mode.partition(":")
                for p in operands[1:]:
                    path = self._content_path(self._resolve(p))
                    current = self.owners.get(path, self._owner_of(path))
                    current_user, _, current_group = current.partition(":")
                    if not current_group:
                        current_group = current_user
                    new_user = self._resolve_owner(user_spec, current_user)
                    if new_user is None:
                        return f"chown: invalid user: '{user_spec}'"
                    if group_spec:
                        new_group = self._resolve_owner(group_spec, current_group)
                        if new_group is None:
                            return f"chown: invalid group: '{group_spec}'"
                    else:
                        new_group = current_group
                    self.owners[path] = f"{new_user}:{new_group}"
                    # Ownership belongs to the inode: every hard link shows it too.
                    for alias, target in self.hardlinks.items():
                        if target == path:
                            self.owners[alias] = self.owners[path]
            return ""
        return ""

    def _resolve_owner(self, spec: str, current: str) -> str | None:
        """Resolve one owner spec (name or numeric uid) to a name, or None if unknown."""
        if spec.isdigit():
            for name, (uid, _gid) in list(_ACCOUNT_IDS.items()) + list(_SYSTEM_ACCOUNTS.items()):
                if str(uid) == spec:
                    return name
            return spec if spec == "0" else None
        if spec == "" or spec == current:
            return current
        if spec in _ACCOUNT_IDS or spec in _SYSTEM_ACCOUNTS:
            return spec
        return None

    def _remap_prefix(self, src: str, dst: str, *, move: bool) -> None:
        """Move (or copy) a whole subtree from `src` to `dst` across every table.

        Round A: `mv /root/vault /root/vault2` renamed the DIRECTORY but left the child
        files under the old path — `cat /root/vault2/s.txt` answered "No such file" while
        `ls /root/vault` still listed s.txt. A directory rename that does not carry its
        children is a filesystem that is not a filesystem. The overlay tables are keyed by
        absolute path, so the rename is a prefix rewrite across all of them at once.
        """
        def _new(key: str) -> str:
            return dst + key[len(src):]

        for table in (self.files, self.removed, self.modes, self.mtimes,
                      self.owners, self.inodes, self.hardlinks, self.symlinks):
            if isinstance(table, set):
                for key in [k for k in table if k == src or k.startswith(src + "/")]:
                    table.add(_new(key))
                    if move:
                        table.discard(key)
            else:
                for key in [k for k in table if k == src or k.startswith(src + "/")]:
                    table[_new(key)] = table[key]
                    if move:
                        table.pop(key, None)
        for key in [k for k in self.dirs if k == src or k.startswith(src + "/")]:
            self.dirs.add(_new(key))
            if move:
                self.dirs.discard(key)
        if move:
            self._forget_meta(src)
            if src in self.inodes:
                self.inodes[dst] = self.inodes.pop(src)

    def _read(self, operands: list[str], stdin: str = "") -> str:
        """The last operand's content if it names a virtual file, else stdin."""
        if not operands:
            return stdin
        return self._virtual_files().get(self._lookup(operands[-1]), "")

    def _wc(self, args: list[str], operands: list[str], stdin: str) -> str:
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        # `wc -l` counts NEWLINE CHARACTERS, not lines. splitlines() was chosen in Task 4.18
        # to stop `wc -l f` and `cat f | wc -l` disagreeing, but it made BOTH wrong: a 3-byte
        # file "abc" with no trailing newline reported 1 line where GNU reports 0, and
        # "x\ny" reported 2 where GNU reports 1. The disagreement it was hiding came from the
        # PIPE inventing a terminator for `cat` (fixed at the pipe boundary), so counting
        # "\n" now matches GNU and the two paths still agree — /etc/passwd has 23 newlines and
        # no trailing one, and both forms say 23.
        if not operands:
            text = stdin
            return _wc_line(text.count("\n"), len(text.split()), len(text), flags, "")
        # A missing operand is an ERROR, not a zero. `wc -c /tmp/nope` answered
        # "0 /tmp/nope" with exit 0, which is indistinguishable from an empty file and
        # breaks `wc -c f` as an existence test.
        error = self._require_files(operands, "wc")
        if error is not None:
            return error
        files = self._virtual_files()
        out: list[str] = []
        totals = [0, 0, 0]
        for name in operands:
            text = files.get(self._lookup(name), "")
            counts = [text.count("\n"), len(text.split()), len(text)]
            totals = [totals[i] + counts[i] for i in range(3)]
            out.append(_wc_line(*counts, flags, name))
        if len(operands) > 1:
            out.append(_wc_line(*totals, flags, "total"))
        return "\n".join(out)

    def _path_ancestors(self, path: str) -> list[str]:
        """Every directory from `/` down to `path`, so an extract can create the tree."""
        parts = [part for part in path.split("/") if part]
        return ["/" + "/".join(parts[:index]) for index in range(1, len(parts) + 1)]

    def _archive_bytes(self, target: str) -> bytes | None:
        """The stored archive as bytes, or ``None`` when it does not exist.

        The body is stored latin-1 decoded so a gzip blob survives the text-only overlay
        byte for byte; encoding it back is exact.
        """
        content = self._virtual_files().get(self._resolve(target))
        if content is None:
            return None
        try:
            raw = content.encode("latin-1")
        except UnicodeEncodeError:
            raw = content.encode("utf-8")
        if raw[:2] == b"\x1f\x8b":
            try:
                return gzip.decompress(raw)
            except OSError:
                return raw
        return raw

    def _tar_entries(self, members: list[str], base: str
                     ) -> tuple[list[tuple[str, bytes, bool]] | None, object]:
        """(entries, names) for `tar c`, or (None, offending-member) if one is missing."""
        files = self._virtual_files()
        dirs = self._known_dirs()
        entries: list[tuple[str, bytes, bool]] = []
        names: list[str] = []
        for member in members:
            if member.startswith("/"):
                real = self._lookup(member)
                stored = member.lstrip("/")
            else:
                real = self._lookup(posixpath.normpath(posixpath.join(base, member)))
                stored = posixpath.relpath(real, base)
            if real in dirs:
                prefix = stored.rstrip("/")
                entries.append((prefix + "/", b"", True))
                names.append(prefix + "/")
                children: list[tuple[str, str, bool]] = []
                for child in files:
                    if child.startswith(real.rstrip("/") + "/"):
                        children.append(
                            (child, prefix + "/" + child[len(real.rstrip("/")) + 1:], False))
                # Nested DIRECTORIES are members too: `tar tzf` lists `tmp/t/sub/`, and a
                # listing that skips them disagrees with `find` about the tree it archived.
                for child_dir in dirs:
                    if child_dir != real and child_dir.startswith(real.rstrip("/") + "/"):
                        children.append(
                            (child_dir,
                             prefix + "/" + child_dir[len(real.rstrip("/")) + 1:] + "/",
                             True))
                for child, name, is_dir in sorted(children):
                    entries.append((name, b"" if is_dir else files[child].encode("utf-8"),
                                    is_dir))
                    names.append(name)
                continue
            if real in files:
                entries.append((stored, files[real].encode("utf-8"), False))
                names.append(stored)
                continue
            return None, member
        return entries, names

    def _tool(self, executable: str, args: list[str], stdin: str = "") -> str:
        """Utilities that read, hash, filter or stream. Never real I/O."""
        operands = [a for a in args if not a.startswith("-")]
        if executable in {"md5sum", "sha1sum", "sha256sum"}:
            # The digest is of the file's CONTENT, not of its name. Passing the operand
            # straight to _digest hashed the path string, so `/tmp/q` returned the same
            # hash forever no matter what was written to it — a rewritten file kept its old
            # md5 while `cat` showed the new text, which no filesystem can do (capstone F1,
            # critical; the same frozen hash also let `stat` answer for a deleted file, F4).
            if not operands:
                return f"{_digest(executable, stdin)}  -" if stdin else ""
            files = self._virtual_files()
            lines: list[str] = []
            for operand in operands:
                path = self._lookup(operand)
                if path in files:
                    lines.append(f"{_digest(executable, files[path])}  {operand}")
                else:
                    lines.append(f"{executable}: {operand}: No such file or directory")
            return "\n".join(lines)
        if executable == "base64":
            # Of the FILE, not a canned string. Returning identical bytes for every input
            # was a one-command tell — `base64 /etc/hostname; base64 /etc/passwd` differed
            # in nothing, which no encoder does. Task 4.15 added it as a probe.
            return base64.b64encode(self._read(operands, stdin).encode()).decode()
        if executable == "wc":
            return self._wc(args, operands, stdin)
        if executable == "sed":
            script = operands[0] if operands else ""
            files = operands[1:]
            error = self._require_files(files, "sed")
            if error is not None:
                return error
            return _sed(script, self._read(files, stdin), quiet="-n" in args)
        if executable == "awk":
            # The PROGRAM is the first non-option operand, and a bare condition
            # (`NR==2`, `$1=="x"`) has no braces — picking only `{...}` tokens made awk
            # treat the condition as a FILE and answer "No such file or directory".
            rest = list(args)
            separator: str | None = None
            index = 0
            while index < len(rest):
                arg = rest[index]
                if arg == "-F" and index + 1 < len(rest):
                    separator = rest[index + 1]
                    del rest[index:index + 2]
                    continue
                if arg.startswith("-F") and len(arg) > 2:
                    separator = arg[2:]
                    del rest[index]
                    continue
                if arg == "-v" and index + 1 < len(rest):
                    del rest[index:index + 2]
                    continue
                if arg.startswith("-"):
                    del rest[index]
                    continue
                index += 1
            program = rest[0] if rest else ""
            files = rest[1:]
            error = self._require_files(files, "awk")
            if error is not None:
                return error
            return _awk(program, self._read(files, stdin), separator=separator)
        if executable == "sort":
            # Round B: `sort` was a lexicographic no-op that also ignored its FILE operands
            # (`sort /etc/passwd` sorted nothing), `sort -n` put 755 before 9, and -r/-u/-f
            # meant nothing. Every one of those is a command an attacker uses to read a
            # table (`ls /proc | grep -E '^[0-9]+$' | sort -n | tail -5`), and a sort that
            # silently does not sort is the same class of tell as a printf that does not
            # print.
            operands = [a for a in args if not a.startswith("-")]
            check_only = any(a.startswith("-") and not a.startswith("--")
                             and "c" in a[1:] for a in args)
            if operands:
                files = self._virtual_files()
                lines: list[str] = []
                for t in operands:
                    path = self._resolve(t)
                    lines.extend(files.get(path, "").splitlines())
            else:
                lines = stdin.splitlines()
            numeric = any(a.startswith("-") and not a.startswith("--") and "n" in a[1:]
                          for a in args)
            reverse = any(a.startswith("-") and not a.startswith("--") and "r" in a[1:]
                          for a in args)
            unique = any(a.startswith("-") and not a.startswith("--") and "u" in a[1:]
                         for a in args)
            fold = any(a.startswith("-") and not a.startswith("--") and "f" in a[1:]
                       for a in args)
            human = any(a.startswith("-") and not a.startswith("--") and "h" in a[1:]
                        for a in args)
            if check_only:
                # `sort -c` CHECKS and reports; it does not sort. It sorted-and-printed,
                # so the standard `if sorted; then …` guard could never see disorder —
                # and it printed the whole file, which is the opposite of a check.
                human = any(a.startswith("-") and not a.startswith("--")
                            and "h" in a[1:] for a in args)
                key = (_numeric_key if numeric else
                       _human_key if human else
                       str.casefold if fold else (lambda text: text))
                for index in range(1, len(lines)):
                    if key(lines[index - 1]) > key(lines[index]):
                        self.last_status = 1
                        # GNU writes `sort: FILE:LINE: disorder: TEXT` — no space after the
                        # colon. The spaced form matched no version of coreutils.
                        return (f"sort: {operands[0] if operands else '-'}:"
                                f"{index + 1}: disorder: {lines[index]}")
                self.last_status = 0
                return ""
            if fold:
                lines.sort(key=str.casefold)
            elif numeric:
                lines.sort(key=_numeric_key)
            elif human:
                lines.sort(key=_human_key)
            else:
                lines.sort()
            if reverse:
                lines.reverse()
            if unique:
                deduped: list[str] = []
                for line in lines:
                    if not deduped or line != deduped[-1]:
                        deduped.append(line)
                lines = deduped
            return "\n".join(lines)
        if executable == "uniq":
            # `uniq` ignored BOTH its flags and its file operand. `uniq -c` printed the
            # deduplicated lines with no counts, `-d`/`-u` did nothing, and
            # `uniq /etc/hostname` answered "" because it only ever read stdin — so the
            # file form, which is how uniq is normally used, looked like an empty file.
            flags = "".join(a[1:] for a in args
                            if a.startswith("-") and not a.startswith("--"))
            text = stdin
            if operands:
                error = self._require_files(operands, "uniq")
                if error is not None:
                    return error
                text = self._virtual_files().get(self._lookup(operands[-1]), "")
            groups: list[tuple[str, int]] = []
            for line in text.splitlines():
                if groups and groups[-1][0] == line:
                    groups[-1] = (line, groups[-1][1] + 1)
                else:
                    groups.append((line, 1))
            if "d" in flags:
                groups = [g for g in groups if g[1] > 1]
            elif "u" in flags:
                groups = [g for g in groups if g[1] == 1]
            if "c" in flags:
                # GNU pads the count to seven columns: `      2 a`.
                return "\n".join(f"{count:7d} {line}" for line, count in groups)
            return "\n".join(line for line, _count in groups)
        if executable in {"tr", "cut", "strings", "xargs", "tee"}:
            if executable == "tr":
                # Round B: `tr` passed stdin through UNCHANGED, so
                # `cat /proc/1/cmdline | tr '\0' ' '` returned raw NUL bytes — the
                # standard way to read a process table's command lines. A filter that
                # does not filter is the same silent-failure class as `sort` without -n.
                return _tr(args, stdin)
            if executable == "cut":
                # Round D: `cut -d: -f1 /etc/passwd` returned NOTHING — the file operand
                # was ignored, so the filter only ever saw empty stdin. `cut -d: -f1` on
                # /etc/passwd is the first half of every account-enumeration pipeline.
                return _cut(args, operands, stdin, self._virtual_files(), self._resolve)
            if executable == "tee":
                return _tee(args, operands, stdin, self.files, self._resolve,
                            self.removed, self._touch_meta)
            if executable == "xargs":
                # `which xargs` answered /usr/bin/xargs and the command did NOTHING but
                # echo stdin — so `echo /etc/hostname | xargs cat` printed the PATH instead
                # of the file. A tool the surface claims to have must not be a no-op.
                return self._xargs(args, stdin)
            return stdin
        if executable in {"nl", "tac", "rev", "expand"}:
            # Coreutils the host advertises and the table did not implement, so all four
            # answered "" for a file that plainly has content. They live OUTSIDE the
            # filter bucket above on purpose: nesting them there left them unreachable.
            if executable == "nl":
                # GNU numbers NON-EMPTY lines by default, six columns wide, then a tab.
                width = 6
                all_lines = False
                rest: list[str] = []
                for arg in args:
                    if arg == "-ba":
                        all_lines = True
                    elif arg.startswith("-b"):
                        all_lines = "a" in arg[1:]
                    elif arg.startswith("-w") and arg[2:].isdigit():
                        width = int(arg[2:])
                    elif not arg.startswith("-"):
                        rest.append(arg)
                body = self._read(rest, stdin)
                out: list[str] = []
                number = 0
                for line in body.splitlines():
                    if line.strip() or all_lines:
                        number += 1
                        out.append(f"{number:>{width}}\t{line}")
                    else:
                        out.append("\t" + line)
                return "\n".join(out)
            if executable == "tac":
                # Reverse the LINES, keeping each line's own terminator.
                body = self._read(operands, stdin)
                return "".join(reversed(body.splitlines(keepends=True)))
            if executable == "rev":
                # Reverse each line's CHARACTERS.
                body = self._read(operands, stdin)
                return "\n".join(line[::-1] for line in body.splitlines())
            # `expand`: tabs become spaces at the next 8-column stop (`-t N` changes it).
            stop = 8
            rest = []
            for arg in args:
                if arg.startswith("-t") and arg[2:].isdigit():
                    stop = int(arg[2:])
                elif not arg.startswith("-"):
                    rest.append(arg)
            body = self._read(rest, stdin)
            out = []
            for line in body.splitlines():
                column = 0
                rendered = []
                for ch in line:
                    if ch == "\t":
                        spaces = stop - (column % stop) if stop else 1
                        rendered.append(" " * spaces)
                        column += spaces
                    else:
                        rendered.append(ch)
                        column += 1
                out.append("".join(rendered))
            return "\n".join(out)
        if executable in {"kill", "killall", "pkill"}:
            # Round C: `killall rsyslogd` printed nothing (reads as success) and `ps aux`
            # still listed rsyslogd — a kill that does not kill. `kill 999` on a pid that
            # does not exist was silent too, where a real kill says "No such process".
            return self._kill(executable, args)
        if executable in {"tar", "gzip", "gunzip", "zip", "unzip"}:
            # Round C: tar/gzip were silent NO-OPS that created nothing — the classic
            # accepted-and-ignored defect, found when `ls -la /root/stage` showed no
            # loot.tgz after a successful-looking `tar czf`.
            return self._archive(executable, args)
        if executable == "stat":
            # Round A (2026-10-13): stat answered ONLY the last operand (so `stat a b`
            # reported b and pretended a did not exist) and ignored `-c`/`--format` entirely,
            # answering the verbose block for `stat -c '%i %n'`. Both are commands an
            # accountant types on purpose, and a tool that drops one of the two files you
            # asked about is not answering the question it was asked.
            fmt: str | None = None
            follow = False
            names: list[str] = []
            i = 0
            while i < len(args):
                arg = args[i]
                if arg in {"-c", "--format"}:
                    fmt = args[i + 1] if i + 1 < len(args) else ""
                    i += 2
                    continue
                if arg.startswith("--format="):
                    fmt = arg.split("=", 1)[1]
                    i += 1
                    continue
                if arg in {"-L", "--dereference"}:
                    follow = True
                    i += 1
                    continue
                if arg.startswith("-") and arg != "-":
                    i += 1
                    continue
                names.append(arg)
                i += 1
            if not names:
                names = ["."]
            blocks: list[str] = []
            for name in names:
                blocks.append(self._stat_one(name, fmt=fmt, follow=follow))
            return "\n".join(blocks)
        if executable == "file":
            # `file` must READ the file. Task 4.18: it answered "ASCII text" for every path,
            # including `/usr/bin/sudo`, while `stat` reported mode 4755 and 22491 bytes — so
            # a live AI attacker had `stat` and `file` disagreeing about the same inode, and
            # a setuid bit on a text file is impossible output.
            name = operands[-1] if operands else "."
            target = self._lookup(name)
            content = self._virtual_files().get(target)
            if content is None:
                return f"{name}: cannot open `{name}' (No such file or directory)"
            if content.startswith("\x7fELF"):
                return (f"{name}: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), "
                        "dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, "
                        "BuildID[sha1]=9c1f4b7a2e5d8f0c3a6b9e2d5f8a1c4b7e0d3f6a, "
                        "for GNU/Linux 3.2.0, stripped")
            if not content:
                return f"{name}: empty"
            return f"{name}: ASCII text"
        if executable == "readlink":
            # usrmerge: `/bin` IS a symlink, and `readlink /bin` prints `usr/bin`. The surface
            # answered `/bin` (its own path), which no symlink ever resolves to. Round A
            # added the attacker's own `ln -s` links to the same answer, so `readlink` and
            # `ls -l` cannot disagree about a link the attacker created.
            if not operands:
                return ""
            target = self._resolve(operands[-1])
            if target in self.symlinks:
                if "-f" in args:
                    # `-f` is "canonicalise", i.e. follow the WHOLE chain. Resolving one
                    # hop returned the intermediate link, so `readlink -f c` answered
                    # `/tmp/b` while `realpath c` answered `/tmp/a` — two commands, two
                    # answers about the same path.
                    return self._resolve_symlinked(self._follow_symlink(target))
                return self.symlinks[target]
            if target in _SYMLINKS:
                return posixpath.relpath(_SYMLINKS[target], posixpath.dirname(target))
            return "" if "-f" not in args else target
        if executable == "realpath":
            if not operands:
                return ""
            target = self._resolve(operands[-1])
            seen: set[str] = set()
            while target in self.symlinks and target not in seen:
                seen.add(target)
                target = self._resolve(self.symlinks[target])
            return _SYMLINKS.get(target, target)
        if executable == "basename":
            return posixpath.basename(operands[-1]) if operands else ""
        if executable == "dirname":
            return posixpath.dirname(operands[-1]) if operands else ""
        # Round A note: this trailing return is the FALL-THROUGH for tools with no branch
        # (`tar`, `gzip`, …). Losing it once made every such command return None, and
        # `_status_of` crashed on `None.lower()` — a handler-table edit that broke a
        # command nobody was looking at. The table's edges matter as much as its entries.
        return ""

    def _kill(self, executable: str, args: list[str]) -> str:
        """`kill PID…`, `killall NAME…`, `pkill PATTERN` against the process table."""
        rows = self._ps().splitlines()[1:]
        by_pid = {r.split()[1]: r for r in rows}
        by_name = {}
        for row in rows:
            fields = row.split(None, 10)
            if len(fields) > 10:
                by_name.setdefault(posixpath.basename(fields[10].split()[0]), []).append(
                    fields[1])
        operands = [a for a in args if not a.startswith("-")]
        if not operands:
            return f"usage: {executable} [options] <target>"
        if executable == "kill":
            errors = []
            for token in operands:
                if not token.isdigit():
                    errors.append(f"kill: {token}: arguments must be process or job IDs")
                    continue
                if token in by_pid:
                    self.killed.add(token)
                else:
                    errors.append(f"kill: ({token}) - No such process")
            self.last_status = 1 if errors else 0
            return "\n".join(errors)
        killed_any = False
        errors = []
        for name in operands:
            if executable == "killall":
                matches = by_name.get(posixpath.basename(name), [])
            else:
                matches = [pid for pname, pids in by_name.items() if name in pname
                           for pid in pids]
            if matches:
                self.killed.update(matches)
                killed_any = True
            else:
                errors.append(f"{name}: no process found")
        self.last_status = 0 if killed_any else 1
        return "\n".join(errors)

    def _xargs(self, args: list[str], stdin: str) -> str:
        """`xargs` — build and run command lines from stdin.

        Whitespace-separated (quotes honoured), `-n N` caps the arguments per run, and
        `-I{}` replaces `{}` and runs once per argument. GNU's `-r` (no-run-if-empty) is
        the default here because running the command with no arguments is rarely what a
        caller means on a decoy host.
        """
        batch = 0
        replace_token: str | None = None
        command: list[str] = []
        index = 0
        while index < len(args):
            arg = args[index]
            if arg == "-n" and index + 1 < len(args) and args[index + 1].isdigit():
                batch = int(args[index + 1])
                index += 2
                continue
            if arg.startswith("-n") and arg[2:].isdigit():
                batch = int(arg[2:])
            elif arg.startswith("-I") and len(arg) > 2:
                replace_token = arg[2:]
            elif arg in {"-r", "--no-run-if-empty", "-t", "-0"}:
                pass                             # -t (echo) and -0 are accepted, ignored
            elif not arg.startswith("-") and not command:
                command = args[index:]
                break
            index += 1
        if not command:
            command = ["echo"]
        try:
            words = shlex.split(stdin)
        except ValueError:
            words = stdin.split()
        if not words:
            return ""
        outputs: list[str] = []
        if replace_token is not None:
            for word in words:
                line = " ".join(part.replace(replace_token, word) for part in command)
                chunk = self._execute(line)
                if chunk:
                    outputs.append(chunk)
            return _join_lines(outputs)
        size = batch if batch > 0 else len(words)
        for start_at in range(0, len(words), size):
            line = " ".join(command + words[start_at:start_at + size])
            chunk = self._execute(line)
            if chunk:
                outputs.append(chunk)
        return _join_lines(outputs)

    def _archive(self, executable: str, args: list[str]) -> str:
        """`tar`/`gzip`/`zip` create real entries in the overlay (Round C).

        The body is a small deterministic stub — the point is that the FILE EXISTS
        afterwards, appears in `ls`, has a size, and can be listed by the same tool that
        made it. A silent no-op here is the accepted-and-ignored defect: the attacker
        stages loot, the listing shows nothing, and the host has told on itself.
        """
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        operands = [a for a in args if not a.startswith("-")]
        if executable == "tar":
            # The classic invocation has NO dash: `tar czf out.tgz src` carries its flags
            # in the first operand. Reading only dashed flags meant the most common tar
            # form created nothing (measured — my own first fix missed it).
            if operands and re.fullmatch(r"[a-z]+", operands[0]) and len(operands[0]) > 1:
                flags += operands[0]
                operands = operands[1:]
            create = "c" in flags
            listing = "t" in flags
            extract = "x" in flags
            change_dir: str | None = None
            if "-C" in operands:
                position = operands.index("-C")
                if position + 1 < len(operands):
                    change_dir = operands[position + 1]
                    operands = operands[:position] + operands[position + 2:]
            base = self._resolve(change_dir) if change_dir else self.cwd
            target = next((a for a in operands if a.endswith((".tar", ".tar.gz", ".tgz",
                                                              ".tar.bz2", ".tar.xz"))), None)
            if target is None and operands:
                target = operands[0]
            if create and target:
                path = self._resolve(target)
                entries, names = self._tar_entries(
                    [p for p in operands if p != target], base)
                if entries is None:
                    self.last_status = 2
                    return (f"tar: {names}: Cannot stat: No such file or directory\n"
                            "tar: Exiting with failure status due to previous errors")
                # A REAL ustar archive, not a fixed stub. The stub was 35-42 bytes for any
                # input, so `tar czf` of a 1-byte file and of a 1 MB tree were byte-for-byte
                # the same size, and `tar t` could only list the top-level operands because
                # the members were never written down. `tar x` then created EMPTY files at
                # the ORIGINAL absolute paths — it exited 0 and restored nothing, which is
                # silent data loss rather than a missing feature.
                raw = _tar_build(entries)
                if "z" in flags:
                    raw = gzip.compress(raw, compresslevel=9, mtime=0)
                self.files[path] = raw.decode("latin-1")
                self.removed.discard(path)
                self.dirs.discard(path)
                self._touch_meta(path)
                self.archives[path] = names
                return ""
            if listing and target:
                raw = self._archive_bytes(target)
                if raw is None:
                    self.last_status = 2
                    return (f"tar: {target}: Cannot open: No such file or directory\n"
                            f"tar: Error is not recoverable: exiting now")
                return "\n".join(name for name, _data, _is_dir in _tar_parse(raw))
            if extract and target:
                raw = self._archive_bytes(target)
                if raw is None:
                    self.last_status = 2
                    return (f"tar: {target}: Cannot open: No such file or directory\n"
                            f"tar: Error is not recoverable: exiting now")
                for name, data, is_dir in _tar_parse(raw):
                    destination = self._resolve(posixpath.join(base, name))
                    if is_dir:
                        for component in self._path_ancestors(destination):
                            self.dirs.add(component)
                            self.removed.discard(component)
                        continue
                    parent = posixpath.dirname(destination)
                    if parent:
                        for component in self._path_ancestors(parent):
                            self.dirs.add(component)
                            self.removed.discard(component)
                    self.files[destination] = data.decode("utf-8", "replace")
                    self.removed.discard(destination)
                    self.dirs.discard(destination)
                    self._touch_meta(destination)
                return ""
            return ""
        if executable == "gzip":
            if not operands:
                return ""
            src = self._resolve(operands[-1])
            if src not in self._virtual_files():
                self.last_status = 1
                return f"gzip: {operands[-1]}: No such file or directory"
            # A real gzip REPLACES the file with its .gz form.
            self.files[src + ".gz"] = self._virtual_files().get(src, "")
            self.files.pop(src, None)
            self.removed.add(src)
            self.removed.discard(src + ".gz")   # the .gz may have been rm'd earlier
            self._touch_meta(src + ".gz")
            return ""
        if executable == "gunzip":
            if not operands:
                return ""
            src = self._resolve(operands[-1])
            if not src.endswith(".gz") or src not in self._virtual_files():
                self.last_status = 1
                return f"gunzip: {operands[-1]}: No such file or directory"
            self.files[src[:-3]] = self._virtual_files().get(src, "")
            self.files.pop(src, None)
            self.removed.add(src)
            # The restored name may still carry gzip's own tombstone; clearing it is what
            # makes the file REAPPEAR in `ls` (measured: the round-trip left an empty dir).
            self.removed.discard(src[:-3])
            self._touch_meta(src[:-3])
            return ""
        if executable == "zip":
            if len(operands) < 2:
                return "zip error: Nothing to do!"
            target = self._resolve(operands[0])
            members = [self._resolve(p) for p in operands[1:]]
            self.files[target] = _ARCHIVE_STUB.format(members="\n".join(members))
            self.removed.discard(target)
            self._touch_meta(target)
            self.archives[target] = members
            return ("  adding: " + " (deflated 42%)".join(
                posixpath.basename(m) for m in members))
        if executable == "unzip":
            listing = "-l" in args
            target = self._resolve(operands[-1]) if operands else ""
            if target not in self._virtual_files():
                self.last_status = 9
                return f"unzip:  cannot find or open {operands[-1] if operands else ''}"
            members = self.archives.get(target, [])
            if listing:
                rows = ["  Length      Date    Time    Name",
                        "---------  ---------- -----   ----"]
                rows += [f"     1024  2026-10-11 14:32   {posixpath.basename(m)}"
                         for m in members]
                rows.append("---------                     -------")
                return "\n".join(rows)
            for member in members:
                self.files.setdefault(member, "")
            return "\n".join(f"  inflating: {posixpath.basename(m)}" for m in members)
        return ""

    def _stat_one(self, name: str, *, fmt: str | None = None,
                  follow: bool = False) -> str:
        path = self._resolve(name)
        files = self._virtual_files()
        # `/bin` IS a symlink on a usrmerge box, so `stat /bin` (lstat) must report a LINK
        # while `stat /bin/awk` reports the file it reaches. Reporting "directory" for
        # /bin contradicted `readlink /bin` and `ls -ld /bin` in two consecutive commands.
        is_symlink = path in self.symlinks or path in _SYMLINKS
        kernel_target = self._kernel_link_target(path)
        if (is_symlink or kernel_target is not None) and not follow:
            if path in _SYMLINKS:
                link_target = posixpath.relpath(_SYMLINKS[path], posixpath.dirname(path))
            else:
                link_target = (self.symlinks.get(path) or kernel_target or "")
            epoch = self._mtime_epoch(path)
            stamp = _stamp_at(epoch)
            if fmt is not None:
                return self._stat_format(fmt, name=name, path=path, size=len(link_target),
                                         mode="0777/lrwxrwxrwx", is_dir=False,
                                         stamp=stamp, epoch=epoch, links=1)
            return (f"  File: {name} -> {link_target}\n  Size: {len(link_target):<10}\t"
                    f"Blocks: 8         IO Block: 4096   symbolic link\n"
                    f"Device: 8,1\tInode: {self._inode_of(path):<12}Links: 1\n"
                    f"Access: (0777/lrwxrwxrwx)  Uid: ({self._uid_gid_of(path)})\n"
                    f"Access: {stamp}\n"
                    f"Modify: {stamp}\n"
                    f"Change: {stamp}")
        if is_symlink:
            # `-L` follows the link. Both link tables must be consulted: `/bin` lives in
            # `_SYMLINKS`, not in the attacker's `symlinks` overlay.
            path = self._resolve(self.symlinks.get(path) or _SYMLINKS[path])
            name = path
        if kernel_target is not None:
            path = self._resolve(kernel_target)
            name = path
        # The static usrmerge links resolve component-wise (stat follows every component
        # but the last), so `stat /bin/awk` reports /usr/bin/awk's metadata under the name
        # the caller typed.
        path = self._resolve_symlinked(path)
        canonical = self._content_path(path)
        content = files.get(canonical)
        is_dir = content is None and canonical in self._known_dirs() and canonical not in self.removed
        if content is None and not is_dir:
            # A real `stat` on a missing path is an ERROR. The old version had no
            # existence check at all, so a deleted file still got a full metadata block
            # (and a fabricated 4096-byte size) while `cat` said it was gone — `stat`
            # was the liar in a three-way contradiction an insider finds in one command
            # (Round 4, the finding the attacker ranked highest).
            return f"stat: cannot statx '{name}': No such file or directory"
        # The size must be the file's REAL (fabricated) length, or `stat` and `wc -c`
        # disagree about the same path — the cross-command class Task 4.15 established.
        size = len(content) if content is not None else 4096
        if canonical in _SETUID_PATHS:
            mode = "4755/-rwsr-xr-x"
        elif is_dir:
            mode = "0755/drwxr-xr-x"
        elif content is not None and canonical.startswith("/usr/bin/"):
            mode = "0755/-rwxr-xr-x"
        else:
            mode = "0644/-rw-r--r--"
        if canonical in self.modes:
            numeric = self.modes[canonical]
            mode = (f"{numeric:04o}/"
                    f"{_mode_string(numeric, directory=is_dir, setuid=canonical in _SETUID_PATHS)}")
        # A path the attacker wrote carries its real write time; a baked-in one carries
        # its deterministic stamp. Never a time from before the machine booted.
        #
        # This MUST be `_mtime_epoch`, the same source `ls -l` and `find -newermt` read.
        # It used to be `self.mtimes.get(path, _BOOT_EPOCH - 86_400)`, a CONSTANT fallback,
        # so every baked-in file on the box reported the identical mtime in `stat` while
        # `ls -l` showed a per-name date and `find -newermt` filtered on yet another value:
        # three views of one inode disagreeing, and `stat` claiming a whole filesystem
        # written in the same second — the same class as the shared-inode defect (F1).
        epoch = self._mtime_epoch(canonical)
        moment = datetime.fromtimestamp(epoch, timezone.utc)
        stamp = moment.strftime("%Y-%m-%d %H:%M:%S.000000000 +0000")
        if fmt is not None:
            return self._stat_format(fmt, name=name, path=canonical, size=size,
                                     mode=mode, is_dir=is_dir, stamp=stamp,
                                     epoch=epoch, links=self._link_count(canonical))
        owner_pair = self._uid_gid_of(canonical)
        return (f"  File: {name}\n  Size: {size:<10}\tBlocks: {size // 512 + 8:<4}"
                f"IO Block: 4096   {'directory' if is_dir else 'regular file'}\n"
                # A per-path inode. The literal 262146 here made every file on the box
                # share one inode — physically impossible, and the single proof a live
                # attacker used to call the host fabricated (capstone F1, critical). The
                # number now TRAVELS with `mv`, which is what `stat -c %i` expects.
                f"Device: 8,1\tInode: {self._inode_of(canonical):<12}"
                f"Links: {self._link_count(canonical)}\n"
                f"Access: ({mode})  Uid: ({owner_pair})\n"
                f"Access: {stamp}\n"
                f"Modify: {stamp}\n"
                f"Change: {stamp}")

    def _uid_gid_of(self, path: str) -> str:
        """The `Uid: (uid/name)  Gid: (gid/name)` pair stat prints, per what `chown` set."""
        owner = self.owners.get(path)
        if owner:
            user, _, group = owner.partition(":")
            uid = "1000" if user == "deploy" else "0"
            gid = "1000" if group == "deploy" else "0"
            return f"{uid:>5}/{user:<7s} Gid: ({gid:>5}/{group:<6s}"
        return "    0/    root  )   Gid: (    0/    root"

    def _stat_format(self, fmt: str, *, name: str, path: str, size: int,
                     mode: str, is_dir: bool, stamp: str, epoch: float,
                     links: int) -> str:
        """`stat -c FORMAT` — the specifiers that carry meaning, the rest passed through.

        The epoch family (`%X`, `%Y`, `%Z`, `%W`) is SECONDS SINCE EPOCH, an integer, and it
        is what every shell script reads: `find -newer`, `touch -d @$(stat -c %Y f)`, and
        `$((now - mt))`. They used to return the human stamp, so

            mt=$(stat -c %Y /etc/passwd); now=$(date +%s); echo $((now-mt))

        printed `bash: mt=2026-08-23: command not found` and then arithmetic on a string —
        while `date +%s` in the same session answered in epoch, so the two commands
        contradicted each other about the clock. `%x`/`%y`/`%z` stay human-readable, as they
        are in GNU stat.
        """
        numeric = mode.split("/", 1)[0]
        seconds = str(int(epoch))
        substitutions = {
            "n": name, "N": f"'{name}'", "i": str(self._inode_of(path)),
            "h": str(links), "s": str(size), "b": str(size // 512), "B": "512",
            "o": "4096", "d": "8,1", "t": "81", "T": "1",
            "F": ("symbolic link" if mode.endswith("lrwxrwxrwx")
                  else "directory" if is_dir else "regular file"),
            "f": "40ed" if is_dir else "81a4", "a": numeric.lstrip("0") or "0",
            "A": mode.split("/", 1)[1], "u": "root", "U": "root",
            "g": "root", "G": "root", "x": stamp, "X": seconds,
            "y": stamp, "Y": seconds, "z": stamp, "Z": seconds,
            "w": stamp, "W": seconds,
        }
        owner = self.owners.get(path)
        if owner:
            user, _, group = owner.partition(":")
            substitutions.update({
                "u": "1000" if user == "deploy" else "0", "U": user,
                "g": "1000" if group == "deploy" else "0", "G": group,
            })
        out: list[str] = []
        i = 0
        while i < len(fmt):
            if fmt[i] == "%" and i + 1 < len(fmt):
                spec = fmt[i + 1]
                out.append(substitutions.get(spec, "%" + spec))
                i += 2
                continue
            out.append(fmt[i])
            i += 1
        return "".join(out)

    def _mtime_epoch(self, path: str) -> float:
        """A path's mtime as an epoch, matching what `ls -l` and `stat` render.

        A path the attacker wrote carries its real write time; a baked-in one carries the
        deterministic stamp `_stamp` draws. `find -newermt` compares against THIS, so the
        three tools cannot disagree about when a file was last changed.
        """
        if path in self.mtimes:
            return self.mtimes[path]
        return _baked_mtime(posixpath.basename(path), posixpath.dirname(path))

    def _find_printf(self, fmt: str, path: str) -> str:
        """Render one `find -printf` format for `path`.

        The specifiers a one-liner uses: `%f` basename, `%p` path, `%s` size, `%d` depth,
        `%i` inode, `%n` links, `%y` type letter, `%m` octal mode, `%u`/`%g` owner and
        group, plus the newline and tab escapes.
        """
        files = self._virtual_files()
        owner, _, group = self._owner_of(path).partition(":")
        values = {
            "f": posixpath.basename(path),
            "p": path,
            "s": str(len(files.get(path, ""))),
            "d": str(len(path.strip("/").split("/")) if path.strip("/") else "0"),
            "i": str(self._inode_of(path)),
            "n": str(self._link_count(path)),
            "y": "d" if path in self._known_dirs() else (
                "l" if path in self.symlinks else "f"),
            "m": format(self.modes.get(path, 0o755 if path in self._known_dirs()
                                       else 0o644), "o"),
            "u": owner, "g": group or owner,
        }
        out: list[str] = []
        cursor = 0
        while cursor < len(fmt):
            ch = fmt[cursor]
            if ch == "\\" and cursor + 1 < len(fmt):
                escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\"}
                out.append(escapes.get(fmt[cursor + 1], fmt[cursor + 1]))
                cursor += 2
                continue
            if ch == "%" and cursor + 1 < len(fmt):
                out.append(values.get(fmt[cursor + 1], ""))
                cursor += 2
                continue
            out.append(ch)
            cursor += 1
        return "".join(out)

    def _find(self, args: list[str]) -> str:
        """`find <root> [-name|-iname <glob>] [-type f|d] [-perm [-/]MODE] [-newer* <t>]`.

        Task 4.17. The previous version honoured `-name` and ignored everything else, so
        the classic privilege-escalation sweep

            find / -perm -4000 -type f

        returned DIRECTORIES. That is a tool answering a question it was not asked — the
        same class of tell as `wget` replying with a `curl:` error (Task 4.15), and worse,
        because it is the first thing an attacker runs and it silently fails. `-type` and
        `-perm` are now honoured and the setuid set is the real Ubuntu one.

        Round 5 added `-newermt`/`-newer`/`-newerat`/`-newerc`: `find … -newermt '2026-10-15'`
        returned NOTHING, because the option was unknown and its VALUE became the search
        root — the same silent trap `-maxdepth` fell into in Round A.
        """
        root = self.cwd
        # The path as the user typed it, for DISPLAY. `find` matches against the resolved
        # tree (so `/bin` searches `/usr/bin`) but prints results under the operand it was
        # given — real `find /bin -name bash` says `/bin/bash`, not `/usr/bin/bash`.
        display_root = self.cwd
        pattern: str | None = None
        icase = False
        want_type: str | None = None
        want_setuid = False
        max_depth: int | None = None
        min_depth: int | None = None
        newer_than: float | None = None
        size_test: tuple[str, int] | None = None
        links_test: tuple[str, int] | None = None
        regex_test: str | None = None
        printf_format: str | None = None
        want_user: str | None = None
        want_group: str | None = None
        exec_template: list[str] | None = None
        i = 0
        while i < len(args):
            arg = args[i]
            value = args[i + 1] if i + 1 < len(args) else None
            if arg in {"-name", "-iname"}:
                pattern, icase = value, arg == "-iname"
                i += 2
                continue
            if arg == "-type":
                want_type = value
                i += 2
                continue
            if arg == "-perm":
                want_setuid = bool(value) and value.lstrip("-/").startswith("4")
                i += 2
                continue
            if arg in {"-newermt", "-newerat"}:
                newer_than = _parse_find_date(value) if value is not None else None
                i += 2
                continue
            if arg in {"-newer", "-newerc"}:
                newer_than = self._mtime_epoch(self._resolve(value)) if value else None
                i += 2
                continue
            if arg == "-size" and value is not None:
                # `-size` was not a known option, so its VALUE became the search root —
                # `find /tmp -size +1k` searched a directory called "+1k" and answered
                # nothing. Same trap as `-maxdepth` in Round A.
                size_test = _parse_find_size(value)
                i += 2
                continue
            if arg in {"-user", "-group"} and value is not None:
                if arg == "-user":
                    want_user = value
                else:
                    want_group = value
                i += 2
                continue
            if arg == "-exec":
                template: list[str] = []
                cursor = i + 1
                while cursor < len(args) and args[cursor] not in {";", "\\;"}:
                    template.append(args[cursor])
                    cursor += 1
                exec_template = template or None
                i = cursor + 1
                continue
            if arg == "-links" and value is not None:
                # `-links` compares the hard-link count. An unknown option lets its VALUE
                # become the search root (the `-size` trap), so `-links 2 -name x`
                # searched a directory literally called "2" and answered nothing.
                try:
                    threshold = int(value.lstrip("+-"))
                except ValueError:
                    # GNU answers an error and status 1, in this exact wording. `int()`
                    # here raised OUT of the responder, and an exception is the loudest
                    # tell a surface can emit: `find /etc -links abc` was a crash.
                    self.last_status = 1
                    return f"find: non-numeric argument to -links: '{value}'"
                links_test = (value[0] if value[0] in "+-" else "=", threshold)
                i += 2
                continue
            if arg == "-regex" and value is not None:
                # A match against the WHOLE path, which is GNU's default (`-name`
                # matches the basename only).
                regex_test = value
                i += 2
                continue
            if arg == "-printf" and value is not None:
                # `-printf` REPLACES the output format; the option was unknown and its
                # argument became the root, so the predicate answered nothing at all.
                printf_format = value
                i += 2
                continue
            if arg in {"-maxdepth", "-mindepth"} and value is not None and value.isdigit():
                # Round A (2026-10-13): `-maxdepth` was not a known option, so its VALUE
                # fell through to the "not a dash" branch and became the root — and
                # `find /root -maxdepth 1 -type f` then searched a directory literally
                # named "1" and answered NOTHING. An option whose value is mistaken for the
                # search root is worse than an unsupported option: it fails silently.
                if arg == "-maxdepth":
                    max_depth = int(value)
                else:
                    min_depth = int(value)
                i += 2
                continue
            if not arg.startswith("-"):
                display_root = self._resolve(arg)
                # usrmerge, so `find /bin -name bash` finds the binary that `cat /bin/bash`
                # reads. Resolving lexically only made find deny a file the surface served.
                root = self._lookup(arg)
            i += 1

        prefix = root if root.endswith("/") else root + "/"
        files = self._virtual_files()
        pool: list[tuple[str, str]] = [(p, "f") for p in files]
        # The pool is the same tree `ls` walks: a path an enumeration tool reports must be
        # a path the listing tools report (Round A: `find /root` showed `/root/shared`
        # while `ls /root` hid it until the file-share surface was live — two tools, two
        # answers about one directory).
        pool += [(d, "d") for d in self._known_dirs()]
        hits = []
        for path, kind in pool:
            if not path.startswith(prefix) and path != root:
                continue
            remainder = path[len(prefix):] if path != root else ""
            depth = len(remainder.strip("/").split("/")) if remainder.strip("/") else 0
            if max_depth is not None and depth > max_depth:
                continue
            if min_depth is not None and depth < min_depth:
                continue
            if want_type and kind != want_type:
                continue
            if want_setuid and path not in _SETUID_PATHS:
                continue
            if newer_than is not None and self._mtime_epoch(path) <= newer_than:
                continue
            if size_test is not None:
                operator, threshold = size_test
                if kind == "f":
                    actual = len(files.get(path, ""))
                elif kind == "d":
                    actual = 4096
                else:
                    actual = 0
                if operator == "+" and actual <= threshold:
                    continue
                if operator == "-" and actual >= threshold:
                    continue
                if operator == "=" and actual != threshold:
                    continue
            if want_user is not None or want_group is not None:
                raw = self._owner_of(path)
                owner, _, group = raw.partition(":")
                group = group or _primary_group(owner)
                if want_user is not None and owner != want_user:
                    continue
                if want_group is not None and group != want_group:
                    continue
            if links_test is not None:
                operator, threshold = links_test
                actual_links = self._link_count(path)
                if operator == "+" and actual_links <= threshold:
                    continue
                if operator == "-" and actual_links >= threshold:
                    continue
                if operator == "=" and actual_links != threshold:
                    continue
            if regex_test is not None:
                try:
                    if not re.fullmatch(regex_test, path):
                        continue
                except re.error:
                    pass
            name = posixpath.basename(path)
            if pattern is not None:
                match = _glob_match(name.lower() if icase else name,
                                    pattern.lower() if icase else pattern)
                if not match:
                    continue
            if root == display_root:
                hits.append(path)
            else:
                # Print under the operand the user gave: real `find /bin -name bash` says
                # `/bin/bash`, not `/usr/bin/bash`, even though it searches the latter.
                hits.append(display_root.rstrip("/") + path[len(root.rstrip("/")):])
        if printf_format is not None:
            return "\n".join(self._find_printf(printf_format, hit)
                              for hit in sorted(set(hits)))
        if exec_template is not None:
            # `-exec` was unimplemented, so `find … -exec ls -l {} \\;` printed the file
            # list instead of the command's output — a different question's answer.
            rendered: list[str] = []
            for hit in sorted(set(hits)):
                command = " ".join(part.replace("{}", hit) for part in exec_template)
                chunk = self._execute(command)
                if chunk:
                    rendered.append(chunk)
            return "\n".join(rendered)
        return "\n".join(sorted(set(hits)))


@dataclass
class LiveTurn:
    """One observation-to-response result suitable for terminal display or JSONL logging."""

    session_id: str
    index: int
    command: str
    response: str
    action: str
    mode: str
    # The SESSION verdict: the rough-set convergence label. `certain` is licensed by
    # the survivor intersection collapsing to CERTAIN_SURVIVORS — the project's core
    # claim, that uncertainty shrinks over a session. Round 5 caught the dashboard
    # CLASSIFICATION MIX showing `ambiguous` on every one of 528 turns while the
    # survivor histogram said 82% of turns had collapsed to <=2 candidates (365 to
    # exactly ONE): the per-command fused label (mu >= 9/10 on a single command) is
    # essentially never `certain` BY CONSTRUCTION, and it was this per-command label
    # that was published. Both labels are real quantities with different jobs; the
    # session one is what "CLASSIFICATION MIX: verdict distribution across observed
    # turns" means, and the per-command one is kept alongside as `command_verdict`.
    verdict: str
    confidence: float
    candidate_count: int
    top_candidates: list[dict]
    uncertainty: float
    survivors: int
    latency_ms: float
    # The per-command label (mu >= 9/10 on ONE command) kept alongside the session
    # verdict above. Round 5 caught the two being confused: the published verdict
    # used to be this per-command one, so the mix read `ambiguous` on 528/528 turns
    # while the session's survivor set had collapsed to one candidate 365 times.
    # Empty string means "same as `verdict`" (as_dict fills it in), so the existing
    # LiveTurn constructors in tests/scripts keep working unchanged.
    command_verdict: str = ""
    # Round 6: WHO decided THIS turn. "policy" is the deterministic planner; the model's
    # name means the model picked the action. It is the PER-TURN decider, not the engine's
    # configuration: a rig configured for the SLM planner whose model returned nothing
    # usable is decided by the policy, and publishing the model's name would be a claim the
    # turn cannot support. `planner_fallback` says why the model was not used.
    planner: str = "policy"
    policy_rationale: str = ""
    planner_fallback: str = ""
    possibility: float = 0.0
    tactic: str | None = None
    tactic_label: str | None = None
    session_tactic: str | None = None
    intent_confidence: float = 0.0
    intent_margin: float = 0.0
    intent_support: int = 0
    phase_age: int = 0
    tactic_transitions: int = 0
    ttp: str | None = None
    ttp_name: str | None = None
    deception_applied: bool = False
    semantic_used: bool = False
    # WHY the semantic arm did or did not contribute: "used" | "disabled" (not configured) |
    # "unavailable" (no index) | "failed:<Type>" (embedding call raised) | "empty_blend".
    # `semantic_used` alone cannot tell a design decision from a dead embedding server.
    semantic_status: str = "disabled"
    slm_used: bool = False
    llm_used: bool = False
    # Task 5.2. Copy mode (the default) rephrases a reply the host already computed;
    # generative mode composes one for a command the canned surface cannot answer.
    # `llm_generated` is True only for the latter, because that is the only case where
    # the model invented the text rather than phrasing it.
    llm_generated: bool = False
    closed: bool = False
    # Task 4.17: the session-level judgement. `posture` is benign / suspicious / malicious,
    # `malice` is a 0..1 gauge, and `disposition_summary` is the one line an operator reads.
    posture: str = "benign"
    posture_confidence: float = 0.0
    malice: float = 0.0
    disposition_summary: str = ""
    disposition_reasons: list[str] = field(default_factory=list)
    indicators: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "index": self.index,
            "command": self.command,
            "response": self.response,
            "action": self.action,
            "mode": self.mode,
            "verdict": self.verdict,
            "command_verdict": self.command_verdict or self.verdict,
            "planner": self.planner,
            "policy_rationale": self.policy_rationale,
            "planner_fallback": self.planner_fallback,
            "confidence": round(self.confidence, 4),
            "possibility": round(self.possibility, 4),
            "candidate_count": self.candidate_count,
            "top_candidates": self.top_candidates,
            "uncertainty": round(self.uncertainty, 4),
            "survivors": self.survivors,
            "latency_ms": round(self.latency_ms, 3),
            "tactic": self.tactic,
            "tactic_label": self.tactic_label,
            "session_tactic": self.session_tactic,
            "intent_confidence": round(self.intent_confidence, 4),
            "intent_margin": round(self.intent_margin, 4),
            "intent_support": self.intent_support,
            "phase_age": self.phase_age,
            "tactic_transitions": self.tactic_transitions,
            "ttp": self.ttp,
            "ttp_name": self.ttp_name,
            "deception_applied": self.deception_applied,
            "semantic_used": self.semantic_used,
            "semantic_status": self.semantic_status,
            "slm_used": self.slm_used,
            "closed": self.closed,
            "posture": self.posture,
            "posture_confidence": round(self.posture_confidence, 4),
            "malice": round(self.malice, 4),
            "disposition_summary": self.disposition_summary,
            "disposition_reasons": list(self.disposition_reasons),
            "indicators": list(self.indicators),
        }


class LiveSessionEngine:
    """Feed line-oriented commands through the granular + semantic response pipeline."""

    def __init__(self, ref: ReferenceIndex, planner: PolicyPlanner,
                 kg: KnowledgeGraphView | None = None, *, session_id: str | None = None,
                 host: VirtualHost | None = None, semantic: SemanticArm | None = None,
                 alpha: float = DEFAULT_ALPHA, slm=None,
                 slm_weight: float = SLM_WEIGHT, renderer=None,
                 generative: bool | None = None) -> None:
        if not 0.0 <= alpha <= 1.0:
            raise ValueError("alpha must be in [0, 1]")
        if not 0.0 <= slm_weight <= 1.0:
            raise ValueError("slm_weight must be in [0, 1]")
        self.ref = ref
        self.planner = planner
        self.kg = kg
        self.session_id = session_id or f"live-{uuid.uuid4().hex[:10]}"
        self.host = host or VirtualHost()
        self.semantic = semantic
        self.alpha = alpha
        self.slm = slm
        self.slm_weight = slm_weight
        self._slm_failed = False
        # Task 5.1. The LLM renderer sits BEHIND the inference layer: the policy decision
        # is made first and the model only phrases the reply. Optional — when absent or
        # unavailable the canned response serves, which keeps every existing number
        # reproducible and the suite hermetic.
        self.renderer = renderer
        self.rendered_turns = 0
        self.generated_turns = 0
        self._advertised: set[str] | None = None
        # Task 5.2. Generative mode fills the coverage gap the canned surface leaves:
        # the host advertises 98 binaries and answers 44 bare, and the 43 silent ones
        # are a 55%-of-listed fingerprint that violates the Task 4.18 invariant
        # `LISTED => ANSWERABLE`. DEFAULT ON (see renderer.GENERATIVE_ENABLED for why
        # the earlier default-OFF was wrong), with a per-tool cache so the one model
        # call per distinct tool is the only model call a session ever pays.
        self.generative = GENERATIVE_ENABLED if generative is None else generative
        self._generated_cache: dict[str, str | None] = {}
        self.observations: list[Observation] = []
        self.state = SessionState()
        self.closed = False
        # The session belief is a RECENCY-WEIGHTED posterior, not an unweighted sum.
        # Intent is a SESSION property, not a per-command lookup. See temporal.py.
        self.intent = TemporalIntent()
        # Task 4.17. The DISPOSITION is the opposite statistic to the tactic posterior and is
        # reported alongside it: cumulative, sticky, three-way, and answering the question an
        # operator actually asks. The tactic posterior decays because the attacker's PHASE
        # changes; the disposition must not, because "he read /etc/shadow" is permanent.
        self.disposition = SessionDisposition()

    @classmethod
    def from_artifacts(cls, processed_dir: Path, *, session_id: str | None = None,
                       semantic: bool = True, alpha: float = DEFAULT_ALPHA,
                       slm=None, renderer=None,
                       generative: bool | None = None,
                       slm_planner: bool = False,
                       planner_reasoner=None) -> "LiveSessionEngine":
        """Load the training-only pipeline artifacts; no DB or model server is started.

        ``semantic=False`` keeps the engine hermetic, which the unit tests use so the
        suite never depends on Ollama being up. ``slm`` is an already-constructed
        ``Reasoner``; when omitted the path is granular + semantic + KG only.

        TWO SEPARATE MODEL ROLES, and they are independent on purpose:

        * ``slm``             — the ADVISORY ranking arm. Blends into the candidate
                                membership; it never decides anything.
        * ``planner_reasoner``— the DECISION role (``SLMPlanner``): the model picks the
                                deception action from the catalogue.

        ``planner_reasoner`` defaults to ``slm`` so the simple case still works, but passing
        only ``planner_reasoner`` gives a **planner-only** rig: the model chooses the
        deception while the classifier stays purely granular. That is the clean ablation —
        otherwise the ranking arm perturbs the very verdict the planner is judging, and the
        two effects cannot be separated. ``slm_planner`` is the enable switch; with no
        reasoner for the decision role it is ignored and the policy decides.
        """
        table_path = processed_dir / "behavior_dataset.csv"
        with table_path.open(encoding="utf-8", newline="") as fh:
            raw_rows = list(csv.DictReader(fh))
        train_rows = [to_decision_row(row) for row in raw_rows if row.get("split") == "train"]
        if not train_rows:
            raise ValueError(f"No training rows found in {table_path}")
        ref = ReferenceIndex.build(train_rows, CONDITION_ATTRS, "technique_id")
        profiles = FamilyProfiles.build(train_rows)
        kg = KnowledgeGraphView.load(processed_dir)
        arm = SemanticArm.load(processed_dir) if semantic else None
        decision_reasoner = planner_reasoner if planner_reasoner is not None else slm
        use_slm_planner = bool(slm_planner and decision_reasoner is not None
                               and decision_reasoner.is_available())
        planner = (SLMPlanner(decision_reasoner, profiles, kg) if use_slm_planner
                   else PolicyPlanner(profiles, kg))
        engine = cls(ref, planner, kg, session_id=session_id,
                     semantic=arm, alpha=alpha, slm=slm, renderer=renderer,
                     generative=generative)
        # Record which planner is CONFIGURED, so the dashboard and the JSONL can prove the
        # claim instead of inferring it. NOTE: the per-TURN decider lives on the policy
        # (`ResponsePolicy.decided_by`), because a configured SLM planner that fell back
        # decided nothing — that distinction is the whole point (Round 6).
        engine.planner_name = getattr(planner, "name", type(planner).__name__)
        engine.slm_planner = use_slm_planner
        engine.ranking_arm = slm is not None
        return engine

    # -- inference ----------------------------------------------------------
    def _blend(self, granular: dict[str, Fraction], semantic: dict[str, float]) -> dict[str, Fraction]:
        """Weighted blend of a granular aggregation with the semantic arm's scores."""
        out: dict[str, Fraction] = {}
        for technique in set(granular) | set(semantic):
            g = float(granular.get(technique, 0.0))
            s = semantic.get(technique, 0.0)
            score = self.alpha * g + (1.0 - self.alpha) * s
            if score > 0:
                out[technique] = Fraction(str(round(score, 6)))
        return out

    def _refusal(self, command: str, text: str) -> LiveTurn:
        """A turn that answers without classifying (an empty line, an over-long line).

        The shell answers these itself — bash never classifies a blank line, and an
        argument list that cannot be built never reaches a program. They are still TURNS
        (the session counter advances, the operator's log records them), which is why this
        returns a LiveTurn rather than raising or returning None.
        """
        index = len(self.observations)
        return LiveTurn(
            session_id=self.session_id,
            index=index,
            command=command,
            response=text,
            action="none",
            mode="explore",
            verdict="unknown",
            command_verdict="unknown",
            confidence=0.0,
            candidate_count=0,
            top_candidates=[],
            uncertainty=1.0,
            survivors=len(self.state.survivors) if self.state.survivors is not None else 0,
            latency_ms=0.0,
        )

    def _apply_path_prior(self, observed, command: str):
        """Promote the canonical technique for a well-known sensitive path (Round C).

        `cat /etc/hosts` must not score as credential access just because the token
        `/etc` appears; the path IS the evidence, and a deterministic prior is the honest
        way to say so until the coarsened attributes can express it. The prior never
        ERASES the classifier's evidence — it raises the path's technique to the leader's
        level so the planner's goal is the path's meaning, and it leaves every other
        candidate in place for the operator to see.
        """
        for pattern, technique in _PATH_TECHNIQUE_PRIOR:
            if not pattern.search(command):
                continue
            if observed.top and observed.top[0] == technique:
                return observed
            memberships = dict(observed.memberships)
            lead = max(memberships.values(), default=Fraction(0))
            # ABOVE the leader, not level with it: `ranked` breaks ties by technique id,
            # so T1003.008 would beat T1082 at equal membership and the prior would do
            # nothing (measured: `cat /etc/hostname` stayed credential access).
            memberships[technique] = max(memberships.get(technique, Fraction(0)),
                                         lead + Fraction(1, 1000))
            return replace(observed, memberships=memberships)
        return observed

    def _fuse(self, verdict, command: str) -> tuple:
        """Fuse the semantic arm into BOTH granular aggregations. Returns (verdict, used, why).

        Task 4.7 measured the two aggregations as serving different jobs: the max-product
        *possibility* ranks better (AURC 0.737 vs 0.804 for the consensus) while the
        similarity-weighted *consensus* is a far better calibrated confidence
        (ECE 0.022 vs 0.632). So both are fused and both are carried forward — the
        possibility drives the ranking and the planner, the consensus is what gets reported
        as the confidence.

        The third element exists because "the arm contributed nothing" had four different
        causes that all reported as a bare `semantic_used=False`: not configured, index
        missing, embedding call failed, and blend empty. Round 7 recorded `semantic_used`
        on no turn at all, so three arms were described as "granular-only" without being
        able to say whether that was the design or a dead embedding server. A status that
        cannot distinguish a decision from a failure is the same defect class as an
        under-counting stat.

        The gate is `available`, NOT `healthy`: `healthy` goes False on the first failure
        and guards the only call that can clear it, so a single transient error made the
        arm inert for the rest of the session and nothing could ever re-enable it.
        """
        if self.semantic is None:
            return verdict, False, "disabled"
        if not self.semantic.available:
            return verdict, False, "unavailable"
        raw = self.semantic.scores(command)
        if not raw:
            return verdict, False, f"failed:{self.semantic.last_error or 'empty'}"
        sem = normalized(raw)
        fused = self._blend(verdict.memberships, sem)
        if not fused:
            return verdict, False, "empty_blend"
        fused_consensus = self._blend(verdict.consensus, sem)
        return verdict_from_memberships(
            fused,
            command=verdict.command,
            vector=verdict.vector,
            kg=self.kg,
            matched_granules=verdict.matched_granules,
            consensus=fused_consensus,
        ), True, "used"

    def _apply_slm(self, verdict, command: str) -> tuple:
        """Blend the model's ranking into the membership. Returns (verdict, used).

        Optional and bounded. The model sees only the top candidates (the Task 4.3
        protocol used 8), and any failure disables it for the rest of the session rather
        than paying a timeout on every subsequent turn.

        Task 4.3 measured the online SLM arm as no better than granular-only, so this is
        a switch to be measured, not a claimed improvement. The live path records whether
        it fired on each turn so the two can be compared from real sessions.
        """
        if self.slm is None or self._slm_failed:
            return verdict, False
        candidates = [t for t, _ in verdict.ranked[:SLM_CANDIDATES]]
        if not candidates:
            return verdict, False
        context = {"technique_names": {t: self.kg.name(t) for t in candidates}} if self.kg else {}
        try:
            proposals = self.slm.propose(command, candidates, context)
        except Exception as exc:  # noqa: BLE001 - a model server must never break the path
            self._slm_failed = True
            LOG.warning("SLM disabled for this session (%s)", type(exc).__name__)
            return verdict, False
        model = {p.technique_id: float(p.confidence) for p in proposals}
        if not any(value > 0 for value in model.values()):
            return verdict, False
        blended: dict[str, Fraction] = {}
        for technique in set(verdict.memberships) | set(model):
            granular = float(verdict.memberships.get(technique, 0.0))
            score = ((1.0 - self.slm_weight) * granular
                     + self.slm_weight * model.get(technique, 0.0))
            if score > 0:
                blended[technique] = Fraction(str(round(score, 6)))
        if not blended:
            return verdict, False
        return verdict_from_memberships(
            blended,
            command=verdict.command,
            vector=verdict.vector,
            kg=self.kg,
            matched_granules=verdict.matched_granules,
            # The consensus is the reported confidence (Task 4.7); the model re-ranks the
            # possibility only, so the consensus must survive the rebuild untouched.
            consensus=verdict.consensus,
        ), True

    def _belief(self, observed):
        """The session belief: the recency-weighted posterior over survivors.

        The weights come from `TemporalIntent`, so an observation's contribution decays
        with age. The survivor intersection is unchanged (rough set), and a collapsed
        survivor set is what licenses the `certain` label.
        """
        scores = self.intent.posterior()
        survivors = self.state.survivors
        if survivors:
            restricted = {t: mu for t, mu in scores.items() if t in survivors}
            if restricted:
                scores = restricted
        total = sum(scores.values())
        if total > 0:
            scores = {t: mu / total for t, mu in scores.items()}
        label = None
        if scores and survivors is not None and len(survivors) <= CERTAIN_SURVIVORS:
            label = "certain"
        return verdict_from_memberships(
            {technique: Fraction(str(round(mu, 9))) for technique, mu in scores.items()},
            command=observed.command, vector=observed.vector, kg=self.kg, label=label,
        )

    def _tactic_of_technique(self, technique: str | None) -> str | None:
        """The ATT&CK tactic of the session's leading technique.

        Intent is reported at the TACTIC level because that is the vocabulary the
        deception catalogue and the Task 4.4 coherence criterion use, but it is DERIVED
        from a technique. Projecting a whole membership vector straight onto tactics does
        not work here: `discovery` is carried by more techniques than any other tactic, so
        summing over candidates makes it win by base rate on every command regardless of
        what the attacker did (measured -- the session intent was `discovery` for all 13
        commands of a recon-to-credential-to-lateral session). The technique posterior
        concentrates where the tactic posterior does not, so the tactic is read off its
        leader. A technique with several tactics contributes its first, which is the
        ATT&CK ordering and therefore deterministic.
        """
        if technique is None or self.kg is None:
            return None
        tactics = self.kg.tactics(technique)
        if not tactics:
            return None
        # `tactics` is an unordered set. Most ATT&CK techniques carry exactly one tactic,
        # so sorting only matters for the multi-tactic minority, where it keeps the choice
        # deterministic and reproducible.
        return sorted(tactics)[0]

    def _command_tactic(self, verdict) -> str | None:
        """The ATT&CK tactic of the leading candidate, as a tactic shortname.

        Taken from the top technique rather than the summed tactic mass. The mass
        aggregates every candidate's tactics, so a wide candidate set drowns the leading
        hypothesis: `cat /etc/shadow` leads with T1003.008 (Credential Access), but the
        summed mass reported Discovery/Stealth, which made the credential deception
        incoherent and therefore unreachable. The top candidate is what the layer is
        actually asserting.
        """
        top = verdict.top
        if top is not None and self.kg is not None:
            tactics = self.kg.tactics(top[0])
            if tactics:
                return max(tactics, key=lambda t: (verdict.tactics.get(t, Fraction(0)), t))
        if verdict.tactics:
            return max(verdict.tactics.items(), key=lambda kv: (kv[1], kv[0]))[0]
        return None

    # -- generative render surface (Task 5.2) ---------------------------------
    def advertised_binaries(self) -> set[str]:
        """The host's own ``ls /usr/bin`` set — the LISTED half of LISTED ⇒ ANSWERABLE.

        Generative mode may only answer a tool this host advertises. A tool the host
        does not list is genuinely absent, and ``command not found`` is the correct
        reply for it; inventing output would contradict ``which`` and the dpkg
        inventory, which is the invariant in reverse. Cached because the canned
        listing is deterministic and the guard runs on every turn.
        """
        if self._advertised is None:
            try:
                self._advertised = {n for n in self.host.run("ls /usr/bin").split()
                                    if n}
            except Exception:                              # noqa: BLE001
                self._advertised = set()
        return self._advertised

    def _host_facts(self) -> dict:
        """The host's identity, handed to the generative renderer as context.

        Taken from the SAME constants the canned surface answers from, so a generated
        reply cannot claim a kernel, distro or user the canned surface denies. The
        model is told the session is non-interactive with empty stdin because that is
        the state that decides whether a bare tool prints a usage error or nothing.
        """
        kernel = (_UNAME_A.split()[2] if len(_UNAME_A.split()) > 2 else "unknown")
        pretty = re.search(r'PRETTY_NAME="([^"]+)"', _OS_RELEASE)
        return {
            "hostname": self.host.hostname,
            "distro": pretty.group(1) if pretty else "unknown",
            "kernel": kernel,
            "user": self.host.user,
            "cwd": self.host.cwd,
            "session": "non-interactive, stdin empty and closed",
        }

    # -- main loop ----------------------------------------------------------
    def process(self, command: str) -> LiveTurn:
        """Classify one bounded line and return a response from the synthetic host only."""
        if self.closed:
            raise RuntimeError("session is closed")
        if not isinstance(command, str):
            raise TypeError("command must be a string")
        # Round D: the length and control-character limits used to RAISE, and the exec path
        # answered `Input rejected: command exceeds 512 characters` — a sentence no shell
        # says, and the interactive path dropped the session outright. A limit is fine; a
        # limit that announces itself is a fingerprint. The bound is now realistic
        # (ARG_MAX-style) and an over-long line is answered the way a shell answers it.
        if len(command) > MAX_COMMAND_LENGTH:
            return self._refusal(
                command,
                f"bash: /usr/bin/{command.split()[0][:24] if command.split() else 'sh'}: "
                "Argument list too long")
        # A NUL is not a character a terminal delivers — the line discipline drops it, and
        # an ANSI escape SEQUENCE (`\x1b[2J`) is consumed by the tty before bash sees the
        # line. Stripping only the ESC byte left `whoami[2J`, which bash would never see.
        command = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", command)
        command = "".join(ch for ch in command if ch == "\t" or ord(ch) >= 32)
        command = command.replace("\t", " ")
        normalized_command = command.strip()
        if not normalized_command:
            # An empty line at a shell prompt produces a prompt and nothing else. It must
            # not be an error, and it must not be silent-by-accident either: it is a turn.
            return self._refusal(command, "")

        started = time.perf_counter()
        index = len(self.observations)
        observation = Observation(
            session_id=self.session_id,
            index=index,
            command=normalized_command,
            timestamp=datetime.now(timezone.utc).isoformat(),
            user=self.host.user,
            cwd=self.host.cwd,
            platform="linux",
            executor="sh",
            elevation_required=False,
        )
        self.observations.append(observation)
        row = observation.attributes()

        # 1+2. granular classification, then semantic fusion, then optional SLM ranking
        observed = classify(row, self.ref, self.kg)
        observed, semantic_used, semantic_status = self._fuse(observed, normalized_command)
        observed, slm_used = self._apply_slm(observed, normalized_command)
        # The PATH prior goes LAST on purpose: the semantic arm embeds the command TEXT, and
        # for `cat /etc/hostname` it scores the same credential-access reading the granular
        # layer does — a prior applied before the fusion was immediately re-ranked away
        # (measured). The path is deterministic evidence, so it gets the final word on the
        # leading technique, and the state update below sees the corrected reading.
        observed = self._apply_path_prior(observed, normalized_command)

        # 3. session accumulation. The tracker holds a recency- and time-decayed
        #    technique posterior, so the belief tracks the CURRENT phase rather than the
        #    session average: ten recon commands no longer weigh as much as one credential
        #    command. `self.state` still does the rough-set survivor intersection.
        uncertainty = self.state.update(set(observed.upper), observed.memberships)
        estimate = self.intent.observe(observed.memberships, at=time.monotonic())
        belief = self._belief(observed)

        # 4. policy on the accumulated belief
        session = Session(session_id=self.session_id, observations=list(self.observations))
        policy = self.planner.plan(belief, session_features(session), observed=observed)
        # Intent is a SESSION property, not a per-command lookup. The previous version read
        # the tactic off the current observation's leading candidate, which is not inference:
        # a single short command is genuinely ambiguous, and an attacker's objective CHANGES
        # as the session progresses. The tracker accumulates a recency-weighted tactic
        # posterior (temporal.py), so a burst of recon stops dominating once the attacker
        # pivots. `command_tactic` is kept alongside purely so the two views can be compared
        # -- that comparison is the evidence this was worth doing.
        command_tactic = self._command_tactic(observed)
        session_tactic = self._tactic_of_technique(belief.top[0] if belief.top else None)
        # The OPERATIVE intent is the per-command reading, on measurement. On the scripted
        # recon -> credential -> lateral session the per-command reading matched the phase
        # label on 62% of commands and the session estimate on 23%
        # (scripts/53_temporal_intent_study.py). The session estimate is the better-behaved
        # signal -- stable, self-reporting its uncertainty, tracking phase changes -- but it
        # is not yet the more ACCURATE one, so it is reported rather than used. It becomes
        # operative once per-command evidence is rich enough for it to win, which is the
        # high-interaction track's job.
        intent = command_tactic

        # 4b. the DISPOSITION, which is the question the operator is actually asking.
        #     The per-command tactic above is a 14-way question and is noisy by construction;
        #     "is this hostile?" is a 3-way question over the whole session and only becomes
        #     MORE certain as the session runs. Both are reported because they are different
        #     claims about different things, and reporting only the noisy one is what made the
        #     live path look random (Task 4.17).
        disposition = self.disposition.observe(normalized_command, row.get("binary_family"),
                                               intent)

        # 5. deception for this turn, coherent with the observed behaviour or inferred goal
        observed_family = row.get("binary_family")
        response = self.host.render(normalized_command, action=policy.action.key,
                                    family=observed_family, tactic=intent)
        deception_applied = self.host.is_coherent(policy.action.key, observed_family, intent)

        # 5b. Task 5.1 — the LLM renderer, BEHIND the decision. The policy (action, mode,
        # tactic) is already fixed above; the model only phrases the reply. The canned
        # response is the FALLBACK for every failure mode: endpoint down, budget blown,
        # rate limited, output rejected by the Filter/Router's validator. The attacker
        # never sees the difference; the turn records whether rendering happened.
        llm_used = False
        llm_generated = False
        if self.renderer is not None and is_render_safe(normalized_command, response):
            facts = {"action": policy.action.key, "tactic": intent,
                     "summary": response[:400]}
            try:
                rendered = self.renderer.render(normalized_command, facts,
                                                session_id=self.session_id)
            except Exception:                              # noqa: BLE001 - never stall SSH
                rendered = None
            if rendered is not None:
                response = rendered
                llm_used = True
                self.rendered_turns += 1

        # Task 5.2 — generative fill of the coverage gap. The canned surface
        # ADVERTISES 98 binaries and answers 44 of them bare (measured,
        # scripts/74_coverage_audit.py); the rest go silent, and that silence is the
        # coverage ceiling of a recipe surface. When the reply is a gap and the guard
        # passes, the model composes one instead of transcribing one. The guard is
        # bare-invocation-only and advertised-only, so no attacker argument reaches
        # the prompt and the reply can never name a tool the host does not have.
        # The guard also routes stdin readers AWAY from the model: their correct
        # bare reply in a non-interactive shell is nothing, and the canned silence is
        # already that, so asking the model would replace a true reply with an
        # invented usage error (is_generative_gap -> _STDIN_READERS).
        #
        # The result is cached per command. Generation runs at temperature 0, so the
        # same tool always composes the same reply, which makes the cache
        # fidelity-neutral — and it is what keeps generative mode affordable: the
        # Denial-of-Wallet cap is 40 model calls per session, and an attacker who
        # runs `tar` forty times would otherwise spend the whole budget re-composing
        # one reply. A cached None is stored too, so a rejected composition is not
        # re-attempted (and re-charged) on every repeat of the same command.
        cache_key = normalized_command
        if (self.renderer is not None and self.generative and not llm_used
                and cache_key not in self._generated_cache
                and is_generative_safe(normalized_command, response,
                                       advertised=self.advertised_binaries())):
            try:
                generated = self.renderer.render_generative(
                    normalized_command, self._host_facts(),
                    session_id=self.session_id,
                    advertised=self.advertised_binaries())
            except Exception:                          # noqa: BLE001 - never stall SSH
                generated = None
            self._generated_cache[cache_key] = generated
        elif cache_key in self._generated_cache:
            generated = self._generated_cache[cache_key]
        else:
            generated = None
        if generated:
            response = generated
            llm_used = True
            llm_generated = True
            self.generated_turns += 1

        closed = normalized_command.split(maxsplit=1)[0].lower() in {"exit", "logout"}
        self.closed = closed or policy.action.key == "terminate"
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        # The operator needs the PER-OBSERVATION classification ("what is this command?")
        # reported separately from the SESSION convergence (`survivors`, and the planner's
        # `mode`). Reporting the accumulated belief as the verdict made a converging
        # session look certain while the command in front of the operator was not — so
        # `command_verdict` carries the per-command label and `verdict` carries the
        # SESSION label from `_belief` (certain iff the survivor set has collapsed).
        # Round 5 caught the reverse wiring: the published verdict was the per-command
        # one, whose mu >= 9/10 test is essentially never true for a single short
        # command, so the dashboard's CLASSIFICATION MIX read `ambiguous` on every turn
        # of a session whose survivor set had collapsed to ONE candidate 365 times.
        top_candidates = [
            {"technique_id": technique, "membership": round(float(membership), 4),
             "name": self.kg.name(technique) if self.kg else None}
            for technique, membership in observed.ranked[:5]
        ]
        top = observed.top
        # `confidence` is the fused CONSENSUS, not the possibility. Task 4.7 measured the
        # max-product possibility as overconfident by ECE 0.632 (it is an optimistic upper
        # bound by construction) while the consensus reaches ECE 0.022, so the consensus is
        # the quantity worth reporting as a belief. The possibility is still carried
        # separately because it is the better ranker and drives the planner.
        confidence = float(max(observed.consensus.values(), default=Fraction(0)))
        return LiveTurn(
            session_id=self.session_id,
            index=index,
            command=normalized_command,
            response=response,
            action=policy.action.key,
            mode=policy.mode,
            verdict=belief.verdict,
            command_verdict=observed.verdict,
            planner=(self.planner_name if policy.decided_by == "slm" else "policy"),
            policy_rationale=policy.rationale,
            planner_fallback=(policy.fallback_reason or ""),
            confidence=confidence,
            possibility=float(observed.confidence),
            candidate_count=len(observed.upper),
            top_candidates=top_candidates,
            uncertainty=uncertainty,
            survivors=len(self.state.survivors) if self.state.survivors is not None else 0,
            latency_ms=elapsed_ms,
            tactic=intent,
            tactic_label=self.kg.tactic_label(intent) if (self.kg and intent) else None,
            session_tactic=session_tactic,
            intent_confidence=estimate.confidence,
            intent_margin=estimate.margin,
            intent_support=estimate.support,
            phase_age=estimate.phase_age,
            tactic_transitions=estimate.transitions,
            ttp=top[0] if top else None,
            ttp_name=self.kg.name(top[0]) if (self.kg and top) else None,
            deception_applied=deception_applied,
            semantic_used=semantic_used,
            semantic_status=semantic_status,
            slm_used=slm_used,
            llm_used=llm_used,
            llm_generated=llm_generated,
            closed=self.closed,
            posture=disposition.posture,
            posture_confidence=disposition.confidence,
            malice=disposition.malice,
            disposition_summary=disposition.summary(),
            disposition_reasons=list(disposition.reasons),
            indicators=[{"name": name, "count": count}
                        for name, count in disposition.indicators],
        )
