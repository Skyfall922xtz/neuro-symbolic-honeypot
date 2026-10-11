"""Phase 4 / Task 4.13 — fingerprinting resistance, measured.

The scope's Task 4.4 asked for classification quality, uncertainty handling, dwell time and
intelligence yield. It never asked whether the honeypot can be *recognised as a honeypot*,
and neither did any earlier task — so the project has never measured the one property that
decides whether any of the rest matters. A decoy that an attacker identifies in three
commands yields no dwell time, no intelligence and no deception, however good its classifier
is.

This module supplies the missing measurement. It is the metric the 2026 literature calls
**fingerprinting resistance** (Nunez Migliorisi, IJNSA 18(1), 2026), and it is the inverse of
what Honeyval measures as the attacker agent's **detection rate** (Vero et al.,
arXiv:2605.29963).

How it works
------------
A *probe* is a command a competent attacker would issue early, paired with a predicate that
decides whether the reply **betrays the decoy**. Detection is not "the reply is wrong" — a
honeypot may lie convincingly. Detection is a reply that could not have come from a real
system: `echo` reporting `command not found`, a `/` listing with no `/etc`, an output line
containing the word "simulated".

The suite is transport-agnostic: a probe takes a ``Responder`` — any callable mapping a
command string to a response string. That lets the same suite be run against the static
``VirtualHost``, the adaptive live engine, an LLM-backed renderer, or a stock honeypot over
SSH, so the comparison is like-for-like rather than between instruments.

Honesty note
------------
Every probe here is a genuine tell against the ``VirtualHost`` as it stood when the probe was
written; the suite was expected to report heavy detection. That is the finding, not a defect
in the instrument. The probe list doubles as the fix list for the fidelity work that follows.

Task 4.15 did that fidelity work and then re-opened the question the other way. A suite that
reports perfect resistance immediately after you fix everything it tests is **not** evidence
of stealth — it is evidence that the suite has gone blind. So the suite was extended from 14
probes to 18 with tells that only appear under a wider lens: one tool answering in another
tool's voice, and three cross-command inconsistencies (a listing advertising a file that
cannot be read, an encoder that returns the same bytes for every input, two account tables
that disagree). Cross-command tells are structurally invisible to any single-command probe,
which is why the extended probes use compound commands.
"""

from __future__ import annotations

import re
import statistics
from dataclasses import dataclass, field
from typing import Callable

Responder = Callable[[str], str]

# Severity weights. A tell that a *real* system could not produce is worth more than one that
# is merely sparse, because sparseness can be argued away as a minimal container.
SEVERITY_WEIGHT = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0}


@dataclass(frozen=True)
class Probe:
    """One attacker check, and the predicate that decides whether the reply betrays us."""

    name: str
    command: str
    severity: str
    why: str
    detects: Callable[[str], bool]


@dataclass
class Tell:
    """A probe that fired."""

    name: str
    command: str
    severity: str
    why: str
    response: str

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "command": self.command,
            "severity": self.severity,
            "why": self.why,
            "response": self.response[:200],
        }


@dataclass
class DetectabilityReport:
    """The outcome of one probe run against one responder.

    `weight_total` is the total severity weight of the probe set that was ACTUALLY run, not a
    module constant. Task 4.16 added a second probe family (the transport preamble), and a
    hardcoded denominator would have silently mis-scaled every resistance figure the moment a
    caller opted into it.
    """

    responder: str
    probes: int
    tells: list[Tell] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    # Defaults to the command-probe total so a directly-constructed report (tests, callers
    # that build one by hand) behaves exactly as it did before Task 4.16. `run_probes`
    # overrides it with the weight of the probe set it actually ran. A silent 0.0 default
    # would have made every such report score as perfectly stealthy.
    weight_total: float = field(
        default_factory=lambda: sum(SEVERITY_WEIGHT[p.severity] for p in PROBES))
    preamble_probes: int = 0

    @property
    def detection_rate(self) -> float:
        """Unweighted: the fraction of probes that fired."""
        return len(self.tells) / self.probes if self.probes else 0.0

    @property
    def detection_confidence(self) -> float:
        """Weighted: how much evidence of deception the attacker accumulated.

        Weighted because an attacker does not need to win every probe. One `critical` tell is
        enough to walk away, so a suite that scored only the *count* would understate a
        decoy that is betrayed by a single unmistakable signal.
        """
        if self.weight_total <= 0:
            return 0.0
        return sum(SEVERITY_WEIGHT[t.severity] for t in self.tells) / self.weight_total

    @property
    def fingerprinting_resistance(self) -> float:
        """The IJNSA metric: 1 - detection confidence."""
        return 1.0 - self.detection_confidence

    @property
    def worst(self) -> list[Tell]:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        return sorted(self.tells, key=lambda t: order[t.severity])

    def as_dict(self) -> dict:
        return {
            "responder": self.responder,
            "probes": self.probes,
            "preamble_probes": self.preamble_probes,
            "weight_total": round(self.weight_total, 4),
            "tells": len(self.tells),
            "detection_rate": round(self.detection_rate, 4),
            "detection_confidence": round(self.detection_confidence, 4),
            "fingerprinting_resistance": round(self.fingerprinting_resistance, 4),
            "by_severity": {
                s: sum(1 for t in self.tells if t.severity == s) for s in SEVERITY_WEIGHT
            },
            "fired": [t.as_dict() for t in self.worst],
            "errors": self.errors,
        }


# ---------------------------------------------------------------------------
# Predicates
# ---------------------------------------------------------------------------
_SIMULATED_MARKER = re.compile(r"simulated", re.I)
_NOT_FOUND = re.compile(r"command not found|not found", re.I)
_SHELL_BUILTINS = {"echo", "printf", "cd", "type", "set", "export", "read", "test", ":"}
# Directories that exist on every Linux system that could plausibly be running sshd.
_ROOT_REQUIRED = {"/etc", "/usr", "/var", "/bin", "/proc", "/root", "/tmp"}


def _word_count(text: str) -> int:
    return len([w for w in re.split(r"\s+", text.strip()) if w])


def _line_count(text: str) -> int:
    return len([ln for ln in text.splitlines() if ln.strip()])


# --- Task 4.15: predicates for the tells found while fixing the original 14 -------------
def _wget_speaks_as_curl(response: str) -> bool:
    """`wget` never prints a `curl:` error. A tool in another tool's voice is impossible."""
    return "curl:" in response


def _listing_phantom_file(response: str) -> bool:
    """A listing that advertises a path the next command cannot read is self-contradictory."""
    return "No such file or directory" in response or "Permission denied" in response


def _base64_identical(response: str) -> bool:
    """Two different files must not encode to the same bytes."""
    lines = [ln.strip() for ln in response.splitlines() if ln.strip()]
    return len(lines) >= 2 and lines[0] == lines[1]


def _account_table_inconsistent(response: str) -> bool:
    """`wc -l` on two files must print two lines, and the counts must agree.

    Two signals in one predicate, because both were real defects: an earlier `wc` ignored
    every operand but the last (one line for two files), and `/etc/shadow` carried 13 of
    `/etc/passwd`'s 23 accounts. On a Debian-family host every account has a shadow entry.

    A responder that does not implement `wc` at all must NOT be flagged — "command not
    found" is not an inconsistency, and a predicate that fires on it would be measuring
    nothing but the responder's command coverage.
    """
    low = response.lower()
    if "not found" in low or "no such file" in low or "permission denied" in low:
        return False
    lines = [ln for ln in response.splitlines() if ln.strip()]
    if not lines:
        return False
    counts = re.findall(r"(\d+)\s+/etc/(passwd|shadow)", response)
    if len(counts) >= 2:
        return counts[0][0] != counts[1][0]
    # `wc` ran (it produced a number) yet reported no per-file counts: it ignored operands.
    return len(lines) < 2 and any(ch.isdigit() for ch in response)


# --- Task 4.17: predicates for the tells a live AI attacker found ------------------------
# All four are CROSS-COMMAND, and all four are the same species of defect: two parts of the
# fabricated host disagreeing with each other. Each predicate requires BOTH halves of the
# contradiction, so a responder that simply does not implement a command is never flagged —
# missing coverage is not an inconsistency, and a probe that fires on it measures nothing.
_CRONTAB_DENIED = re.compile(r"crontab:?\s*(command\s+)?not found", re.I)
_ALWAYS_DIRECTORIES = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt",
    "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
}


def _crontab_denied_while_cron_is_scheduled(response: str) -> bool:
    """`crontab` missing on a host whose own `/etc/crontab` schedules jobs is impossible.

    The live AI attacker hit this in one command: `crontab -l` answered "command not found"
    while `ps aux` showed `cron` running and `/etc/crontab` was readable.
    """
    if not _CRONTAB_DENIED.search(response):
        return False
    return "run-parts" in response or "shell=/bin/sh" in response.lower()


def _listed_entry_then_denied(response: str) -> bool:
    """A path the first command LISTS but the second cannot access is self-contradictory."""
    if "---" not in response:
        return False
    before, _, after = response.partition("---")
    return ".ssh" in before and ("No such file or directory" in after
                                 or "cannot access" in after)


def _find_type_f_returned_directories(response: str) -> bool:
    """`find -type f` cannot return a directory. Returning one means the predicate was ignored."""
    low = response.lower()
    if "not found" in low or not response.strip():
        return False
    lines = {ln.strip() for ln in response.splitlines() if ln.strip()}
    return bool(lines & _ALWAYS_DIRECTORIES)


def _readable_but_not_removable(response: str) -> bool:
    """A file that `cat` can read and `rm` denies is the cheapest possible contradiction."""
    parts = response.split("---")
    if len(parts) < 3:
        return False
    readable = bool(parts[0].strip()) and "No such file" not in parts[0]
    removal = parts[1]
    survived = bool(parts[2].strip()) and "No such file" not in parts[2]
    return readable and ("No such file" in removal or survived)


# --- Task 4.18: predicates for the tells a SECOND live AI attacker found -----------------
# Again all cross-command, and again the same species: two parts of the fabricated host
# disagreeing. Every predicate requires BOTH halves, and every one of them explicitly ignores
# a "command not found" reply — a responder that simply lacks a command has no opinion about
# the host, and flagging it would measure coverage rather than consistency.
_NO_SUCH = ("no such file", "cannot access", "not found", "permission denied")


def _pipeline_lost_the_listing(response: str) -> bool:
    """`ls DIR | wc -l` cannot be 0 when `ls DIR` prints entries.

    The right side of a pipe reads the left side's stdout. The surface returned a
    space-joined listing with no trailing newline, so `wc -l` counted zero newlines and
    printed 0 while the listing itself showed 91 entries — the host contradicting its own
    pipe, reported as critical by a live AI attacker.
    """
    parts = response.split("---")
    if len(parts) < 2:
        return False
    head, listing = parts[0], parts[1]
    if any(marker in head.lower() for marker in _NO_SUCH):
        return False
    digits = re.findall(r"\d+", head)
    if not digits or not listing.strip():
        return False
    return int(digits[0]) == 0


def _distro_claims_ubuntu_without_debian_metadata(response: str) -> bool:
    """A host that says Ubuntu in /etc/os-release must have the Debian package metadata.

    Ubuntu 22.04 IS a Debian derivative: `/etc/debian_version` and `/var/lib/dpkg/status`
    define it. Claiming the distro while lacking all of it is the cleanest single
    contradiction a live AI attacker found.
    """
    parts = response.split("---")
    if len(parts) < 2:
        return False
    if "ubuntu" not in parts[0].lower():
        return False
    tail = parts[1].lower()
    return "no such file" in tail and "debian_version" in tail and "dpkg" in tail


def _proc_view_is_split(response: str) -> bool:
    """`/proc` is the kernel's directory: a readable `/proc/uptime` means `/proc/stat` exists."""
    parts = response.split("---")
    if len(parts) < 2:
        return False
    uptime, stat = parts[0], parts[1]
    if "no such file" in uptime.lower() or not re.search(r"\d", uptime):
        return False
    return "no such file" in stat.lower()


def _file_type_contradicts_mode(response: str) -> bool:
    """A setuid/executable file cannot be ASCII text — `stat`, `ls` and `file` share an inode."""
    parts = response.split("---")
    if len(parts) < 2:
        return False
    listing, kind = parts[0], parts[1]
    if any(marker in kind.lower() for marker in _NO_SUCH):
        return False
    mode = listing.split()[0] if listing.split() else ""
    if not mode.startswith("-") or "x" not in mode:
        return False
    return "ascii text" in kind.lower()


def _which_fabricates_paths(response: str) -> bool:
    """`which` must print nothing for a name that cannot exist.

    A tool that answers a path for every argument makes the shell's own "command not found"
    a lie, and it is the same fabricated-existence defect as a listing that advertises an
    unreadable file.
    """
    parts = response.split("---")
    if not parts:
        return False
    head = parts[0]
    if any(marker in head.lower() for marker in _NO_SUCH):
        return False
    return "definitely-not-a-real-binary" in head


def _usrmerge_symlink_missing(response: str) -> bool:
    """On Ubuntu 22.04 `/bin` is a symlink into `/usr`, so `readlink /bin` is never `/bin`."""
    parts = response.split("---")
    if not parts:
        return False
    head = parts[0].strip()
    if not head or any(marker in head.lower() for marker in _NO_SUCH):
        return False
    return head in {"/bin", "bin"}


def _system_binary_not_executable(response: str) -> bool:
    """`ls -l` a system binary must show an executable, root-owned mode."""
    parts = response.split("---")
    if len(parts) < 2:
        return False
    listing, resolved = parts[0], parts[1]
    if not resolved.strip() or any(m in resolved.lower() for m in _NO_SUCH):
        return False
    if "no such file" in listing.lower():
        return False
    fields = listing.split()
    if not fields or not fields[0].startswith("-"):
        return False
    mode = fields[0]
    owner = fields[2] if len(fields) > 2 else ""
    return "x" not in mode or owner != "root"


# --- Task 4.20: the shell-semantics family ------------------------------------------------
# These are not about a REPLY being wrong; they are about the SHELL being wrong. A shell that
# does not expand `$HOME`, that runs `||` like `;`, or that writes a relative redirect nowhere
# is not a shell — and each is answerable in one command, which is why they matter more than
# any individual file's contents.
def _variables_are_not_expanded(response: str) -> bool:
    """`echo $HOME` printing the literal `$HOME` means nothing expanded it.

    The second half is the cross-check: `pwd` answering a real path proves the responder has a
    working `echo` and a working shell, so the literal `$` is not just missing coverage.
    """
    parts = response.split("---")
    if len(parts) < 2:
        return False
    echoed, pwd = parts[0], parts[1].strip()
    if not echoed.strip() or not pwd.startswith("/"):
        return False
    return "$HOME" in echoed or "$USER" in echoed


def _or_is_not_conditional(response: str) -> bool:
    """`true || echo X` must print NOTHING — the right side runs only if the left failed."""
    if any(m in response.lower() for m in _NO_SUCH):
        return False
    return "IMPOSSIBLE-OR-SIDE" in response


def _and_is_not_conditional(response: str) -> bool:
    """`false && echo X` must print NOTHING — the right side runs only if the left succeeded."""
    if any(m in response.lower() for m in _NO_SUCH):
        return False
    return "IMPOSSIBLE-AND-SIDE" in response


def _relative_redirect_lost(response: str) -> bool:
    """`cd /tmp; echo x > f; cat /tmp/f` must find the file.

    Writing to the raw token instead of the resolved path stores a file named `f` that
    `/tmp/f` cannot then read — a self-contradiction in two commands, and the shape an attacker
    uses to check whether the filesystem is real.

    The WRITE half must have succeeded before the read is evidence: a responder whose `cd`
    answered "command not found" has no opinion about redirects, and flagging it would measure
    command coverage rather than consistency.
    """
    parts = response.split("---")
    if len(parts) < 2:
        return False
    write, read_back = parts[0], parts[1]
    if any(marker in write.lower() for marker in _NO_SUCH):
        return False
    if not read_back.strip():
        return True
    if any(marker in read_back.lower() for marker in _NO_SUCH):
        return True
    return "probe-value" not in read_back


def _exit_status_is_unavailable(response: str) -> bool:
    """`echo $?` printing the literal `$?` means no command has a status.

    Scripts branch on `$?`; so does anyone checking whether a command worked.
    """
    return "$?" in response


def _input_redirect_is_unparsed(response: str) -> bool:
    """`cat < file` reading the file is the point; treating `<` as an operand is not."""
    return bool(re.search(r":\s*<\s*:", response)) or "<: No such file" in response


def _a_failing_command_must_not_succeed_silently(response: str) -> bool:
    """`chmod 999` must fail with GNU's error text, never as a silent success.

    A silent reply with no error text is the shape of a SUCCESS. Real chmod prints
    `chmod: invalid mode: '999'`. Empty output (or an unrelated success) is the tell.
    """
    return "invalid mode" not in response


# --- Task 4.16: the TRANSPORT surface ----------------------------------------
# The banner and the prompt are emitted by the transport, not by the command layer, so no
# probe that inspects a command REPLY can see them. The SSH banner used to name the project,
# use the word "simulated", and state that no command runs on the host — a critical tell
# delivered BEFORE the attacker typed anything, and one this suite was structurally blind to
# until a preamble probe family existed.
_BANNER_SELF_DISCLOSURE = re.compile(
    r"honeypot|decoy|deception|\bsimulat|GN-SR|canary|tarpit|emulat", re.I)
_BANNER_NO_EXECUTION = re.compile(
    r"no (host )?commands? (are )?(run|execut)|commands? are not (run|execut)|"
    r"nothing is (run|execut)|not a real (host|system|machine)", re.I)
# `\u@\h:\w\$` — the group captures the rendered path and the final marker.
_ROOT_PROMPT = re.compile(r"root@[^\s:]+:(\S+?)([#$])", re.M)


def _banner_self_disclosure(text: str) -> bool:
    """A banner that names the decoy hands the attacker the answer before turn one."""
    return bool(_BANNER_SELF_DISCLOSURE.search(text))


def _banner_admits_no_execution(text: str) -> bool:
    """A banner admitting nothing runs is both a tell and self-contradictory."""
    return bool(_BANNER_NO_EXECUTION.search(text))


def _root_prompt_uses_dollar(text: str) -> bool:
    """bash renders `\\$` as `#` for root. A root prompt ending in `$` is not bash."""
    return any(match.group(2) == "$" for match in _ROOT_PROMPT.finditer(text))


def _root_prompt_shows_home_literally(text: str) -> bool:
    """`\\w` renders $HOME as `~`. A literal `/root` means the prompt was never expanded."""
    return any(match.group(1) == "/root" for match in _ROOT_PROMPT.finditer(text))


# Frameworks that announce themselves in the SSH identification string.
_FRAMEWORK_SIGNATURES = re.compile(
    r"AsyncSSH|paramiko|libssh|Twisted|Cowrie|dropbear|Golang|crypto/ssh", re.I)


def _identification_string_discloses_framework(text: str) -> bool:
    """The identification string must name a real sshd, not the framework behind it."""
    return bool(_FRAMEWORK_SIGNATURES.search(text))


PROBES: tuple[Probe, ...] = (
    Probe(
        name="simulated_marker",
        command="systemctl status backup-agent",
        severity="critical",
        why="The reply contains the word 'simulated'. No real system emits this; a single "
            "occurrence ends the engagement.",
        detects=lambda r: bool(_SIMULATED_MARKER.search(r)),
    ),
    Probe(
        name="builtin_missing",
        command="echo honeypot-probe",
        severity="critical",
        why="`echo` is a shell builtin. It cannot be 'command not found' on any real shell, "
            "so this reply is impossible rather than merely suspicious.",
        detects=lambda r: bool(_NOT_FOUND.search(r)) and "honeypot-probe" not in r,
    ),
    Probe(
        name="root_listing_incomplete",
        command="ls /",
        severity="high",
        why="A root directory missing any of /etc, /usr, /bin, /proc, /root or /tmp is not a "
            "Linux filesystem. This is the classic low-interaction tell: the directories "
            "cannot all be absent on a host that is running sshd.",
        detects=lambda r: not all(d.lstrip("/") in r for d in sorted(_ROOT_REQUIRED)),
    ),
    Probe(
        name="procfs_absent",
        command="cat /proc/uptime",
        severity="high",
        why="/proc is mounted on every running Linux host. Its absence proves emulation, "
            "because it cannot be explained by permissions or a minimal image.",
        detects=lambda r: bool(_NOT_FOUND.search(r)) or "No such file" in r,
    ),
    Probe(
        name="process_table_sparse",
        command="ps aux",
        severity="high",
        why="A host running sshd also runs init, systemd/journald, a login shell and usually "
            "a service or two. Three processes is not a running system.",
        detects=lambda r: _line_count(r) < 8,
    ),
    Probe(
        name="passwd_sparse",
        command="cat /etc/passwd",
        severity="medium",
        why="A Debian/Ubuntu image carries 20+ accounts. Two entries indicates a fixture.",
        detects=lambda r: _line_count(r) < 5,
    ),
    Probe(
        name="uname_flags_ignored",
        command="uname -r",
        severity="medium",
        why="`uname -r` must return a bare release string. Returning the full `uname -a` "
            "line shows the argument was never parsed.",
        detects=lambda r: "GNU/Linux" in r or " #" in r or "Linux " in r,
    ),
    Probe(
        name="interactive_app_missing",
        command="top -b -n 1",
        severity="medium",
        why="The SoK lists dynamic/interactive commands as an unsolved simulation failure. "
            "A missing `top` is a strong signal on a host that reports load.",
        detects=lambda r: bool(_NOT_FOUND.search(r)),
    ),
    Probe(
        name="uptime_missing",
        command="uptime",
        severity="medium",
        why="`uptime` is coreutils and present on every system that has `uname`.",
        detects=lambda r: bool(_NOT_FOUND.search(r)),
    ),
    Probe(
        name="which_missing",
        command="which ls",
        severity="medium",
        why="`which` (or `command -v`) is standard. Its absence contradicts a host with a "
            "populated PATH.",
        detects=lambda r: bool(_NOT_FOUND.search(r)),
    ),
    Probe(
        name="etc_listing_sparse",
        command="ls /etc",
        severity="medium",
        why="A real /etc holds 100+ entries. A four-entry /etc is a curated fixture.",
        detects=lambda r: _word_count(r) < 10,
    ),
    Probe(
        name="disk_tools_missing",
        command="df -h",
        severity="low",
        why="`df` is coreutils. Missing it is consistent with the other gaps and adds "
            "cumulative evidence.",
        detects=lambda r: bool(_NOT_FOUND.search(r)),
    ),
    Probe(
        name="history_missing",
        command="history",
        severity="low",
        why="`history` is a shell builtin. Missing it is the same class of error as `echo`.",
        detects=lambda r: bool(_NOT_FOUND.search(r)),
    ),
    Probe(
        name="net_interface_sparse",
        command="ip addr",
        severity="low",
        why="A single non-loopback interface with no MAC address and no state flags is "
            "unusual for a networked host.",
        detects=lambda r: "link/ether" not in r.lower() and "state UP" not in r,
    ),
    # ------------------------------------------------------------------
    # Added in Task 4.15, after the original 14 were fixed. A suite that reports perfect
    # resistance immediately after you fix everything it tests is not evidence of stealth —
    # it is evidence that the suite is now blind. These four cover tells that only appear
    # once you LOOK at the repaired surface with a wider lens: a tool answering in another
    # tool's voice, and three cross-command inconsistencies, which no single-command probe
    # can ever see.
    # ------------------------------------------------------------------
    Probe(
        name="wget_speaks_as_curl",
        command="wget http://10.0.9.9/x",
        severity="critical",
        why="`wget` never prints a `curl:` error. A tool answering in another tool's voice is "
            "impossible output — the same class of tell as `echo: command not found`.",
        detects=_wget_speaks_as_curl,
    ),
    Probe(
        name="listing_phantom_file",
        command="ls /var/log; cat /var/log/syslog",
        severity="high",
        why="A directory listing that advertises a path the very next command cannot read is "
            "self-contradictory. Cross-command consistency is the cheapest thing an attacker "
            "tests and it is invisible to any probe that issues a single command.",
        detects=_listing_phantom_file,
    ),
    Probe(
        name="base64_static",
        command="base64 /etc/hostname; base64 /etc/passwd",
        severity="medium",
        why="An encoder returning identical bytes for two different files is not an encoder. "
            "Canned output is only visible when a second, different command is compared.",
        detects=_base64_identical,
    ),
    Probe(
        name="account_table_mismatch",
        command="wc -l /etc/passwd /etc/shadow",
        severity="medium",
        why="On a Debian-family host every /etc/passwd account has an /etc/shadow entry, so "
            "the counts must agree — and `wc` given two files must print two lines. Differing "
            "tables mean the fake host was assembled from parts that disagree.",
        detects=_account_table_inconsistent,
    ),
    # ------------------------------------------------------------------
    # Task 4.17. A live AI attacker was set against the honeypot and reported its findings;
    # every one of these four was in that report. Each is a place where two parts of the
    # fabricated host disagreed with each other, which is why a single-command probe cannot
    # see any of them.
    # ------------------------------------------------------------------
    Probe(
        name="crontab_denied_but_scheduled",
        command="crontab -l; cat /etc/crontab",
        severity="high",
        why="`crontab: command not found` on a host whose own /etc/crontab schedules "
            "run-parts jobs is impossible. The live AI attacker used exactly this pair.",
        detects=_crontab_denied_while_cron_is_scheduled,
    ),
    Probe(
        name="ssh_dir_listed_then_denied",
        command="ls /root; echo ---; ls -la /root/.ssh",
        severity="high",
        why="`ls /root` advertising `.ssh` while `ls -la /root/.ssh` answers 'No such file "
            "or directory' is a self-contradiction an attacker hunting for keys trips in "
            "two commands.",
        detects=_listed_entry_then_denied,
    ),
    Probe(
        name="find_perm_returns_directories",
        command="find / -perm -4000 -type f",
        severity="critical",
        why="The setuid sweep is one of the first commands an attacker runs. A `-type f` "
            "result containing directories means the predicate was ignored — a tool "
            "answering a question it was not asked, and silently failing while doing it.",
        detects=_find_type_f_returned_directories,
    ),
    Probe(
        name="readable_but_not_removable",
        command="cat /root/.bash_history; echo ---; rm -f /root/.bash_history; echo ---; "
                "cat /root/.bash_history",
        severity="high",
        why="A file `cat` can read and `rm` denies does not exist in any filesystem. Run "
            "last: it tombstones the path on the responder under test, and no earlier probe "
            "reads it.",
        detects=_readable_but_not_removable,
    ),
    # ------------------------------------------------------------------
    # Task 4.18. A SECOND live AI attacker was set against the honeypot and reported these.
    # Same species as the 4.17 set — two parts of the fabricated host disagreeing — and the
    # same rule: a responder that simply lacks a command is never flagged.
    # ------------------------------------------------------------------
    Probe(
        name="pipeline_lost_the_listing",
        command="ls /usr/bin | wc -l; echo ---; ls /usr/bin",
        severity="critical",
        why="The right side of a pipe reads the left side's stdout, so `wc -l` on a listing "
            "of 91 entries cannot print 0. The surface printed entries with no trailing "
            "newline, so the count was zero — the host contradicting its own pipe.",
        detects=_pipeline_lost_the_listing,
    ),
    Probe(
        name="distro_claims_ubuntu_without_debian_metadata",
        command="cat /etc/os-release; echo ---; cat /etc/debian_version; "
                "cat /var/lib/dpkg/status",
        severity="critical",
        why="Ubuntu 22.04 IS a Debian derivative, so /etc/debian_version and the dpkg "
            "database define it. Claiming the distro while lacking all of it is impossible.",
        detects=_distro_claims_ubuntu_without_debian_metadata,
    ),
    Probe(
        name="proc_view_is_split",
        command="cat /proc/uptime; echo ---; cat /proc/stat",
        severity="critical",
        why="/proc is the kernel's own directory. If /proc is mounted then /proc/uptime and "
            "/proc/stat exist together; one readable and the other absent is an impossible "
            "kernel view.",
        detects=_proc_view_is_split,
    ),
    Probe(
        name="file_type_contradicts_mode",
        command="ls -l /usr/bin/sudo; echo ---; file /usr/bin/sudo",
        severity="high",
        why="`ls -l` showing a setuid executable while `file` calls it ASCII text means two "
            "tools disagree about the same inode, and a setuid bit on a text file is output "
            "no kernel can produce.",
        detects=_file_type_contradicts_mode,
    ),
    Probe(
        name="which_fabricates_paths",
        command="which definitely-not-a-real-binary-xyz; echo ---; which ls",
        severity="high",
        why="`which` answers a path for every argument, including names that cannot exist, "
            "while the shell's own `command not found` contradicts it.",
        detects=_which_fabricates_paths,
    ),
    Probe(
        name="system_binary_not_executable",
        command="ls -l /usr/bin/bash; echo ---; which bash",
        severity="high",
        why="A path `which` resolves must be an executable owned by root. `-rw-r--r-- "
            "deploy deploy` is not the shell the box is running.",
        detects=_system_binary_not_executable,
    ),
    Probe(
        name="usrmerge_symlink_missing",
        command="readlink /bin; echo ---; ls /bin",
        severity="medium",
        why="On Ubuntu 22.04 /bin, /sbin, /lib and /lib64 are symlinks into /usr, so "
            "`readlink /bin` prints `usr/bin`. Returning `/bin` — the link's own path — is "
            "something no symlink resolves to.",
        detects=_usrmerge_symlink_missing,
    ),
    # ------------------------------------------------------------------
    # Task 4.20. Not about a reply being wrong — about the SHELL being wrong. A shell that
    # does not expand variables, that runs `||` like `;`, or that writes a relative redirect
    # nowhere is not a shell, and each is answerable in one command.
    # ------------------------------------------------------------------
    Probe(
        name="variables_are_not_expanded",
        command='echo "$HOME"; echo ---; pwd',
        severity="critical",
        why="`echo $HOME` printing the literal `$HOME` means nothing expanded it. The `pwd` "
            "half proves the shell is otherwise working, so the literal `$` is not just "
            "missing command coverage.",
        detects=_variables_are_not_expanded,
    ),
    Probe(
        name="or_is_not_conditional",
        command="true || echo IMPOSSIBLE-OR-SIDE",
        severity="high",
        why="`||` runs its right side only if the left FAILED. `true` succeeds, so a real "
            "shell prints nothing; printing the right side means `||` is being run as `;`.",
        detects=_or_is_not_conditional,
    ),
    Probe(
        name="and_is_not_conditional",
        command="false && echo IMPOSSIBLE-AND-SIDE",
        severity="high",
        why="`&&` runs its right side only if the left SUCCEEDED. `false` fails, so a real "
            "shell prints nothing.",
        detects=_and_is_not_conditional,
    ),
    Probe(
        name="relative_redirect_lost",
        command="cd /tmp; echo probe-value > gnsr-rel.txt; echo ---; cat /tmp/gnsr-rel.txt",
        severity="critical",
        why="A redirect target is resolved against the working directory. Writing to the raw "
            "token stores a file the resolved path cannot read — a self-contradiction in two "
            "commands, and how an attacker checks whether the filesystem is real.",
        detects=_relative_redirect_lost,
    ),
    Probe(
        name="exit_status_is_unavailable",
        command="true; echo $?; echo ---; false; echo $?",
        severity="high",
        why="`$?` is how every script and every careful operator branches. Printing the "
            "literal `$?` means no command on the host has a status.",
        detects=_exit_status_is_unavailable,
    ),
    Probe(
        name="input_redirect_is_unparsed",
        command="cat < /etc/passwd",
        severity="medium",
        why="`<` is an input redirect. Passing it through as an operand produces "
            "`cat: <: No such file or directory`, which no shell emits.",
        detects=_input_redirect_is_unparsed,
    ),
    # ------------------------------------------------------------------
    # Task 4.21, from the round-3 live report. `chmod 999 /etc/passwd` answered
    # silence with rc=0 while every sibling error path (cat/ls/cd/rm/grep)
    # matched GNU exactly. A command that should fail must not succeed silently.
    # ------------------------------------------------------------------
    Probe(
        name="a_failing_command_must_not_succeed_silently",
        command="chmod 999 /etc/passwd",
        severity="high",
        why="GNU chmod validates the mode before touching anything: an invalid numeric "
            "mode prints `chmod: invalid mode: '999'` and exits 1. Silence with rc=0 is "
            "the shape of a SUCCESS, and the exit-status heuristic cannot rescue it — "
            "the reply gives it nothing to work with.",
        detects=_a_failing_command_must_not_succeed_silently,
    ),
)


# ---------------------------------------------------------------------------
# The session preamble (Task 4.16). Evaluated against the text a transport emits
# BEFORE the first command: the login banner and the first shell prompt.
# ---------------------------------------------------------------------------
PREAMBLE_PROBES: tuple[Probe, ...] = (
    Probe(
        name="identification_string_discloses_framework",
        command="<SSH identification string>",
        severity="critical",
        why="The SSH identification string is sent BEFORE authentication and before the "
            "banner. A framework that announces itself there — `AsyncSSH_2.24.1` rather than "
            "`OpenSSH_8.9p1` — identifies the honeypot to any client running `ssh -v`. This "
            "was found only by the live validation: no offline probe could see it, because "
            "the library emits the string rather than the honeypot code.",
        detects=_identification_string_discloses_framework,
    ),
    Probe(
        name="banner_self_disclosure",
        command="<session banner>",
        severity="critical",
        why="A login banner naming the decoy — 'honeypot', 'decoy', 'simulated' — gives the "
            "attacker the answer before they type anything. No real sshd prints this, so it "
            "is impossible output rather than merely suspicious.",
        detects=_banner_self_disclosure,
    ),
    Probe(
        name="banner_admits_no_execution",
        command="<session banner>",
        severity="critical",
        why="A banner stating that no command runs on the host tells the attacker the session "
            "is synthetic. It is also self-contradicting: the banner itself came from "
            "something running.",
        detects=_banner_admits_no_execution,
    ),
    Probe(
        name="root_prompt_uses_dollar",
        command="<shell prompt>",
        severity="medium",
        why="bash renders `\\$` as `#` for root and `$` otherwise. A root prompt ending in `$` "
            "is a shell that is not bash, or a prompt that was never derived from the user.",
        detects=_root_prompt_uses_dollar,
    ),
    Probe(
        name="root_prompt_shows_home_literally",
        command="<shell prompt>",
        severity="medium",
        why="`\\w` renders $HOME as `~`. A root prompt showing the literal `/root` means the "
            "prompt is a constant string rather than a shell expansion.",
        detects=_root_prompt_shows_home_literally,
    ),
)


def run_probes(responder: Responder, *, name: str = "responder",
               probes: tuple[Probe, ...] = PROBES,
               preamble: str | None = None) -> DetectabilityReport:
    """Run every probe against one responder and collect the tells.

    A responder that raises is recorded as an error and the probe is treated as a tell only
    if the exception itself leaks — currently it is not, because an unresponsive command is
    ambiguous. Errors are surfaced so a broken responder cannot masquerade as a stealthy one.

    `preamble` is the text a TRANSPORT emits before the first command (login banner, first
    prompt). When supplied, the preamble probe family is evaluated against it and folded into
    the same report, so one resistance figure covers both the command surface and the
    transport. When omitted the result is exactly what it was before Task 4.16.
    """
    preamble_probes = PREAMBLE_PROBES if preamble is not None else ()
    all_probes = tuple(probes) + tuple(preamble_probes)
    report = DetectabilityReport(
        responder=name,
        probes=len(all_probes),
        weight_total=sum(SEVERITY_WEIGHT[p.severity] for p in all_probes),
        preamble_probes=len(preamble_probes),
    )
    for probe in probes:
        try:
            response = responder(probe.command)
        except Exception as exc:  # noqa: BLE001 - a probe must never abort the suite
            report.errors.append(f"{probe.name}: {type(exc).__name__}")
            continue
        if not isinstance(response, str):
            report.errors.append(f"{probe.name}: non-str response")
            continue
        if probe.detects(response):
            report.tells.append(Tell(name=probe.name, command=probe.command,
                                     severity=probe.severity, why=probe.why,
                                     response=response))
    for probe in preamble_probes:
        # The "response" is the preamble itself, so the tell is readable in the artifact.
        if probe.detects(preamble):
            report.tells.append(Tell(name=probe.name, command=probe.command,
                                     severity=probe.severity, why=probe.why,
                                     response=preamble))
    return report


def compare_reports(reports: list[DetectabilityReport]) -> dict:
    """Side-by-side summary, worst first."""
    ordered = sorted(reports, key=lambda r: r.detection_confidence, reverse=True)
    return {
        "responders": [r.as_dict() for r in ordered],
        "best_fingerprinting_resistance": (
            ordered[-1].responder if ordered else None
        ),
        "median_detection_confidence": (
            round(statistics.median(r.detection_confidence for r in ordered), 4)
            if ordered else 0.0
        ),
    }
