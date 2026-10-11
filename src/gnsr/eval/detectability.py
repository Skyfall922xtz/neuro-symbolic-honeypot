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
