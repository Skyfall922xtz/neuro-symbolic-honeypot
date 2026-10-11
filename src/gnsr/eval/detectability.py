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
    """The outcome of one probe run against one responder."""

    responder: str
    probes: int
    tells: list[Tell] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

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
        total = sum(SEVERITY_WEIGHT[p.severity] for p in PROBES)
        if total <= 0:
            return 0.0
        return sum(SEVERITY_WEIGHT[t.severity] for t in self.tells) / total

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
)


def run_probes(responder: Responder, *, name: str = "responder",
               probes: tuple[Probe, ...] = PROBES) -> DetectabilityReport:
    """Run every probe against one responder and collect the tells.

    A responder that raises is recorded as an error and the probe is treated as a tell only
    if the exception itself leaks — currently it is not, because an unresponsive command is
    ambiguous. Errors are surfaced so a broken responder cannot masquerade as a stealthy one.
    """
    report = DetectabilityReport(responder=name, probes=len(probes))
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
