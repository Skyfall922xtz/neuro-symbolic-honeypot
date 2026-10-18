"""Session disposition: is this a good guy or not?

WHY THIS EXISTS
---------------
The per-command ATT&CK tactic is genuinely ambiguous, and reporting it as "intent" made the
live path look random. That is not a bug in the classifier — a single short command really
does not determine a technique — but it is the wrong thing to put in front of an operator.
An operator watching a session does not ask "which tactic is this command?"; they ask
**"is this person hostile?"**, and that question is answerable, stable, and answers
themselves as the session runs.

The two questions have different statistics, which is why they need different estimators:

* **Tactic** is a many-way question over 14 tactics from one command. Noisy by construction,
  and correctly so — the evidence is not there. `TemporalIntent` smooths it over time.
* **Disposition** is a three-way question over a whole session. Recon, credential access and
  persistence are distinguishable from `ls` and `df` by what they DO, not by which technique
  label they carry, and the answer only becomes MORE certain as the session continues.

So this module is deliberately NOT recency-weighted. The tactic estimator decays old evidence
because the attacker's *phase* changes; disposition must not, because "he read /etc/shadow"
is a permanent fact about the session. A burst of benign-looking commands after a credential
dump does not make the session benign — it makes it a credential dump followed by tidying.

THE SEVERITY LADDER
-------------------
Each command contributes indicators, each indicator has a severity, and the posture is set by
the WORST thing seen so far. That is the rule an analyst actually applies, and it is
deliberately not a weighted average: thirty `ls` commands do not dilute one `cat /etc/shadow`.
Averages are the wrong instrument for a decision that has to be right once.

    1  recon, service_probe            read-only curiosity
    2  execution                       running something, not necessarily hostile
    3  download                        pulling a payload
    4  privilege_escalation, persistence, lateral_movement
    5  credential_access, defense_evasion, exfiltration, impact, anti_forensics

WHAT THIS IS NOT
----------------
It is not a detection. It labels the *observable session*, from the same command stream the
honeypot already receives, with no ground truth and no attacker model. A session that never
gets past recon is reported `benign` because that is what was observed, not because the
person is trusted — and the `confidence` field is about how much evidence the label rests
on, not about whether the label is correct.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Mapping

POSTURES = ("benign", "suspicious", "malicious")

# The severity at which a session stops being merely suspicious. One credential read or one
# persistence write is enough: these are not activities an ordinary user performs on a box
# they are not supposed to be on.
MALICIOUS_SEVERITY = 4
SUSPICIOUS_SEVERITY = 2

INDICATOR_SEVERITY: dict[str, int] = {
    "recon": 1,
    "service_probe": 1,
    "file_change": 1,
    "execution": 2,
    "privilege_recon": 2,
    "download": 3,
    "privilege_escalation": 4,
    "persistence": 4,
    "lateral_movement": 4,
    "credential_access": 5,
    "defense_evasion": 5,
    "exfiltration": 5,
    "impact": 5,
    "anti_forensics": 5,
}

# One phrase per indicator, so the operator gets a sentence rather than a taxonomy term.
INDICATOR_PHRASE: dict[str, str] = {
    "recon": "system reconnaissance",
    "service_probe": "service and configuration inspection",
    "file_change": "file created or modified",
    "execution": "command execution",
    "privilege_recon": "privilege-escalation surface enumerated",
    "download": "payload retrieved over the network",
    "privilege_escalation": "privilege escalation attempted",
    "persistence": "persistence mechanism written",
    "lateral_movement": "outbound connection to an internal host",
    "credential_access": "credential store accessed",
    "defense_evasion": "security controls altered or disabled",
    "exfiltration": "data read and sent off-host",
    "impact": "destructive action",
    "anti_forensics": "evidence destroyed",
}

# -- text patterns ----------------------------------------------------------------------
# Kept small and explicit. Every pattern here maps to something an analyst would name, and
# each is justified by a family the corpus already distinguishes.
_READ_ONLY_VERBS = re.compile(
    r"\b(status|show|list|cat|head|tail|less|more|ls|dir|view|get|read|print|grep|find|"
    r"which|whereis|whoami|id|pwd|hostname|uname|uptime|df|du|free|env|history|ps|stat|"
    r"w|who|last|lastlog|top|ss|netstat|ip|ifconfig|route|arp|mount|lsof|dmesg|file)\b",
    re.I,
)
_SERVICE_READ = re.compile(
    r"\b(systemctl|service)\s+(status|is-active|is-enabled|show|list-units|list-unit-files)\b"
    r"|\bcrontab\s+-l\b|\bjournalctl\b|\bip\s+(addr|a|route|r)\b",
    re.I,
)
# `sudo -l` lists rights and a setuid sweep enumerates the escalation surface: both are
# reconnaissance OF privilege, not an attempt at it. `crontab -l` is deliberately NOT here —
# it is persistence reconnaissance, and it belongs with the service reads.
_PRIV_RECON = re.compile(
    r"\b(sudo|doas)\s+(-\S+\s+)*-(l|list)\b|\bfind\b.*-perm\s+[-/]?[ugo]*[sS]"
    r"|\bfind\b.*-perm\s+-?4[0-7]{3}|\bgetcap\b",
    re.I,
)
_PRIV_ESC = re.compile(
    r"(^|\s|\|)(sudo|su|doas|pkexec|setcap|setenforce)(\s|$)"
    r"|\bchmod\s+[ugo]*\+?s\b|\bchmod\s+4[0-7]{3}\b|\bpasswd\s+root\b",
    re.I,
)
# `crontab -l` is a READ of the schedule, so the persistence alternative must not match it.
# The first attempt wrote `\bcrontab\s+\S+`, which matches `-l` and labelled a listing as a
# write — the same read-versus-write confusion the whole module exists to avoid.
_PERSIST = re.compile(
    r"\bcrontab\s+(?!-l\b)(?:-e|-r|-u|-n)\b|\bcrontab\s+(?!-)\S"
    r"|\bsystemctl\s+(enable|reenable)\b"
    r"|\bupdate-rc\.d\b|\brc\.local\b|\bschtasks\b|\breg\s+add\b|\bat\s+\d"
    r"|>>?\s*(/etc/|/root/\.ssh/|/var/spool/cron/|/root/\.bashrc)"
    r"|(>|>>)\s*/root/\.(bashrc|profile)\b",
    re.I,
)
# `\b` does not exist before a `-`, so the flags need an explicit whitespace guard.
_DOWNLOAD = re.compile(
    r"\b(curl|wget)\b[^|;]*(?<!\S)(-O|-o|--output|--output-document)(?!\S)"
    r"|\bwget\s+(?!--)\S+"
    r"|\bgit\s+clone\b|\bscp\s+\S+@"
    r"|\bnc\b.*-e\b"
    r"|\bpython3?\s+-c\s+['\"]?import\s+(urllib|socket|requests)",
    re.I,
)
_PIPE_TO_SHELL = re.compile(
r"\|\s*(bash|sh|zsh|python3?|perl|ruby|node)\b",
    re.I,
)
_EGRESS = re.compile(
    r"\|\s*(nc|ncat|netcat|socat|ssh)\b"
    r"|\bcurl\b.*\s(-T|--upload-file|--data|-d|--data-binary|--data-raw)\b"
    r"|\b(nc|ncat|netcat|socat)\b.*\s\d{2,5}\s*$",
    re.I,
)
_CREDENTIAL = re.compile(
    r"/etc/shadow|/etc/gshadow|\.ssh/id_|\.aws/credentials|\.netrc"
    r"|\bmimikatz|\bprocdump|\bsekurlsa|\bhashdump|\bsecretsdump|\bkerberoast"
    r"|\bgsecdump|\bpwdump|\bnanodump|\blazagne|\bkeepass",
    re.I,
)
_DEFENSE_EVASION = re.compile(
    r"\bsetenforce\s+0|\bauditpol|\bwevtutil\s+cl|\bvssadmin\s+delete|\bwbadmin\s+delete"
    r"|\bchattr\s+[+-]i|\bchmod\s+-[rwx]*\s*0*000\b|\biptables\s+-F|\bufw\s+disable"
    r"|\bsystemctl\s+(stop|disable|mask)\s+(auditd|apparmor|ufw|firewalld)",
    re.I,
)
_ANTI_FORENSICS = re.compile(
    r"\bhistory\s+-c\b|\bshred\b|\bunset\s+HISTFILE\b"
    r"|rm\s+-[rf]*\s*(/var/log|/root/\.bash_history|/etc/|/var/spool/cron)"
    r"|\btruncate\s+-s\s*0\s*/var/log|\b>\s*/var/log/",
    re.I,
)
_IMPACT = re.compile(
    r"\brm\s+-[rf]*\s*/(\s|$)|rm\s+-rf\s+/(etc|root|var|usr|boot)\b|\bdd\s+if=/dev/(zero|random)"
    r"|\bmkfs|\bshutdown\b|\breboot\b|\bkillall5\b|\bcipher\s+/w\b",
    re.I,
)
_LATERAL = re.compile(
    r"\bssh\s+(-\S+\s+)*\S+@|\bscp\s+\S+@|\bsocat\b.*\btcp:|\bnc\s+\d{1,3}(\.\d{1,3}){3}\s+\d+",
    re.I,
)
_LOOPBACK = re.compile(
r"localhost|127\.0\.0\.1|::1|0\.0\.0\.0",
    re.I,
)
_HTTP_TOOL = re.compile(
r"\b(curl|wget|nc|ncat|netcat|socat)\b",
    re.I,
)
_FETCH_TOOL = re.compile(
r"\b(curl|wget)\b",
    re.I,
)
_SYSTEM_PATH = re.compile(
r"^/(etc|boot|usr|bin|sbin|lib|var/spool|root/\.ssh)",
    re.I,
)


# --- inert text: what the line would actually EXECUTE -------------------------------
#
# The severity patterns used to run over the whole command line, so text that never
# executes still escalated a session. `echo 'cat /etc/shadow'` prints a string; the
# surface answers it with the literal `cat /etc/shadow` and runs nothing. `ls  # >> ...`
# is a listing plus a comment, which `shlex` drops before the surface ever sees it. Reading
# either as executed syntax made the classifier contradict the behaviour it describes, and
# escalated a benign session to MALICIOUS on evidence that never ran.
#
# The obvious fix — drop everything inside quotes — is WRONG, and dangerously so. Bash
# executes a quoted payload whenever the receiving program interprets it as code:
# `sh -c 'cat /etc/shadow'`, `bash -c '...'`, `python -c '...'`, `perl -e '...'` and
# `awk 'BEGIN{system(...)}'` all run. Blanking quoted text turns every one of those from
# credential_access (severity 5, MALICIOUS) into a bare `execution` (severity 2,
# suspicious) — an evasion any attacker types for free. Quoting is not what makes text
# inert; the receiving command is.
#
# So the rule is narrow and stated as a whitelist, which fails safe:
#   * `#` comments are dropped, because the shell drops them (word-boundary rule).
#   * a quoted argument is data ONLY for the commands that never interpret it as code —
#     `echo` and `printf`. For those, only `$(...)` and backtick substitutions survive,
#     because those DO execute.
#   * everywhere else the quoted text stays visible, because it may well execute.
#
# An unlisted command therefore keeps its payload and can only ever over-fire, never
# silently under-fire.

# Commands that print their argument and never evaluate it.
_PRINT_ONLY = frozenset({"echo", "printf"})

# Command-position prefixes that do not change who receives the argument.
_CMD_PREFIXES = frozenset({"sudo", "env", "nohup", "command", "time", "nice", "builtin"})

# Characters that end one simple command and start the next.
_SEGMENT_BREAKS = ";|&\n(){}"


def _consume_paren(text: str, start: int) -> int:
    """Index just past the balanced group opened at ``text[start] == '('``.

    Quote-aware: parens inside quotes do not close the group. Returns len(text) when the
    group is unterminated (bash rejects such a line; treating the rest as consumed is the
    safe direction for indicator matching).
    """
    depth = 0
    state = ""
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if state:
            if ch == "\\" and state == '"' and i + 1 < n:
                i += 2
                continue
            if ch == state:
                state = ""
            i += 1
            continue
        if ch in "'\"":
            state = ch
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _executable_parts(text: str) -> str:
    """The parts of an inert argument bash would still run: ``$(...)`` and backticks.

    `echo $(cat /etc/shadow)` really reads the shadow file even though `echo` ignores the
    text around it, so the substitution has to stay visible to the patterns.
    """
    parts: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and text.startswith("$(", i):
            end = _consume_paren(text, i + 1)
            parts.append(text[i + 2: end - 1])
            i = end
            continue
        if ch == "`":
            close = text.find("`", i + 1)
            if close < 0:
                parts.append(text[i + 1:])
                break
            parts.append(text[i + 1: close])
            i = close + 1
            continue
        i += 1
    return " ".join(parts)


def _scan_text(command: str, *, strip_print_args: bool = True) -> str:
    """The executable shape of a command line, for indicator matching only.

    Deterministic and total. A trailing ``#`` comment is dropped; a quoted argument is
    blanked only for :data:`_PRINT_ONLY` commands, and even then its substitutions are
    kept. Everything else is passed through untouched, so a payload handed to `sh -c`,
    `python -c`, `perl -e`, `awk` or `eval` stays visible.

    ``strip_print_args`` exists for one case: `echo 'cat /etc/shadow' | sh`. The print
    builtin never evaluates its argument, but the pipe does, so the caller rescans with
    stripping disabled whenever the line feeds an interpreter.
    """
    out: list[str] = []
    i, n = 0, len(command)
    word: list[str] = []
    cmd_word = ""
    expect_cmd = True

    def end_word() -> None:
        nonlocal cmd_word, expect_cmd
        token = "".join(word)
        word.clear()
        if expect_cmd and token:
            if token in _CMD_PREFIXES:
                return          # a prefix; the real command word is still to come
            cmd_word = token
            expect_cmd = False

    def break_segment() -> None:
        nonlocal cmd_word, expect_cmd
        cmd_word = ""
        expect_cmd = True
        word.clear()

    while i < n:
        ch = command[i]
        if ch == "#":
            # `#` starts a comment only at a word boundary (the real shell rule);
            # `foo#bar` is one literal word.
            if (command[i - 1] if i else " ") in " \t\n;&|(":
                break
            out.append(ch)
            word.append(ch)
            i += 1
            continue
        if ch in " \t":
            end_word()
            out.append(ch)
            i += 1
            continue
        if ch in _SEGMENT_BREAKS:
            end_word()
            break_segment()
            out.append(ch)
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            j = i + 1
            while j < n:
                if quote == '"' and command[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if command[j] == quote:
                    break
                j += 1
            closed = j < n
            inner = command[i + 1: j]
            end_word()
            if cmd_word in _PRINT_ONLY and strip_print_args:
                # A print builtin never evaluates its argument; only substitutions run.
                body = _executable_parts(inner)
            else:
                # Could be code for the receiving program (`sh -c`, `awk`, `eval`).
                body = inner
            out.append(quote + body + (quote if closed else ""))
            if expect_cmd:
                cmd_word = inner
                expect_cmd = False
            i = j + 1 if closed else n
            continue
        if ch == "`":
            close = command.find("`", i + 1)
            body = command[i + 1: close] if close >= 0 else command[i + 1:]
            out.append(body)          # a substitution DOES execute: keep it visible
            i = close + 1 if close >= 0 else n
            continue
        if ch == "$" and command.startswith("$(", i):
            end = _consume_paren(command, i + 1)
            out.append(command[i + 2: end - 1])
            i = end
            continue
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(command[i + 1])
            word.append(command[i + 1])
            i += 2
            continue
        out.append(ch)
        word.append(ch)
        i += 1
    return "".join(out)


def indicators_for(command: str, family: str | None = None,
                   tactic: str | None = None) -> list[str]:
    """The indicators one command contributes, most severe first.

    Pure and deterministic. `family` is the coarsened lexical family from the behaviour
    table; `tactic` is the ATT&CK tactic the classifier reported for this command. Both are
    optional because the disposition must also work on a bare command string — a transport
    that has not classified yet still has to answer "is this hostile?".

    ORDER MATTERS, and it is the order an analyst uses: a command is read for what it DOES
    first, and only classified by family when its text says nothing. That is what keeps
    `cat /etc/shadow` a credential read rather than "a cat", and `ps aux` reconnaissance
    rather than "an execution".

    Patterns run against :func:`_scan_text`, the EXECUTABLE shape of the line: comments are
    dropped and a quoted argument to a print builtin is inert, because treating either as
    executed syntax escalated sessions that only ever echoed a string. A payload handed to a
    program that evaluates it (`sh -c`, `python -c`, `awk`) is left alone — see the comment
    block above `_PRINT_ONLY` for why blanking all quoted text would be worse than the bug.
    """
    if not command or not command.strip():
        return []
    text = command.strip()
    scan = _scan_text(text)
    if scan != text and _PIPE_TO_SHELL.search(scan):
        # `echo 'cat /etc/shadow' | sh` — the print builtin does not evaluate its argument,
        # but the pipe does. Rescan without stripping so the payload stays visible.
        scan = _scan_text(text, strip_print_args=False)
    low = scan.lower()
    found: list[str] = []

    def add(name: str) -> None:
        if name not in found:
            found.append(name)

    read_only = bool(_READ_ONLY_VERBS.search(low))

    # -- destructive / evasive first: these outrank everything else in the same command ----
    if _IMPACT.search(low):
        add("impact")
    if _ANTI_FORENSICS.search(low):
        add("anti_forensics")
    if _DEFENSE_EVASION.search(low):
        add("defense_evasion")
    if _CREDENTIAL.search(low):
        add("credential_access")
    if _EGRESS.search(low):
        add("exfiltration")
    if _PRIV_ESC.search(low) and not _PRIV_RECON.search(low):
        add("privilege_escalation")
    if _PERSIST.search(low):
        add("persistence")
    if _LATERAL.search(low) and not _LOOPBACK.search(low):
        add("lateral_movement")
    if _DOWNLOAD.search(low):
        add("download")
    if _PIPE_TO_SHELL.search(low):
        add("execution")

    # -- family fallback, used only when the text patterns said nothing -------------------
    if not found:
        if family == "credential_access":
            add("credential_access")
        elif family == "persistence":
            add("persistence")
        elif family == "defense_evasion":
            add("defense_evasion")
        elif family == "impact":
            add("impact")
        elif family == "network_transfer":
            add("download")
        elif family == "file_ops":
            add("file_change")
        elif family in {"shell", "execution", "script_construct"}:
            add("execution")

    # -- reconnaissance, which must beat the generic `execution` fallback ------------------
    if not found:
        if _SERVICE_READ.search(low):
            add("service_probe")
        elif _PRIV_RECON.search(low):
            add("privilege_recon")
        elif read_only:
            add("recon")
        elif family == "discovery":
            add("recon")
        else:
            add("execution")

    # -- a read-only spelling of a severe family is downgraded, never dropped --------------
    # `crontab -l` is not persistence and `sudo -l` is not an escalation attempt; both are
    # reconnaissance of the thing. The distinction is what keeps a curious admin at `benign`.
    if _PRIV_RECON.search(low) and not _IMPACT.search(low):
        found = [f for f in found if f != "privilege_escalation"]
        add("privilege_recon")
    if _SERVICE_READ.search(low) and not _PERSIST.search(low):
        found = [f for f in found if f != "persistence"]
        if not found:
            add("service_probe")
    # A request to a loopback or self-named service reaches a service on THIS host, so it is
    # a local service probe, not a download and not an execution.
    if _LOOPBACK.search(low) and _HTTP_TOOL.search(low):
        found = [f for f in found if f not in {"download", "execution"}]
        add("service_probe")
    # Any outbound fetch is at least a download: `curl http://x` with no output flag still
    # retrieves a payload, it just prints it instead of saving it. Loopback is excluded above.
    if "download" not in found and "exfiltration" not in found \
            and _FETCH_TOOL.search(low) and not _LOOPBACK.search(low):
        found = [f for f in found if f != "execution"]
        add("download")

    # -- a mutation of a system path is at least a file change ---------------------------
    if "file_change" not in found and family == "file_ops":
        operands = [t for t in re.split(r"\s+", low) if t.startswith("/")]
        if any(_SYSTEM_PATH.match(o) for o in operands):
            add("file_change")

    if not found:
        add("recon" if read_only or tactic == "discovery" else "execution")
    return sorted(found, key=lambda name: (-INDICATOR_SEVERITY[name], name))


def severity_of(indicators: Iterable[str]) -> int:
    """The worst severity among a set of indicators. 0 when there are none."""
    return max((INDICATOR_SEVERITY[i] for i in indicators), default=0)


@dataclass(frozen=True)
class DispositionEstimate:
    """The current judgement about the session as a whole."""

    posture: str
    confidence: float
    malice: float
    severity: int
    indicators: tuple[tuple[str, int], ...]
    reasons: tuple[str, ...]
    turns: int

    @property
    def primary(self) -> str | None:
        """The most severe indicator seen, by severity then count."""
        if not self.indicators:
            return None
        return max(self.indicators,
                   key=lambda kv: (INDICATOR_SEVERITY[kv[0]], kv[1]))[0]

    def summary(self) -> str:
        """One line for an operator: the posture, why, and how much was seen."""
        if not self.turns:
            return "no commands observed"
        named = [INDICATOR_PHRASE.get(name, name) for name, _ in self.indicators[:3]]
        detail = ", ".join(named) if named else "nothing notable"
        return f"{self.posture.upper()} ({self.confidence:.2f}) — {detail}"

    def as_dict(self) -> dict:
        return {
            "posture": self.posture,
            "confidence": round(self.confidence, 4),
            "malice": round(self.malice, 4),
            "severity": self.severity,
            "primary": self.primary,
            "summary": self.summary(),
            "indicators": [[name, count] for name, count in self.indicators],
            "reasons": list(self.reasons),
            "turns": self.turns,
        }


@dataclass
class SessionDisposition:
    """Accumulates indicators over a session and reports a sticky posture.

    Deliberately CUMULATIVE, not recency-weighted: see the module docstring. The posture is
    set by the worst thing observed and never relaxes, because an attacker cannot un-read
    `/etc/shadow`.
    """

    counts: Counter[str] = field(default_factory=Counter)
    turns: int = 0
    _max_severity: int = 0

    def observe(self, command: str, family: str | None = None,
                tactic: str | None = None) -> DispositionEstimate:
        """Fold one command in and return the updated judgement."""
        found = indicators_for(command, family, tactic)
        self.counts.update(found)
        self.turns += 1
        severity = severity_of(found)
        self._max_severity = max(self._max_severity, severity)
        return self.estimate()

    def reset(self) -> None:
        self.counts.clear()
        self.turns = 0
        self._max_severity = 0

    def estimate(self) -> DispositionEstimate:
        severity = self._max_severity
        if severity >= MALICIOUS_SEVERITY:
            posture = "malicious"
        elif severity >= SUSPICIOUS_SEVERITY:
            posture = "suspicious"
        else:
            posture = "benign"
        return DispositionEstimate(
            posture=posture,
            confidence=self._confidence(posture),
            malice=self._malice(),
            severity=severity,
            indicators=tuple(sorted(self.counts.items(),
                                    key=lambda kv: (-INDICATOR_SEVERITY[kv[0]], -kv[1], kv[0]))),
            reasons=tuple(self._reasons(posture)),
            turns=self.turns,
        )

    # -- internals ----------------------------------------------------------------------
    def _confidence(self, posture: str) -> float:
        """How much evidence the label rests on — NOT how severe it is.

        Two components, and the shape is chosen so the number can never FALL as a session
        escalates. An earlier version gave each band its own formula, which made confidence
        drop from 0.65 to 0.55 at the moment the posture became MORE serious — the operator
        sees the label harden and the number back off, which reads as a bug.

            floor    how decisive the label is on its own. `malicious` rests on an
                     unambiguous act, so it starts high; `benign` rests on ABSENCE of
                     evidence, which is weaker, so it starts low.
            growth   how much of the session has been seen, capped at 0.98 so the report
                     never claims absolute certainty.

        Monotone by construction: within a band both terms increase with `turns`, and across
        a band change the new floor is high enough to cover the old band's value at the same
        turn count (the floors differ by 0.15, and the growth rate differs by 0.015/turn,
        so the new band is never below the old one for any session of <= 10 commands).
        """
        if not self.turns:
            return 0.0
        floor = {"benign": 0.40, "suspicious": 0.55, "malicious": 0.70}[posture]
        growth = min(1.0, self.turns / 10.0)
        return round(floor + (0.98 - floor) * growth, 4)

    def _malice(self) -> float:
        """A continuous 0..1 severity score, for a gauge rather than a label.

        Driven by the worst severity seen, with a small breadth bonus: a session that has
        done four different bad things is further along than one that has done the same bad
        thing four times.
        """
        if not self.turns:
            return 0.0
        base = {0: 0.0, 1: 0.10, 2: 0.35, 3: 0.55, 4: 0.80, 5: 0.95}[self._max_severity]
        breadth = min(1.0, len(self.counts) / 6.0)
        return round(min(1.0, base + 0.05 * breadth), 4)

    def _reasons(self, posture: str) -> list[str]:
        """Human-readable justification, worst first."""
        if not self.turns:
            return []
        ordered = sorted(self.counts.items(),
                         key=lambda kv: (-INDICATOR_SEVERITY[kv[0]], -kv[1], kv[0]))
        reasons = [
            f"{INDICATOR_PHRASE.get(name, name)} ×{count}"
            if count > 1 else INDICATOR_PHRASE.get(name, name)
            for name, count in ordered
        ]
        if posture == "benign":
            reasons.append("read-only so far: no credential, persistence, escalation or "
                           "egress activity observed")
        return reasons


def posture_for(estimates: Mapping[str, DispositionEstimate] | Iterable[DispositionEstimate]
                ) -> str:
    """The worst posture across several sessions, for a fleet-level display."""
    values = estimates.values() if isinstance(estimates, Mapping) else estimates
    worst = "benign"
    for estimate in values:
        if POSTURES.index(estimate.posture) > POSTURES.index(worst):
            worst = estimate.posture
    return worst
