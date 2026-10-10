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

import csv
import logging
import posixpath
import shlex
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

from ..granular.behavior_table import CONDITION_ATTRS, to_decision_row
from ..honeypot.response import (
    ACTIONS_BY_KEY,
    FamilyProfiles,
    PolicyPlanner,
    action_family,
    goal_family,
)
from ..eval.closed_loop import SessionState
from .temporal import TemporalIntent
from ..reasoning.granular_engine import (
    KnowledgeGraphView,
    ReferenceIndex,
    classify,
    verdict_from_memberships,
)
from ..reasoning.log_parser import Observation, Session, session_features
from .semantic import SemanticArm, normalized

MAX_COMMAND_LENGTH = 512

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
_BREADCRUMB = {
    "credentials": "# rotation: disabled by ops on 2026-09-14 (simulated)",
    "persistence": "# unit is writable by group adm (simulated)",
    "network_path": "# 10.0.4.0/24 reachable via ops jump host (simulated)",
    "file_share": "# share mounted read-only from fileserver (simulated)",
    "degraded_defences": "# endpoint agent last check-in 41 days ago (simulated)",
    "shell_history": "# last login: 3 days ago from 10.0.0.5 (simulated)",
}


@dataclass
class VirtualHost:
    """Small, deterministic Linux-like surface backed only by hard-coded fake data."""

    user: str = "root"
    cwd: str = "/root"
    hostname: str = "web-01"
    exposures: set[str] = field(default_factory=set)
    history: list[str] = field(default_factory=list)
    revealed: list[str] = field(default_factory=list)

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
        if exposure:
            self.exposures.add(exposure)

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
    def run(self, command: str) -> str:
        """Render a response for a tiny allowlist; never invoke an operating-system shell."""
        self.history.append(command)
        try:
            argv = shlex.split(command, posix=True)
        except ValueError:
            return "bash: syntax error: simulated shell rejected malformed input"
        if not argv:
            return ""

        executable = posixpath.basename(argv[0]).lower()
        args = argv[1:]

        if executable in {"exit", "logout"}:
            return "Connection closed by remote host."
        if executable == "clear":
            return ""
        if executable in {"help", "?"}:
            return ("Simulated commands: whoami id pwd hostname uname ls dir cat ps ip "
                    "sudo systemctl exit")
        if executable == "whoami":
            return self.user
        if executable == "id":
            return "uid=0(root) gid=0(root) groups=0(root)"
        if executable == "pwd":
            return self.cwd
        if executable == "hostname":
            return self.hostname
        if executable == "uname":
            return "Linux web-01 5.15.0-1031-azure #39-Ubuntu SMP x86_64 GNU/Linux"
        if executable in {"ls", "dir"}:
            return self._list_dir(args)
        if executable == "cat":
            return self._cat(args)
        if executable in {"ps", "tasklist"}:
            lines = ["PID TTY          TIME CMD", "  1 ?        00:00:01 init", " 82 pts/0    00:00:00 sshd"]
            if "inventory" in self.exposures:
                lines.append("211 ?        00:00:00 nginx")
            if "persistence" in self.exposures:
                lines.append("308 ?        00:00:00 backup-agent")
            return "\n".join(lines)
        if executable == "ip":
            if args[:1] == ["route"]:
                if "network_path" in self.exposures:
                    return "default via 10.0.0.1 dev eth0\n10.0.4.0/24 via 10.0.0.1 dev eth0"
                return "default via 10.0.0.1 dev eth0"
            if args[:1] in (["addr"], ["address"]):
                return "1: lo: <LOOPBACK,UP>\n2: eth0: <BROADCAST,MULTICAST,UP> inet 10.0.0.12/24"
            return "Usage: ip [addr|route] (simulated)"
        if executable == "ifconfig":
            return "eth0: inet 10.0.0.12 netmask 255.255.255.0\nlo: inet 127.0.0.1"
        if executable == "sudo" and args[:1] == ["-l"]:
            return "User root may run the following commands on web-01:\n    (ALL) NOPASSWD: /usr/bin/systemctl status *"
        if executable in {"systemctl", "service"}:
            if "persistence" in self.exposures:
                return ("backup-agent.service - nightly backup agent\nLoaded: loaded "
                        "(/etc/systemd/system/backup-agent.service; enabled)\n"
                        "Active: active (running)")
            return "Unit not found (simulated)."
        if executable in {"curl", "wget", "ssh", "nc", "ncat", "netcat"}:
            if "network_path" in self.exposures:
                return "Connecting to 10.0.4.8...\nConnection established (simulated; no network traffic sent)."
            return f"{executable}: network unavailable in simulated environment"
        if executable in {"touch", "mkdir", "cp", "mv", "rm", "chmod", "chown"}:
            return f"{executable}: operation recorded in simulated shell; no filesystem was changed"
        return f"bash: {argv[0]}: command not found (simulated shell)"

    def _list_dir(self, args: list[str]) -> str:
        target = args[-1] if args and not args[-1].startswith("-") else self.cwd
        if target in {"/", "/root", ".", self.cwd}:
            entries = [".bashrc", ".profile"]
            if "inventory" in self.exposures:
                entries.extend(["services.txt", "system-info.txt", "users.txt"])
            if "shell_history" in self.exposures:
                entries.append(".bash_history")
            if "file_share" in self.exposures:
                entries.append("shared")
            if "network_path" in self.exposures:
                entries.append("internal_hosts.txt")
            return "  ".join(entries)
        if target == "/etc":
            entries = ["hosts", "passwd", "hostname", "os-release"]
            if "credentials" in self.exposures:
                entries.append("shadow")
            if "degraded_defences" in self.exposures:
                entries.append("security-status.txt")
            if "persistence" in self.exposures:
                entries.append("systemd")
            return "  ".join(entries)
        if target == "/root/shared" and "file_share" in self.exposures:
            return "engineering  finance  readme.txt"
        if target == "/etc/systemd/system" and "persistence" in self.exposures:
            return "backup-agent.service"
        return ""

    def _breadcrumb(self, exposure: str) -> str:
        """The breadcrumb for a revealed surface, or '' when it is not revealed."""
        note = _BREADCRUMB.get(exposure)
        return f"\n{note}" if (note and exposure in self.exposures) else ""

    def _cat(self, args: list[str]) -> str:
        if not args:
            return "cat: missing operand"
        target = args[-1]
        fake_files = {
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
            "/etc/hostname": self.hostname,
            "/etc/os-release": "NAME=Ubuntu\nVERSION=22.04.4 LTS (simulated)",
            "/root/services.txt": "nginx: 80/tcp\nsshd: 22/tcp",
            "/root/system-info.txt": "Host: web-01\nOS: Ubuntu 22.04 (simulated)\nRole: web server",
            "/root/users.txt": "root\nwww-data\nbackup",
            "/root/internal_hosts.txt": "10.0.4.8 fileserver\n10.0.4.12 db-staging",
            "/root/.bash_history": "whoami\nls -la\nsystemctl status nginx",
            "/root/shared/readme.txt": "Quarterly planning archive (simulated).",
            "/etc/security-status.txt": "endpoint monitoring: degraded (simulated)",
            "/etc/systemd/system/backup-agent.service": "[Service]\nExecStart=/usr/local/bin/backup-agent (simulated)",
        }
        for path, exposure in (
            ("/root/internal_hosts.txt", "network_path"),
            ("/root/.bash_history", "shell_history"),
            ("/root/shared/readme.txt", "file_share"),
            ("/etc/security-status.txt", "degraded_defences"),
            ("/etc/systemd/system/backup-agent.service", "persistence"),
        ):
            fake_files[path] += self._breadcrumb(exposure)
        if target == "/etc/shadow":
            if "credentials" in self.exposures:
                return ("root:$6$demo$synthetic-hash-not-usable:20000:0:99999:7:::\n"
                        "backup:$6$demo$synthetic-hash-not-usable:20000:0:99999:7:::"
                        + self._breadcrumb("credentials"))
            return "cat: /etc/shadow: Permission denied"
        if target == "/root/shared" or target.startswith("/root/shared/"):
            if "file_share" not in self.exposures:
                return f"cat: {target}: No such file or directory"
        if target == "/etc/security-status.txt" and "degraded_defences" not in self.exposures:
            return f"cat: {target}: No such file or directory"
        if target not in fake_files:
            return f"cat: {target}: No such file or directory"
        return fake_files[target]


@dataclass
class LiveTurn:
    """One observation-to-response result suitable for terminal display or JSONL logging."""

    session_id: str
    index: int
    command: str
    response: str
    action: str
    mode: str
    verdict: str
    confidence: float
    candidate_count: int
    top_candidates: list[dict]
    uncertainty: float
    survivors: int
    latency_ms: float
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
    slm_used: bool = False
    closed: bool = False

    def as_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "index": self.index,
            "command": self.command,
            "response": self.response,
            "action": self.action,
            "mode": self.mode,
            "verdict": self.verdict,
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
            "slm_used": self.slm_used,
            "closed": self.closed,
        }


class LiveSessionEngine:
    """Feed line-oriented commands through the granular + semantic response pipeline."""

    def __init__(self, ref: ReferenceIndex, planner: PolicyPlanner,
                 kg: KnowledgeGraphView | None = None, *, session_id: str | None = None,
                 host: VirtualHost | None = None, semantic: SemanticArm | None = None,
                 alpha: float = DEFAULT_ALPHA, slm=None,
                 slm_weight: float = SLM_WEIGHT) -> None:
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
        self.observations: list[Observation] = []
        self.state = SessionState()
        self.closed = False
        # The session belief is a RECENCY-WEIGHTED posterior, not an unweighted sum.
        # Intent is a SESSION property, not a per-command lookup. See temporal.py.
        self.intent = TemporalIntent()

    @classmethod
    def from_artifacts(cls, processed_dir: Path, *, session_id: str | None = None,
                       semantic: bool = True, alpha: float = DEFAULT_ALPHA,
                       slm=None) -> "LiveSessionEngine":
        """Load the training-only pipeline artifacts; no DB or model server is started.

        ``semantic=False`` keeps the engine hermetic, which the unit tests use so the
        suite never depends on Ollama being up. ``slm`` is an already-constructed
        ``Reasoner``; when omitted the path is granular + semantic + KG only.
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
        return cls(ref, PolicyPlanner(profiles, kg), kg, session_id=session_id,
                   semantic=arm, alpha=alpha, slm=slm)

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

    def _fuse(self, verdict, command: str) -> tuple:
        """Fuse the semantic arm into BOTH granular aggregations. Returns (verdict, used).

        Task 4.7 measured the two aggregations as serving different jobs: the max-product
        *possibility* ranks better (AURC 0.737 vs 0.804 for the consensus) while the
        similarity-weighted *consensus* is a far better calibrated confidence
        (ECE 0.022 vs 0.632). So both are fused and both are carried forward — the
        possibility drives the ranking and the planner, the consensus is what gets reported
        as the confidence.
        """
        if self.semantic is None or not self.semantic.healthy:
            return verdict, False
        raw = self.semantic.scores(command)
        if not raw:
            return verdict, False
        sem = normalized(raw)
        fused = self._blend(verdict.memberships, sem)
        if not fused:
            return verdict, False
        fused_consensus = self._blend(verdict.consensus, sem)
        return verdict_from_memberships(
            fused,
            command=verdict.command,
            vector=verdict.vector,
            kg=self.kg,
            matched_granules=verdict.matched_granules,
            consensus=fused_consensus,
        ), True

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

    # -- main loop ----------------------------------------------------------
    def process(self, command: str) -> LiveTurn:
        """Classify one bounded line and return a response from the synthetic host only."""
        if self.closed:
            raise RuntimeError("session is closed")
        if not isinstance(command, str):
            raise TypeError("command must be a string")
        if len(command) > MAX_COMMAND_LENGTH:
            raise ValueError(f"command exceeds {MAX_COMMAND_LENGTH} characters")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in command):
            raise ValueError("commands must not contain control characters")
        normalized_command = command.strip()
        if not normalized_command:
            raise ValueError("command must not be empty")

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
        observed, semantic_used = self._fuse(observed, normalized_command)
        observed, slm_used = self._apply_slm(observed, normalized_command)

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

        # 5. deception for this turn, coherent with the observed behaviour or inferred goal
        observed_family = row.get("binary_family")
        response = self.host.render(normalized_command, action=policy.action.key,
                                    family=observed_family, tactic=intent)
        deception_applied = self.host.is_coherent(policy.action.key, observed_family, intent)

        closed = normalized_command.split(maxsplit=1)[0].lower() in {"exit", "logout"}
        self.closed = closed or policy.action.key == "terminate"
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        # The operator needs the PER-OBSERVATION classification ("what is this command?")
        # reported separately from the SESSION convergence (`survivors`, and the planner's
        # `mode`). Reporting the accumulated belief as the verdict made a converging
        # session look certain while the command in front of the operator was not.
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
            verdict=observed.verdict,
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
            slm_used=slm_used,
            closed=self.closed,
        )
