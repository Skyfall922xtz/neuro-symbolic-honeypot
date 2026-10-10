"""Phase 4 / Task 4.13 — deception metrics, as the 2026 literature defines them.

Scope Task 4.4 named seven metrics and all seven are implemented (`closed_loop.json` carries
dwell turns, intelligence yield, TTPs per session, uncertainty reduction, contradiction rate,
latency and overhead). What it did not name is the set the 2026 evaluation literature added,
and those are the ones that decide whether the numbers in Task 4.4 mean anything:

* **Behavioural diversity** — entropy over the TTPs observed, not just a count. Nunez
  Migliorisi, IJNSA 18(1), 2026, defines behavioural diversity as entropy over command
  categories, TTPs and malware families; a honeypot that names the same three techniques in
  every session has low diversity however many sessions it logs.
* **Interaction depth** — distinct attacker actions per session (IJNSA), which is a different
  quantity from dwell time: a session can last long and do very little.
* **Deception persistence** — the fraction of sessions in which the attacker escalates to
  higher-impact actions (IJNSA). This is the metric that distinguishes a decoy that holds an
  attacker's attention from one that merely absorbs probes.
* **Wall-clock dwell** — IJNSA measures dwell in seconds. Task 4.4 measures it in turns
  against a scripted attacker. Both are reported here so the number is comparable.
* **Cost asymmetry** — Honeyval (Vero et al., arXiv:2605.29963, 2026) reports the defender's
  running cost against the attacker's, because a honeypot that costs more than the attack is
  a net loss. The defender side is measurable here; the attacker side is a Project 3 input.

Design
------
Everything operates on a list of :class:`SessionRecord`, with a builder from the
`closed_loop.json` detail records and one from live `LiveTurn` logs. That keeps the metrics
transport-agnostic for the same reason `detectability.py` is: the comparison must be
like-for-like across the static, adaptive and (later) LLM-backed surfaces.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter
from dataclasses import dataclass, field

# Actions that reveal a sensitive surface. Reaching one of these is what IJNSA means by
# escalation to a "higher-impact action" — credential access, persistence and a lateral
# path are the three things an attacker actually wants, as opposed to inventory, a shell
# banner or a document share, which are engagement but not payoff.
HIGH_IMPACT_ACTIONS = frozenset({
    "expose_credential_store",
    "present_persistence_hook",
    "offer_network_path",
})
LOW_IMPACT_ACTIONS = frozenset({
    "expose_system_inventory",
    "expose_shell",
    "expose_file_share",
    "degrade_defences",
    "stall",
})


@dataclass
class TurnRecord:
    index: int
    command: str
    action: str
    coherent: bool = False
    suspicion: float = 0.0
    latency_ms: float | None = None

    @property
    def escalated(self) -> bool:
        return self.action in HIGH_IMPACT_ACTIONS


@dataclass
class SessionRecord:
    session_id: str
    technique_id: str | None
    turns: list[TurnRecord] = field(default_factory=list)
    completed: bool = False
    abandoned: bool = False
    techniques_named: list[str] = field(default_factory=list)
    attacker_cost: float | None = None

    @property
    def depth(self) -> int:
        """Distinct commands issued — IJNSA interaction depth."""
        return len({t.command for t in self.turns})

    @property
    def escalated(self) -> bool:
        return any(t.escalated for t in self.turns)

    @property
    def wall_clock_ms(self) -> float | None:
        values = [t.latency_ms for t in self.turns if t.latency_ms is not None]
        return sum(values) if values else None


def from_closed_loop(records) -> list[SessionRecord]:
    """Build session records from closed-loop results, as objects or as their dict form.

    Accepts either because the committed artifact keeps only the aggregate `detail` block
    (which has no per-turn list), while a live run holds `ClosedLoopResult` objects with the
    full turns. Interaction depth is undefined without the turns, so anything that needs it
    must be computed from a run rather than read back from the artifact.
    """
    out = []
    for r in records:
        if isinstance(r, dict):
            get = r.get
        else:
            get = lambda k, d=None: getattr(r, k, d)  # noqa: E731 - tiny local adapter
        turns = []
        for i, t in enumerate(get("turns") or []):
            tg = t.get if isinstance(t, dict) else (lambda k, d=None: getattr(t, k, d))
            turns.append(TurnRecord(
                index=tg("index", i) or i,
                command=tg("command", "") or "",
                action=tg("action", "") or "",
                coherent=bool(tg("coherent")),
                suspicion=float(tg("suspicion", 0.0) or 0.0),
                latency_ms=tg("latency_ms"),
            ))
        out.append(SessionRecord(
            session_id=get("session_id", "?") or "?",
            technique_id=get("technique_id"),
            turns=turns,
            completed=bool(get("completed")),
            abandoned=bool(get("abandoned")),
            techniques_named=list(get("techniques_named") or []),
        ))
    return out


# Kept as the name the study uses when reading the committed artifact.
from_closed_loop_detail = from_closed_loop


def from_live_turns(turns) -> list[SessionRecord]:
    """Build session records from a flat list of `LiveTurn`s, grouped by session."""
    grouped: dict[str, list] = {}
    for t in turns:
        grouped.setdefault(t.session_id, []).append(t)
    out = []
    for sid, rows in grouped.items():
        out.append(SessionRecord(
            session_id=sid,
            technique_id=None,
            turns=[TurnRecord(index=t.index, command=t.command, action=t.action,
                              latency_ms=t.latency_ms) for t in rows],
            completed=not rows[-1].closed,
            abandoned=rows[-1].closed,
            techniques_named=[t.ttp for t in rows if t.ttp],
        ))
    return out


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def ttp_entropy(sessions: list[SessionRecord]) -> float:
    """Shannon entropy, in bits, of the distribution over TTPs the honeypot named.

    Zero means every session produced the same technique — high yield, no diversity. The
    maximum is log2(number of distinct techniques), so the normalised form is also returned
    by :func:`summarize` to make deployments of different sizes comparable.
    """
    counts = Counter(t for s in sessions for t in s.techniques_named)
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def normalized_ttp_entropy(sessions: list[SessionRecord]) -> float:
    counts = Counter(t for s in sessions for t in s.techniques_named)
    if len(counts) <= 1:
        return 0.0
    return ttp_entropy(sessions) / math.log2(len(counts))


def intelligence_yield(sessions: list[SessionRecord]) -> float:
    """Mean distinct TTPs named per session."""
    if not sessions:
        return 0.0
    return statistics.fmean(len(set(s.techniques_named)) for s in sessions)


def interaction_depth(sessions: list[SessionRecord]) -> float:
    """Mean distinct commands per session (IJNSA interaction depth)."""
    if not sessions:
        return 0.0
    return statistics.fmean(s.depth for s in sessions)


def deception_persistence(sessions: list[SessionRecord]) -> float:
    """Fraction of sessions in which the attacker escalated to a higher-impact action."""
    if not sessions:
        return 0.0
    return sum(1 for s in sessions if s.escalated) / len(sessions)


def dwell_turns(sessions: list[SessionRecord]) -> dict:
    values = [len(s.turns) for s in sessions if s.turns]
    if not values:
        return {"mean": 0.0, "median": 0.0, "n": 0}
    return {"mean": round(statistics.fmean(values), 4),
            "median": round(statistics.median(values), 4), "n": len(values)}


def dwell_wall_clock_ms(sessions: list[SessionRecord]) -> dict:
    """Wall-clock dwell, in the IJNSA sense. Empty when no timings were captured."""
    values = [s.wall_clock_ms for s in sessions if s.wall_clock_ms is not None]
    if not values:
        return {"mean_ms": None, "n": 0}
    return {"mean_ms": round(statistics.fmean(values), 3), "n": len(values)}


def cost_asymmetry(sessions: list[SessionRecord],
                   attacker_cost_per_command: float | None = None) -> dict:
    """Defender running cost against the attacker's (Honeyval's ratio).

    The defender side is measured: total per-turn latency across the session, which is the
    real CPU cost of classifying and rendering each reply. The attacker side needs a cost
    model that only exists once an LLM attacker does (Project 3), so when it is absent the
    ratio is reported as ``None`` rather than assumed — a fabricated asymmetry would be
    worse than a missing one.
    """
    latencies = [t.latency_ms for s in sessions for t in s.turns if t.latency_ms is not None]
    commands = sum(len(s.turns) for s in sessions)
    defender_total = sum(latencies) if latencies else None
    out = {
        "sessions": len(sessions),
        "commands": commands,
        "defender_total_ms": round(defender_total, 3) if defender_total is not None else None,
        "defender_per_command_ms": (
            round(defender_total / len(latencies), 4) if latencies else None
        ),
        "attacker_cost_model": "absent",
        "attacker_total": None,
        "advantage_ratio": None,
    }
    if attacker_cost_per_command is not None and defender_total is not None and commands:
        attacker_total = attacker_cost_per_command * commands
        out["attacker_cost_model"] = "per-command constant"
        out["attacker_total"] = round(attacker_total, 4)
        out["advantage_ratio"] = (
            round(attacker_total / defender_total, 4) if defender_total > 0 else None
        )
    return out


def summarize(sessions: list[SessionRecord], *, name: str = "sessions",
              attacker_cost_per_command: float | None = None) -> dict:
    """Every metric in one dict, ready for JSON."""
    return {
        "name": name,
        "sessions": len(sessions),
        "ttp_entropy_bits": round(ttp_entropy(sessions), 4),
        "ttp_entropy_normalized": round(normalized_ttp_entropy(sessions), 4),
        "distinct_ttps_named": len({t for s in sessions for t in s.techniques_named}),
        "intelligence_yield_ttps_per_session": round(intelligence_yield(sessions), 4),
        "interaction_depth_commands_per_session": round(interaction_depth(sessions), 4),
        "deception_persistence": round(deception_persistence(sessions), 4),
        "dwell_turns": dwell_turns(sessions),
        "dwell_wall_clock": dwell_wall_clock_ms(sessions),
        "cost_asymmetry": cost_asymmetry(sessions, attacker_cost_per_command),
        "completion_rate": (
            round(sum(1 for s in sessions if s.completed) / len(sessions), 4)
            if sessions else 0.0
        ),
        "abandon_rate": (
            round(sum(1 for s in sessions if s.abandoned) / len(sessions), 4)
            if sessions else 0.0
        ),
    }
