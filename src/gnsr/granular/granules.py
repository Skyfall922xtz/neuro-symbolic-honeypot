"""Phase 2 / Task 2.2 — behavioural granules.

A **granule** is an equivalence class under IND(B): the set of behaviour records
that are indistinguishable given the attribute subset B. It is the unit the
Rough/Fuzzy layer reasons over.

Task 2.1 produced a coarsened decision table. Here we:
  1. Build granules over any attribute subset B.
  2. Characterise each granule: size, decision profile, purity, certainty.
  3. Build a **multi-granularity** view — the same universe seen through coarser
     and finer attribute subsets — which is the "granular" part of granular computing.
  4. Link each granule's candidate techniques to MITRE ATT&CK **tactics** via the
     knowledge graph (Task 1.1 edges), measuring **tactic coherence**: does a granule
     point at one attacker goal, or several? This is the neuro-symbolic bridge.

A granule with purity 1.0 is *certain* evidence; a mixed granule is exactly the
ambiguity this project exists to represent rather than paper over.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field


@dataclass
class Granule:
    """An equivalence class under IND(attrs)."""

    attrs: tuple[str, ...]
    members: list[int]
    decision_profile: dict[str, int] = field(default_factory=dict)

    @property
    def size(self) -> int:
        return len(self.members)

    @property
    def purity(self) -> float:
        """Share of members belonging to the dominant decision value."""
        if not self.members:
            return 0.0
        return max(self.decision_profile.values()) / self.size

    @property
    def is_certain(self) -> bool:
        """True iff every member shares one decision value (lower approximation)."""
        return len(self.decision_profile) == 1

    @property
    def dominant(self) -> str:
        """Most frequent decision value; ties broken by smallest key for stability."""
        return min(self.decision_profile, key=lambda k: (-self.decision_profile[k], k))

    @property
    def candidates(self) -> list[str]:
        """All decision values present — the candidate TTPs for this granule."""
        return sorted(self.decision_profile)

    def describe(self, attrs_values: dict) -> str:
        return ", ".join(f"{a}={attrs_values[a]}" for a in self.attrs)


def build_granules(rows: list[dict], attrs: list[str], decision: str) -> list[Granule]:
    """Partition `rows` into granules under IND(attrs)."""
    buckets: dict[tuple, list[int]] = defaultdict(list)
    for i, row in enumerate(rows):
        buckets[tuple(row[a] for a in attrs)].append(i)

    granules = []
    for key, members in buckets.items():
        profile = Counter(rows[i][decision] for i in members)
        granules.append(
            Granule(attrs=tuple(attrs), members=members, decision_profile=dict(profile))
        )
    # deterministic order: largest first, then by member indices
    granules.sort(key=lambda g: (-g.size, g.members[0]))
    return granules


def granule_summary(granules: list[Granule]) -> dict:
    sizes = [g.size for g in granules]
    purities = [g.purity for g in granules]
    certain = [g for g in granules if g.is_certain]
    return {
        "granules": len(granules),
        "records": sum(sizes),
        "certain_granules": len(certain),
        "ambiguous_granules": len(granules) - len(certain),
        "records_in_certain": sum(g.size for g in certain),
        "records_in_ambiguous": sum(sizes) - sum(g.size for g in certain),
        "mean_size": sum(sizes) / len(sizes) if sizes else 0.0,
        "median_size": sorted(sizes)[len(sizes) // 2] if sizes else 0,
        "min_size": min(sizes) if sizes else 0,
        "max_size": max(sizes) if sizes else 0,
        "mean_purity": sum(purities) / len(purities) if purities else 0.0,
        "singleton_granules": sum(1 for s in sizes if s == 1),
    }


def multi_granularity(rows: list[dict], decision: str, levels: dict[str, list[str]]) -> dict:
    """Build granules at several named attribute subsets (coarse -> fine)."""
    return {name: build_granules(rows, attrs, decision) for name, attrs in levels.items()}


def tactic_coherence(granules: list[Granule], technique_tactics: dict[str, set[str]]) -> dict:
    """Measure whether a granule's candidate techniques point at one tactic or many.

    This is the neuro-symbolic link: the symbolic layer (ATT&CK technique -> tactic
    edges from Task 1.1) tells us whether an ambiguous granule is ambiguous within a
    single attacker goal (e.g. two flavours of credential access) or across goals.

    IMPORTANT distinction: a CERTAIN granule (one technique) can still span several
    tactics, because a single ATT&CK technique legitimately belongs to multiple tactics
    (e.g. T1055 is both stealth and privilege-escalation). That is not ambiguity. Only
    an *impure* granule spanning several tactics is genuine cross-goal ambiguity, so the
    two cases are counted separately.
    """
    counts = {
        "certain_single_tactic": 0,
        "certain_multi_tactic": 0,
        "ambiguous_single_tactic": 0,
        "ambiguous_multi_tactic": 0,
        "unresolved": 0,
    }
    tactic_hist: Counter = Counter()
    cross_goal: list[Granule] = []

    for g in granules:
        tactics: set[str] = set()
        known = False
        for tech in g.candidates:
            tset = technique_tactics.get(tech)
            if tset:
                known = True
                tactics |= tset
        if not known:
            counts["unresolved"] += 1
            continue

        for t in tactics:
            tactic_hist[t] += 1

        if g.is_certain:
            counts["certain_single_tactic" if len(tactics) == 1 else "certain_multi_tactic"] += 1
        else:
            if len(tactics) == 1:
                counts["ambiguous_single_tactic"] += 1
            else:
                counts["ambiguous_multi_tactic"] += 1
                cross_goal.append(g)

    counts["tactic_histogram"] = dict(tactic_hist.most_common())
    counts["cross_goal_ambiguous"] = cross_goal
    return counts


def load_technique_tactics(edges: dict, tactic_names: dict[str, str]) -> dict[str, set[str]]:
    """Build technique_id -> {tactic shortname} from Task 1.1 edge artifacts."""
    out: dict[str, set[str]] = defaultdict(set)
    for e in edges.get("technique_tactic", []):
        out[e["technique_id"]].add(e["tactic_shortname"])
    return dict(out)
