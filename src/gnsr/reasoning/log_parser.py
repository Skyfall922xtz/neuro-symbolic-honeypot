"""Phase 3 / Task 3.1 — honeypot log parser.

Turns raw honeypot session logs into **observations**, and each observation into the
same 9 coarsened condition attributes the Phase 2 decision table uses. That reuse is
the point: the granular layer must see live traffic in exactly the representation it
was trained/analysed on, or the granules are meaningless.

Supported input: JSONL, one session per line::

    {"session_id": "s1", "src_ip": "10.0.0.9", "events": [
        {"ts": "2026-10-09T01:00:00Z", "command": "whoami", "user": "root", "cwd": "/root"},
        {"ts": "...", "command": "cat /etc/passwd", "user": "root", "cwd": "/root"}
    ]}

We deliberately do NOT parse Cowrie's native log format here — that is a thin adapter
away, and keeping the core format explicit makes the parser testable without a honeypot.
`session_from_technique` builds synthetic sessions from the Atomic Red Team dataset so
the whole pipeline can run before any honeypot exists.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..dataset.behavior_dataset import discretize
from ..granular.behavior_table import CONDITION_ATTRS, to_decision_row


@dataclass
class Observation:
    """A single observed command in a session."""

    session_id: str
    index: int
    command: str
    timestamp: str | None = None
    user: str | None = None
    cwd: str | None = None
    platform: str = "linux"
    executor: str = "sh"
    elevation_required: bool = False

    def attributes(self) -> dict:
        """The 9 coarsened condition attributes for this observation."""
        record = {
            "command": self.command,
            "platforms": [self.platform] if self.platform else [],
            "executor": self.executor,
            "elevation_required": self.elevation_required,
        }
        return to_decision_row(discretize(record))


@dataclass
class Session:
    session_id: str
    src_ip: str | None = None
    observations: list[Observation] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.observations)


def parse_session_obj(obj: dict) -> Session:
    """Build a Session from one decoded JSONL object."""
    sid = obj.get("session_id") or obj.get("id") or "unknown"
    session = Session(session_id=sid, src_ip=obj.get("src_ip"))
    for i, ev in enumerate(obj.get("events") or []):
        command = ev.get("command") or ""
        if not isinstance(command, str) or not command.strip():
            continue
        session.observations.append(
            Observation(
                session_id=sid,
                index=i,
                command=command.strip(),
                timestamp=ev.get("ts"),
                user=ev.get("user"),
                cwd=ev.get("cwd"),
                platform=ev.get("platform", obj.get("platform", "linux")),
                executor=ev.get("executor", obj.get("executor", "sh")),
                elevation_required=bool(ev.get("elevation_required", obj.get("elevation_required", False))),
            )
        )
    return session


def parse_jsonl(path: Path) -> list[Session]:
    """Parse a JSONL session file (one session per line)."""
    sessions = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            sessions.append(parse_session_obj(json.loads(line)))
    return sessions


def _is_true(value) -> bool:
    """Attributes are normalised to the CSV string form ("True"/"False").

    A non-empty string like "False" is truthy in Python, so `any(...)` over raw
    attribute values would report True for everything. Parse explicitly.
    """
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes")


def session_features(session: Session) -> dict:
    """Per-session summary the reasoning layer can use as context."""
    attrs = [o.attributes() for o in session.observations]
    families = [a["binary_family"] for a in attrs]
    return {
        "session_id": session.session_id,
        "n_commands": len(session.observations),
        "distinct_families": sorted(set(families)),
        "family_counts": {f: families.count(f) for f in sorted(set(families))},
        "any_elevation": any(_is_true(a["elevation_required"]) for a in attrs),
        "any_network": any(_is_true(a["has_network"]) for a in attrs),
        "any_path": any(_is_true(a["has_path"]) for a in attrs),
        "first_commands": [o.command for o in session.observations[:3]],
    }


def session_from_technique(rows: list[dict], technique_id: str, limit: int = 8) -> Session:
    """Build a synthetic session from the Atomic Red Team dataset for a technique.

    Lets the whole Phase 3 pipeline run before any honeypot exists, and gives the
    evaluation harness a deterministic, replayable "attacker".
    """
    picked = [r for r in rows if r["technique_id"] == technique_id][:limit]
    session = Session(session_id=f"synth-{technique_id}", src_ip="127.0.0.1")
    for i, r in enumerate(picked):
        session.observations.append(
            Observation(
                session_id=session.session_id,
                index=i,
                command=r["command"],
                platform=r.get("platform", "linux"),
                executor=r.get("executor", "sh"),
                elevation_required=str(r.get("elevation_required", "False")).lower() == "true",
            )
        )
    return session


def observations_to_rows(session: Session) -> list[dict]:
    """Observation rows (attributes + provenance), ready for granule lookup."""
    out = []
    for o in session.observations:
        row = o.attributes()
        row["session_id"] = session.session_id
        row["index"] = o.index
        row["command"] = o.command
        out.append(row)
    return out


def condition_vector(row: dict) -> tuple:
    """The tuple used as the indiscernibility key, in canonical attribute order."""
    return tuple(row[a] for a in CONDITION_ATTRS)
