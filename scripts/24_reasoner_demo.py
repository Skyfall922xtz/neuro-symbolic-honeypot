"""Task 3.2 CLI — Reasoner demo.

Runs the STUB reasoner over candidates obtained from the Phase 2 granular layer, and
reports whether a llama-server happens to be listening. It NEVER starts the server.

Usage:
    python scripts/24_reasoner_demo.py ["sudo -l"]
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.granular.granules import build_granules  # noqa: E402
from gnsr.reasoning.log_parser import Observation, condition_vector  # noqa: E402
from gnsr.reasoning.reasoner import LlamaServerReasoner, StubReasoner  # noqa: E402

TABLE = PROCESSED_DIR / "behavior_table.csv"
ENTITIES = PROCESSED_DIR / "attack_entities.json"
REPORT = REPORTS_DIR / "task_3_2_report.md"
DECISION = "technique_id"


def _names() -> dict:
    if not ENTITIES.exists():
        return {}
    ents = json.loads(ENTITIES.read_text(encoding="utf-8"))
    return {t["attack_id"]: t["name"] for t in ents["techniques"]}


def _granule_lookup() -> dict:
    """Map a condition vector to the candidates of the matching granule."""
    if not TABLE.exists():
        return {}
    with TABLE.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    lookup: dict[tuple, list[str]] = {}
    for g in build_granules(rows, CONDITION_ATTRS, DECISION):
        for i in g.members:
            lookup[condition_vector(rows[i])] = g.candidates
    return lookup


def main() -> int:
    command = sys.argv[1] if len(sys.argv) > 1 else "sudo -l"
    names = _names()
    lookup = _granule_lookup()

    obs = Observation(session_id="demo", index=0, command=command)
    attrs = obs.attributes()
    candidates = lookup.get(condition_vector(attrs), [])

    print(f"[demo] command : {command}")
    print(f"[demo] granule : {', '.join(f'{a}={attrs[a]}' for a in CONDITION_ATTRS)}")
    print(f"[demo] candidates from the granular layer: {len(candidates)}")
    for c in candidates[:8]:
        print(f"         {c}  {names.get(c, '')}")
    if len(candidates) > 8:
        print(f"         ... {len(candidates) - 8} more")

    # --- stub ---
    stub = StubReasoner()
    proposals = stub.propose(command, candidates, {"technique_names": names})
    print(f"\n[demo] StubReasoner (top 5):")
    for p in proposals[:5]:
        print(f"         {p.technique_id:<12} conf={p.confidence:<6} {p.name or ''}")

    # --- llama-server availability (connect-only, never launches) ---
    llm = LlamaServerReasoner()
    up = llm.is_available()
    print(f"\n[demo] llama-server at {llm.base_url}: {'LISTENING' if up else 'not running'}")
    if up:
        print("         (call scripts/slm/start_bonsai.sh separately to serve requests)")
    else:
        print("         stub is in use; start the server manually when you want the SLM")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        _render(command, attrs, candidates, proposals, names, llm, up), encoding="utf-8"
    )
    print(f"[demo] wrote: {REPORT}")
    return 0


def _render(command, attrs, candidates, proposals, names, llm, up) -> str:
    cand_rows = "\n".join(f"| {c} | {names.get(c, '')} |" for c in candidates[:20]) or "| — | — |"
    prop_rows = "\n".join(
        f"| {p.technique_id} | {p.confidence} | {p.name or ''} | {p.source} |"
        for p in proposals[:10]
    ) or "| — | — | — | — |"
    attr_rows = "\n".join(f"| `{a}` | `{attrs[a]}` |" for a in CONDITION_ATTRS)

    return f"""# Task 3.2 — SLM Reasoner (interface, stub, llama-server client)

Generated: {datetime.now(timezone.utc).isoformat()}
Demo command: `{command}`

## Division of labour

From the project scope: the **granular layer** supplies uncertainty (candidate TTPs with
membership degrees), the **knowledge graph** supplies symbolic constraints, and the **SLM**
interprets the observation and ranks the candidates. This task builds the SLM slot.

## Interface

`Reasoner` (abstract) with two implementations:

| implementation | model needed | purpose |
|---|---|---|
| `StubReasoner` | no | deterministic ranking from granular membership degrees; lets the whole pipeline and the Phase 4 ablation run without the SLM |
| `LlamaServerReasoner` | yes | OpenAI-compatible client for a **running** llama-server |

**The client never launches the server.** `is_available()` performs a read-only probe of
`/health` or `/v1/models`, and `get_reasoner("auto")` falls back to the stub when nothing is
listening. Server status during this run: **{'LISTENING' if up else 'not running'}** at
`{llm.base_url}`.

## Model configuration honoured

| setting | value | why |
|---|---|---|
| endpoint | `{llm.base_url}` | `scripts/slm/start_bonsai.sh` |
| model | Ternary-Bonsai-2-27B-PTQ1_0 | user-supplied GGUF |
| `max_tokens` | {llm.max_tokens} | the model reasons before answering and reasoning counts against the output budget — a small budget yields EMPTY replies |
| `reasoning_effort` | `{llm.reasoning_effort}` | keeps thinking short |

## Observation → condition attributes (live, no label)

| attribute | value |
|---|---|
{attr_rows}

## Candidates from the granular layer ({len(candidates)})

| technique | name |
|---|---|
{cand_rows}

## StubReasoner ranking

| technique | confidence | name | source |
|---|---|---|---|
{prop_rows}

## Robustness guarantees enforced in code

- **Invented technique ids are rejected.** The model may only rank ids supplied to it; a
  hallucinated `T9999` is dropped.
- **Omitted candidates are appended, never dropped.** Every candidate comes back with a
  confidence, so the symbolic layer always sees the full set.
- **Confidence is clamped** to [0, 1].
- **Unparseable replies degrade gracefully** — the candidate list is returned with zero
  confidence rather than raising.
- **Fraction memberships are parsed** (`"3/4"` → 0.75), because the granular layer carries
  exact `Fraction`s that are serialised as strings.

## Note for Task 3.3

Exact indiscernibility lookup is brittle: a live command whose attribute vector was never
seen in the Atomic Red Team corpus matches no granule and yields zero candidates. Task 3.3
must use **nearest-granule / fuzzy matching** rather than exact vector equality.
"""


if __name__ == "__main__":
    raise SystemExit(main())
