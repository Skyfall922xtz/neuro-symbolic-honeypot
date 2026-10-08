"""Task 3.4 demo — adaptive response generation.

For every command in a session: classify (Task 3.3) -> plan a deception response (Task 3.4).
Shows the explore/exploit split, the expected information gain driving each choice, and the
defender-facing intelligence product.

Usage:  python scripts/29_response_demo.py [session.jsonl]
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, PROJECT_ROOT, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS, to_decision_row  # noqa: E402
from gnsr.honeypot.response import (  # noqa: E402
    ACTIONS,
    FamilyProfiles,
    PolicyPlanner,
)
from gnsr.reasoning.granular_engine import (  # noqa: E402
    KnowledgeGraphView,
    ReferenceIndex,
    classify,
    classify_observation,
)
from gnsr.reasoning.log_parser import parse_jsonl, session_features  # noqa: E402

TABLE = PROCESSED_DIR / "behavior_table.csv"
DATASET = PROCESSED_DIR / "behavior_dataset.csv"
DEFAULT_SESSION = PROJECT_ROOT / "tests" / "fixtures" / "sample_session.jsonl"
REPORT = REPORTS_DIR / "task_3_4_report.md"

# a conventional honeypot serves one fixed surface, regardless of the attacker
STATIC_ACTION = "expose_shell"


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    session_path = Path(args[0]) if args else DEFAULT_SESSION

    table = _rows(TABLE)
    dataset = _rows(DATASET)
    train = [r for r in table if r.get("split") == "train"]
    train_ds = [r for r in dataset if r.get("split") == "train"]

    ref = ReferenceIndex.build(train, CONDITION_ATTRS, "technique_id")
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    profiles = FamilyProfiles.build(train_ds)
    planner = PolicyPlanner(profiles, kg)

    print(f"[3.4] family profiles for {len(profiles.table)} techniques "
          f"over {len(profiles.families)} families")
    print(f"[3.4] action catalogue: {', '.join(a.key for a in ACTIONS)}")

    sessions = parse_jsonl(session_path)
    rows = []
    mode_counts = Counter()
    action_counts = Counter()
    static_matches = 0

    for s in sessions:
        feats = session_features(s)
        print(f"\n  session {s.session_id} — {len(s)} commands")
        for o in s.observations:
            v = classify_observation(o, ref, kg)
            p = planner.plan(v, feats)
            mode_counts[p.mode] += 1
            action_counts[p.action.key] += 1
            if p.action.key == STATIC_ACTION:
                static_matches += 1
            rows.append((s.session_id, o, v, p))
            print(f"    [{o.index}] {o.command[:40]:<40} {v.verdict:<9} "
                  f"mu={float(v.confidence):.3f}  {p.mode:<7} -> {p.action.key}")

    # --- a confirmed case, to exercise exploit mode -------------------------
    # the sample fixture is all-ambiguous, so find a genuinely certain vector from the
    # corpus. Skip unsubstituted Atomic Red Team placeholders so the example is readable.
    exploit_demo = None
    for r in train_ds:
        cmd = r["command"]
        if "PathToAtomicsFolder" in cmd or "#{" in cmd or len(cmd) < 4:
            continue
        vec = to_decision_row(r)
        vec["command"] = cmd
        v = classify(vec, ref, kg)
        if v.verdict == "certain" and v.support >= 3:
            exploit_demo = (cmd, v, planner.plan(v, None))
            break

    n = len(rows)
    best_static = action_counts.most_common(1)[0] if action_counts else ("", 0)
    print(f"\n[3.4] modes: explore={mode_counts['explore']} exploit={mode_counts['exploit']}")
    print(f"[3.4] actions: {dict(action_counts)}")
    print(f"[3.4] static baseline (always '{STATIC_ACTION}') matches "
          f"{static_matches}/{n} = {static_matches / n:.0%}")
    print(f"[3.4] strongest static baseline (always '{best_static[0]}', the majority action) "
          f"matches {best_static[1]}/{n} = {best_static[1] / n:.0%}")
    if exploit_demo:
        print(f"[3.4] exploit demo: {exploit_demo[0][:40]} -> {exploit_demo[2].action.key}")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        _render(profiles, planner, rows, mode_counts, action_counts,
                static_matches, best_static, exploit_demo),
        encoding="utf-8",
    )
    print(f"\n[3.4] wrote: {REPORT}")
    return 0


def _render(profiles, planner, rows, mode_counts, action_counts,
            static_matches, best_static, exploit_demo) -> str:
    n = len(rows)
    act_rows = "\n".join(
        f"| `{a.key}` | {a.description} | {a.elicits_family or '—'} | {a.engagement:.2f} |"
        for a in ACTIONS
    )
    pol_rows = "\n".join(
        f"| {sid} | {o.command[:40]} | {v.verdict} | {float(v.confidence):.3f} | "
        f"**{p.mode}** | `{p.action.key}` | {p.expected_information_gain:.3f} |"
        for sid, o, v, p in rows
    )
    act_dist = "\n".join(
        f"| `{k}` | {c} | {c / n:.0%} |" for k, c in action_counts.most_common()
    )

    exploit_block = ""
    if exploit_demo is not None:
        cmd, v, p = exploit_demo
        exploit_block = f"""### Exploit mode — a confirmed technique

`{cmd}` resolved to **{v.top[0]}** with membership {float(v.confidence):.3f}.

- mode: **{p.mode}**
- action: `{p.action.key}` — {p.action.description}
- expected information gain: **{p.expected_information_gain:.3f}** bits

{p.rationale}

This is the switch that matters: once the candidate set collapses, probing buys nothing, so
the objective moves from *learning* to *holding the attacker's attention* — and the action is
chosen to match what this technique actually does, not just to be the most engaging option.
The sample fixture contains no confirmed command, so this example is drawn from the corpus
deliberately.
"""

    return f"""# Task 3.4 — Adaptive Response Generation

Generated: {datetime.now(timezone.utc).isoformat()}
Source: `behavior_table.csv` (TRAIN) for granules and family profiles · KG: Task 1.1 artifacts

## The idea

Classification asks *what is the attacker doing*. Response generation asks *what should the
honeypot do about it* — and that is a policy question the granular layer cannot answer alone.
The planner therefore runs an explicit **explore / exploit** split:

| Situation | Objective | Why |
|---|---|---|
| Verdict `ambiguous` / `unknown` | **explore** — maximise expected information gain | uncertainty is the asset; the response should reduce it |
| Verdict `certain` | **exploit** — maximise `engagement × consistency` | probing has ~0 information gain, so lean into the confirmed technique's own behaviour to hold attention |

That split is what makes the honeypot *adaptive* rather than merely deceptive, and it uses the
granular boundary directly: the candidate distribution **is** the prior over which the
information gain is computed.

Exploit mode is deliberately **not** scored on engagement alone. Scoring it that way was tried
first and collapsed to always choosing `stall` (it had the highest engagement weight), which
would have been a degenerate policy masquerading as an adaptive one. Consistency — the
probability the confirmed technique would exhibit the behaviour the action elicits — is what
makes the choice meaningful.

## Action catalogue

| action | description | elicits family | engagement weight |
|---|---|---|---|
{act_rows}

`elicits_family` is the hook that makes information gain computable: an action is scored by how
much observing the behaviour it draws out would *separate the surviving candidates*.

## Per-command policy

| session | command | verdict | mu | mode | action | expected info gain (bits) |
|---|---|---|---|---|---|---|
{pol_rows}

**Mode split:** explore {mode_counts['explore']} · exploit {mode_counts['exploit']} (of {n}).

**Action distribution:**

| action | count | share |
|---|---|---|
{act_dist}

{exploit_block}
## Against a static baseline

A conventional honeypot serves one fixed surface regardless of the attacker. Two baselines are
reported, because the weak one is flattering and the strong one is not:

| baseline | agreement with the adaptive planner |
|---|---|
| always `{STATIC_ACTION}` | {static_matches}/{n} = **{static_matches / n:.0%}** |
| always `{best_static[0]}` (the majority action — the strongest fixed policy) | {best_static[1]}/{n} = **{best_static[1] / n:.0%}** |

The second row is the honest comparison. Reporting only the first would have looked like a
large win while actually just picking a strawman.

Even {best_static[1] / n:.0%} overstates the case for the contribution, because agreement is not
improvement. **What matters is whether the adaptive choice produces more dwell time, more TTPs
per session and more intelligence per session** — none of which this demo measures. That is the
Phase 4 ablation's job, and no claim of improvement should be made before it runs.

## The intelligence product

Every policy carries a defender-facing report alongside the deception action — the *intelligence
yield* metric from the scope:

- ranked techniques with membership,
- the ATT&CK tactics the candidates serve,
- the recommended mitigations from the knowledge graph for the confident set,
- a cross-goal flag when the evidence is uncertain across attacker goals.

So a single pass produces both a deception decision and something a defender can act on.

## Notes

- The planner is deterministic and needs no model: it is both the production path and the
  ablation baseline. `SLMPlanner` (same module) can drive the choice with the SLM, constrained
  to the action catalogue — an action key outside it is rejected exactly as an invented
  technique id is rejected during classification.
- Information gain is computed as the standard expected reduction in candidate entropy over a
  binary observation (family seen / not seen), with per-technique likelihoods from the corpus.
- `terminate` is always score 0 and is never chosen while the session remains informative.
"""


if __name__ == "__main__":
    raise SystemExit(main())
