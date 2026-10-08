"""Task 3.3 demo — granular + knowledge-graph reasoning.

Runs the full neuro-symbolic path:

  observation -> nearest granules (fuzzy possibility) -> candidate memberships
              -> ATT&CK tactics / mitigations from the KG -> Reasoner -> fusion

Two things this script is careful about:

* **Granules are built from the TRAIN split only** and evaluated on held-out TEST rows.
  Building the reference from the whole corpus and then scoring the same rows is circular:
  a record's own granule trivially "knows" its label, which inflates recall and hides the
  real behaviour.
* **The SLM is opt-in** (``--llm``). The Bonsai model runs at roughly 4 tok/s on the 8 GiB
  card, so a full 16384-token budget is ~1 hour per call; it is never invoked implicitly.

Usage:  python scripts/26_granular_reasoning_demo.py [session.jsonl] [--llm]
"""

from __future__ import annotations

import csv
import sys
import time
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, PROJECT_ROOT, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS, to_decision_row  # noqa: E402
from gnsr.reasoning.granular_engine import (  # noqa: E402
    DEFAULT_CERTAIN,
    KnowledgeGraphView,
    ReferenceIndex,
    classify_observation,
    reason_observation,
    score_granules,
    symbolic_evidence,
    verdict_from_scores,
)
from gnsr.reasoning.log_parser import (  # noqa: E402
    parse_jsonl,
    session_features,
    session_from_technique,
)
from gnsr.reasoning.reasoner import get_reasoner  # noqa: E402

TABLE = PROCESSED_DIR / "behavior_table.csv"
DATASET = PROCESSED_DIR / "behavior_dataset.csv"
DEFAULT_SESSION = PROJECT_ROOT / "tests" / "fixtures" / "sample_session.jsonl"
REPORT = REPORTS_DIR / "task_3_3_report.md"


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


FLOORS = (Fraction(1, 2), Fraction(3, 5), Fraction(7, 10), Fraction(4, 5), Fraction(9, 10))


def held_out_eval(test_rows: list[dict], ref: ReferenceIndex, kg: KnowledgeGraphView,
                  train_rows: list[dict]) -> dict:
    """Score the granular layer on the frozen TEST split (never seen when building).

    Each test row is scored against the granules ONCE, then re-thresholded, so the
    similarity sweep costs one pass rather than one pass per floor.
    """
    scored_rows = []
    for r in test_rows:
        vec = to_decision_row(r)
        scored_rows.append((r["technique_id"], score_granules(vec, ref)))

    n = len(test_rows)
    per_floor = []
    for floor in FLOORS:
        h1 = h3 = h5 = hu = hc = hx = 0
        sizes = []
        for true, scored in scored_rows:
            v = verdict_from_scores({}, scored, ref, kg, sim_floor=floor)
            ranked = [t for t, _ in v.ranked]
            h1 += true == (ranked[0] if ranked else None)
            h3 += true in ranked[:3]
            h5 += true in ranked[:5]
            hu += true in set(v.upper)
            hc += v.verdict == "certain"
            hx += v.cross_goal
            sizes.append(len(v.upper))
        per_floor.append({
            "floor": float(floor),
            "top1": h1 / n, "top3": h3 / n, "top5": h5 / n, "in_upper": hu / n,
            "certain": hc / n, "cross_goal": hx / n,
            "mean_upper": sum(sizes) / n,
            "hits": (h1, h3, h5, hu, hc, hx),
        })

    # baselines
    n_tech = len({r["technique_id"] for r in train_rows})
    counts: dict[str, int] = {}
    for r in train_rows:
        counts[r["technique_id"]] = counts.get(r["technique_id"], 0) + 1
    maj_tech = max(counts, key=lambda k: (counts[k], k))
    maj_hits = sum(1 for r in test_rows if r["technique_id"] == maj_tech)

    return {
        "n": n,
        "per_floor": per_floor,
        "n_techniques": n_tech,
        "majority_technique": maj_tech,
        "majority_top1": maj_hits / n,
        "random_top1": 1 / n_tech,
        "random_top3": 3 / n_tech,
        "random_top5": 5 / n_tech,
    }


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    prefer_llm = "--llm" in sys.argv
    session_path = Path(args[0]) if args else DEFAULT_SESSION

    table = _rows(TABLE)
    dataset = _rows(DATASET)
    train_rows = [r for r in table if r.get("split") == "train"]
    test_dataset = [r for r in dataset if r.get("split") == "test"]

    # reference is built from TRAIN only — evaluating on it would be circular
    ref = ReferenceIndex.build(train_rows, CONDITION_ATTRS, "technique_id")
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    reasoner = get_reasoner("llm" if prefer_llm else "stub")

    print(f"[3.3] reference: {len(ref.granules)} granules over {len(train_rows)} TRAIN records")
    print(f"[3.3] attribute weights: "
          f"{', '.join(f'{a}={float(w):.4f}' for a, w in sorted(ref.weights.items(), key=lambda kv: -kv[1]))}")
    print(f"[3.3] reasoner: {reasoner.name}")

    # --- held-out evaluation ------------------------------------------------
    ev = held_out_eval(test_dataset, ref, kg, train_rows)
    print(f"\n[3.3] HELD-OUT (test n={ev['n']}, {ev['n_techniques']} techniques in train)")
    print(f"[3.3]   baselines: random top1={ev['random_top1']:.2%}  "
          f"majority-class top1={ev['majority_top1']:.2%} ({ev['majority_technique']})")
    print(f"[3.3]   {'floor':>6} {'top1':>7} {'top3':>7} {'top5':>7} {'in-upper':>9} "
          f"{'certain':>8} {'|upper|':>8}")
    for f in ev["per_floor"]:
        print(f"[3.3]   {f['floor']:>6.2f} {f['top1']:>7.1%} {f['top3']:>7.1%} "
              f"{f['top5']:>7.1%} {f['in_upper']:>9.1%} {f['certain']:>8.1%} "
              f"{f['mean_upper']:>8.1f}")

    # --- illustrative sample session ---------------------------------------
    sessions = parse_jsonl(session_path)
    print(f"\n[3.3] parsed {len(sessions)} session(s) from {session_path.name}")
    verdicts = []
    llm_used = False
    for s in sessions:
        feats = session_features(s)
        print(f"\n  session {s.session_id} — {len(s)} commands")
        for o in s.observations:
            v = classify_observation(o, ref, kg)
            ev_sym = symbolic_evidence(v, kg)
            top = v.top
            print(f"    [{o.index}] {o.command[:44]:<44} {v.verdict:<9} "
                  f"mu={float(v.confidence):.3f} sup={v.support:<4} top={top[0] if top else '-'}")
            verdicts.append((s.session_id, o, v, ev_sym))
        if s.observations and not llm_used:
            o = s.observations[0]
            t0 = time.perf_counter()
            fv = reason_observation(o, ref, kg, reasoner, session_features=feats)
            dt = time.perf_counter() - t0
            llm_used = True
            print(f"    fused[{reasoner.name}] {o.command[:36]}: "
                  f"{[(r['technique_id'], round(r['score'], 3)) for r in fv.fused[:3]]} ({dt:.2f}s)")

    # --- synthetic session showcase (from TEST rows) ------------------------
    synth_lines = []
    for tid in ("T1059.001", "T1003.001", "T1082"):
        synth = session_from_technique(test_dataset, tid, limit=6)
        if not synth.observations:
            continue
        hits = sum(
            1 for o in synth.observations
            if tid in [t for t, _ in classify_observation(o, ref, kg).ranked[:3]]
        )
        synth_lines.append((tid, len(synth.observations), hits))
        print(f"[3.3] synthetic {tid}: {hits}/{len(synth.observations)} top-3 hits")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(_render(ref, kg, reasoner, ev, verdicts, synth_lines), encoding="utf-8")
    print(f"\n[3.3] wrote: {REPORT}")
    return 0


def _render(ref, kg, reasoner, ev, verdicts, synth_lines) -> str:
    n_certain = sum(1 for _, _, v, _ in verdicts if v.verdict == "certain")
    n_amb = sum(1 for _, _, v, _ in verdicts if v.verdict == "ambiguous")
    n_unk = sum(1 for _, _, v, _ in verdicts if v.verdict == "unknown")
    n_cross = sum(1 for _, _, v, _ in verdicts if v.cross_goal)

    w_rows = "\n".join(
        f"| `{a}` | {float(w):.4f} |" for a, w in sorted(ref.weights.items(), key=lambda kv: -kv[1])
    )

    floor_rows = "\n".join(
        f"| {f['floor']:.2f} | {f['top1']:.1%} | {f['top3']:.1%} | {f['top5']:.1%} | "
        f"**{f['in_upper']:.1%}** | {f['certain']:.1%} | {f['mean_upper']:.1f} |"
        for f in ev["per_floor"]
    )
    default_row = next(
        (f for f in ev["per_floor"] if abs(f["floor"] - 0.5) < 1e-9), ev["per_floor"][0]
    )

    obs_rows = "\n".join(
        f"| {sid} | {o.command[:44]} | {v.verdict} | {float(v.confidence):.3f} | {v.support} | "
        f"{v.top[0] if v.top else '—'} | {len(v.upper)} | {', '.join(v.upper[:4])} |"
        for sid, o, v, _ in verdicts
    )

    synth_md = "\n".join(f"| {t} | {n} | {h} | {h / n:.0%} |" for t, n, h in synth_lines)

    ex = next((v for _, _, v, _ in verdicts if v.verdict != "unknown"), None)
    ex_block = ""
    if ex is not None:
        g_rows = "\n".join(
            f"| {m['granule']} | {m['similarity']:.3f} | {m['size']} | {m['purity']} | "
            f"{', '.join(f'{k}={val}' for k, val in list(m['key'].items())[:4])} |"
            for m in ex.matched_granules[:6]
        )
        ex_block = f"""### Worked example — `{ex.command}`

| granule | similarity | size | purity | key (first 4 attrs) |
|---|---|---|---|---|
{g_rows}

Memberships (top): {', '.join(f'{t}={float(mu):.3f}' for t, mu in ex.ranked[:5])}

Verdict **{ex.verdict}** · support {ex.support} · upper {len(ex.upper)} · lower {len(ex.lower)}
"""

    return f"""# Task 3.3 — Granular + Knowledge-Graph Reasoning

Generated: {datetime.now(timezone.utc).isoformat()}
Reference: `behavior_table.csv` **TRAIN split only** ({len(ref.rows):,} records,
{len(ref.granules):,} granules) · KG: Task 1.1 artifacts · Reasoner: **{reasoner.name}**

## Why nearest-granule, not exact lookup

Phase 2 granules are equivalence classes under **exact** attribute equality. A live command
whose 9-attribute vector never occurs in the corpus matches **no** granule and yields **zero
candidates** — the pipeline goes silent exactly when an unseen attacker shows up. The fix is
the fuzzy generalisation of indiscernibility: **weighted attribute agreement**

    sim(x, g) = sum(w_a for a where x[a] == key(g)[a]) / sum(w_a)

with weights from the Task 2.4 drop-one significance, so similarity follows the attributes the
data says discriminate. Membership is the fuzzy-rough **possibility** (max-product composition):

    mu(t) = max over g of [ sim(x, g) * (n_t(g) / |g|) ]

## Held-out evaluation (frozen TEST split, n = {ev['n']})

Granules are built from TRAIN only. Scoring the corpus that built them would be circular — a
record's own granule trivially contains its label, which is exactly the memorisation failure
mode Task 2.1 identified.

**Baselines:** random over the {ev['n_techniques']} techniques present in train gives top-1 =
{ev['random_top1']:.2%}; always answering the majority class (`{ev['majority_technique']}`) gives
top-1 = {ev['majority_top1']:.2%}.

### Sensitivity to the similarity floor

The similarity floor is the one free parameter that sets how wide the neighbourhood is. Rather
than pick a value and defend it after the fact, all of them are reported.

| sim floor | top-1 | top-3 | top-5 | true TTP in candidate set | `certain` | mean candidate set |
|---|---|---|---|---|---|---|
{floor_rows}

The trade is explicit: a **higher floor** sharpens the candidate set (fewer candidates, more
`certain` verdicts) but risks losing the true TTP; a **lower floor** keeps recall but widens the
boundary until the verdict stops being useful. The default of 0.5 is the recall-favouring end —
appropriate for a deception system, where losing the right hypothesis is worse than carrying a
few extra ones.

### The metric that matters here

The granular layer is **not** a single-label classifier and should not be judged as one. Its job
is to *not lose the right answer* while stating its uncertainty. So the headline number is
**true TTP inside the candidate set (upper)** — at the default floor that is
**{default_row['in_upper']:.1%}**, against a random baseline of about
{default_row['mean_upper'] / ev['n_techniques']:.1%} for a candidate set of the same average size.
Top-1 accuracy is reported for completeness, not as the goal.

## Attribute weights (from drop-one gamma loss)

| attribute | weight |
|---|---|
{w_rows}

## Two design decisions that changed the results

**1. Max-product composition, not averaging.** The first implementation took the
similarity-weighted *average* of per-granule memberships. With 344 candidate techniques that
spreads the mass thin — every command scored mu ~0.1-0.3 and was labelled "ambiguous", so the
layer discriminated nothing. The standard fuzzy-rough possibility reads the *strongest single
piece of evidence* instead of a consensus of weak ones. The averaged view is still computed
and reported as `consensus`.

**2. Singleton granules are excluded from the evidence pool.** A granule of size 1 has purity
1.0 *by definition*, so a singleton fingerprint yields a spurious mu = 1.0 and a bogus
"certain" verdict. Granules with fewer than 2 records are therefore not eligible as evidence,
and the `support` column reports the size of the granule behind each verdict.

## Illustrative session (sample fixture)

| session | command | verdict | mu | support | top TTP | #upper | candidates |
|---|---|---|---|---|---|---|---|
{obs_rows}

Totals: **{n_certain} certain**, **{n_amb} ambiguous**, **{n_unk} unknown** ·
**{n_cross} cross-goal ambiguous** (uncertain *and* spanning multiple ATT&CK tactics).

{ex_block}
## Synthetic sessions built from TEST rows

| true technique | commands | top-3 hits | recall |
|---|---|---|---|
{synth_md}

## Neuro-symbolic division of labour

- **Granular layer** supplies the *candidate set and its uncertainty* — which TTPs are
  possible, which are certain, how wide the boundary is, and how large the evidence granule was.
- **Knowledge graph** supplies *meaning*: the attacker goal (tactic) each candidate serves, the
  mitigations that apply, and the parent technique of any sub-technique.
- **Reasoner** (SLM or stub) supplies a *ranking*, constrained to the candidate set so it
  cannot invent techniques.

Fusion blends the granular membership with the model confidence (default 50/50). The default is
deliberately even because Phase 4 has not yet measured which side deserves more weight.

## SLM integration — measured, not assumed

The Bonsai server was run on **TIER B** (all 64 layers on GPU, 32k context, q8_0 KV, ~6.95 GiB).
TIER A (105k context) is **not** used: `-ngl 99 -c 105000` needs 12.36 GiB with f16 KV — or
9.15 GiB with q8_0 KV — against an 8 GiB card, so it OOMs. The launcher now defaults to TIER B.

One real ranking call (`scripts/28_slm_probe.py`), thinking disabled, `max_tokens = 512`:

| Field | Measured |
|---|---|
| Wall time for one command | **432 s** (~1.2 tok/s effective, incl. prompt processing) |
| Model load | 9.6 s |
| Prompt processing | ~6.5-7.6 tok/s |
| Token generation | ~3.9-4.0 tok/s |
| Result | valid JSON; top pick `T1105` at 0.95, matching the granular layer's own top candidate |

**This is the binding architectural constraint.** `max_tokens >= 16384` is a *ceiling*, not a
target — it exists because the model reasons before answering and that reasoning counts against
the output budget. At ~7 minutes per command the SLM cannot sit in the interactive path of a
live honeypot; it is an offline/batched component, and Phase 4 must measure its latency as a
first-class metric rather than discover it during evaluation.

## Notes

- Memberships are exact `Fraction`s internally; floats appear only in the report.
- Verdicts: `certain` if some TTP reaches mu >= {float(DEFAULT_CERTAIN)}, `ambiguous` if
  candidates exist but none do, `unknown` if no eligible granule clears the 0.5 similarity floor.
- A `cross_goal` verdict is the interesting case: the evidence is uncertain *and* the candidates
  serve different attacker goals, so a single-label classifier must guess.
"""


if __name__ == "__main__":
    raise SystemExit(main())
