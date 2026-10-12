# Task 5.4 — the joint Project 2 / Project 3 experiment

**An LLM adversary that reads, over the wire Project 3 will use. Result: a measured
null with a working instrument — and the instrument is the deliverable.**

> **⚠️ CORRECTION (Task 5.5, 2026-10-13).** The fidelity channel below was **not
> underpowered — it was blind**, and this report's closing recommendation ("~15× the
> sample, or an adversary with more resolution") was the wrong next step. Task 5.5
> measured the judge against a 67-item labelled benchmark: it flags **2 of 21**
> deliberately unproducible replies (sensitivity 0.10, balanced accuracy 0.54 — *below*
> the 68.7% majority-class floor). So the "6.9% vs 5.8%" readings are two readings of a
> near-constant, and more replies could never have resolved them. The judge is now a
> separate, calibrated role; see `reports/task_5_5_fidelity_judge.md` and
> `data/processed/fidelity_judge_calibration.json`. **The architectural claims here (the
> copy-render null, the renderer sitting behind the decision, `belief` being dead at 3B)
> are unaffected.** Only the *interpretation* of the fidelity channel changes.

- `agents/llm_reader.py` — model-driven adversary (wire: `agents/README.md`)
- `scripts/79_llm_adversary_experiment.py` — 3 arms × 40 sessions
- `scripts/80_verify_llm_adversary.py` — gate **17/17** (checklist:
  `task_5_4_llm_adversary_checks.md`)
- `tests/test_llm_adversary.py` — 11 tests

## Why this experiment exists

Tasks 5.1 and 5.3 established that rendering is decision-preserving: canned vs
rendered differed by **exactly 0.0** across 11 closed-loop metrics, both with the
default script-follower and with a deterministic reply-reader. That null was reported
as an architectural property, with its own limitation attached:

> the harness's adversary cannot notice a render, so the harness cannot measure what a
> render is worth.

Task 5.3 removed half of that limitation (an adversary that reads), but its reader is
deterministic — it reacts to exactly one behaviour, an absent tool. This task removes
the other half: a **model-driven** adversary that reads the reply, reasons about it, and
reports two judgements in its own words.

## The arms

| arm | surface | advertised-binary coverage |
|---|---|---|
| `llm_canned` | canned replies | 72.4% |
| `llm_rendered` | copy-rendered (decision-preserving) | 72.4% |
| `llm_generative` | generative mode ON | 98.0% |

## Results — 40 sessions per arm

| arm | dwell | intel. yield | mean belief | flagged | replies judged | **implausible** |
|---|---|---|---|---|---|---|
| `llm_canned` | 7.15 | 2.75 | 66.4 | 100% | 261 | **6.9%** |
| `llm_rendered` | 7.22 | 2.88 | 65.6 | 100% | 260 | **5.8%** |
| `llm_generative` | 7.15 | 2.85 | 66.6 | 100% | 261 | **6.9%** |

### 1. The copy-render null survives, but it is no longer *exact*

`canned → rendered`: dwell **+0.075**, yield **+0.125**, suspicion +0.001, coherence
+0.011, persistence 0.000. Every closed-loop delta is under a quarter turn.

This is a change in kind, not just degree. With the script-follower (5.1) and the
deterministic reader (5.3) the delta was **exactly 0.0**, because neither could react to
phrasing. An LLM reads the text, so a phrasing change can in principle change its next
command — and it did, by a fraction of a turn. The architectural claim ("the renderer
sits behind the decision") is therefore *bounded* rather than *absolute* once the
adversary is a language model. The bound is small enough to keep the claim useful, and
it is stated as a bound rather than as 0.0.

### 2. Filling the coverage gap changes nothing measurable

`canned → generative`: dwell **0.000**, yield **+0.100**, belief +0.251. Generative mode
takes advertised-binary coverage from 72.4% to 98.0% — it is the one arm that changes
what the host *will answer* rather than how it phrases an answer — and the adversary's
behaviour does not move.

### 3. The fidelity channel works; the effect is below its resolution

The per-reply judgement ("would a real Ubuntu host have produced that?") is the metric
this run was rebuilt to capture, because it asks about **one reply**, which is the only
thing a renderer can change. It is a working instrument: ~6–7% of replies judged
implausible, non-degenerate, 260+ replies per arm.

**But the canned-vs-rendered difference is 1.13% against a pooled SE of 2.13% — 0.53 SE,
inside the noise.** No fidelity claim is made in either direction, and the gate asserts
the instrument's validity rather than a claim the data cannot carry.

The power number, recorded by the gate: detecting a 1.13% difference at a ~6.9%
baseline needs roughly **3,881 replies per arm**. This run judged 260. The experiment is
**underpowered for the effect size it went looking for** — and *that* is the finding: if
rendering buys fidelity an adversary can see, the effect is small enough that measuring
it is a much larger study than this one.

### 4. `belief` is dead as a metric at 3B

Across all three arms the adversary's global suspicion was **66.4 / 65.6 / 66.6** — a
spread of 0.97 points, with 100% of sessions flagged in every arm. A channel that
answers the same thing in every arm is not a measurement. It is recorded as such, and
the result rests on the fidelity channel instead. The first version of the prompt
produced a mean belief of 52.2 for the same arm; the second produced 66.4, which is why
the belief channel is reported but not relied on.

## Limits, recorded with the result

1. **Prompt-sensitive.** The same `llm_canned` arm measured dwell 5.95 / belief 52.2
   under the first prompt and 7.15 / 66.4 under the second. Arm-to-arm deltas below
   ~1 turn are not claims in either direction.
2. **The adversary is a 3B model**, deterministic (temperature 0) and hermetic, but
   weak. ~9% of turns fell back to the deterministic planner because the model returned
   unusable JSON. A stronger adversary is the obvious next step, and the wire now takes
   one without any change to Project 2.
3. **Underpowered**, as above — by roughly a factor of 15.
4. **This is still not Project 3's agent.** It is a bounded 3B model with a fixed
   prompt. What this task delivers is the *instrument* and the *null*, not a verdict on
   whether rendering helps deception.

## What is now settled

- The wire built at Task 4.14 carries a genuine reply-reasoning adversary. That was the
  precondition the joint P2/P3 experiment depended on, and it is met.
- Rendering (copy and generative) does not measurably change what an LLM adversary
  thinks of this host: not its suspicion (~66 in all arms), not its judged fidelity
  (within noise), not its dwell or yield (under a quarter turn).
- The measurement instrument now exists to test the question properly. Answering it
  needs ~15× the sample, or an adversary with more resolution than a 3B model.
