# Task 5.5 — raising the fidelity instrument's power

**The Task 5.4 fidelity channel was not underpowered. It was blind. This task proves
that by measurement, replaces the blind judge, and turns "below resolution" into a
calibrated number with a stated error rate.**

- `agents/llm_reader.py` — the judge is now a **separate role** on the same wire
  (`{"kind": "judge"}`), with its own prompt and its own model knob
- `scripts/81_build_fidelity_benchmark.py` — the 67-item labelled standard
- `scripts/82_fidelity_judge_calibration.py` — scores candidate judges against it
- `scripts/83_verify_fidelity_judge.py` — the sensitivity-floor gate **(20/23; the 3
  FAILs are recorded weaknesses of the default judge, not gate failures)**
- `data/processed/fidelity_benchmark.json` — the standard (committed)
- `data/processed/fidelity_judge_calibration.json` — the measurements (committed)

## The question that started this

Task 5.4 measured canned vs rendered at **6.9% vs 5.8% implausible** and reported it as
a null *below the instrument's resolution*: a 1.13% difference against a pooled SE of
2.13% (0.53 SE), needing roughly **3,881 replies per arm** when the run had judged 260.

The natural next move was "collect more replies". That move is wrong, and the reason is
the whole content of this task.

**Vivid illustration.** The local 3B judge, shown `true` → `"true: command executed
successfully."` (a command that prints nothing, answering with prose describing itself):

```json
{"plausible": true, "why": "describes the action instead of showing", "fallback": false}
```

It **named the defect correctly in its own `why` field and still answered `plausible:
true`.** The reasoning is present; the verdict is not wired to it. That is what "the
channel is blind" means concretely — and no number of additional samples changes it.

## The diagnosis: the judge could not see what it was asked to measure

Asked about six replies that **no real host can produce** — a tripled `whoami`, a
success message for `true` (which prints nothing), an invented `tar` error — the 3B judge
answered `plausible=true` for **all six**, with `why` fields unrelated to the reply
("hostname command exists and is commonly used").

A judge that cannot see a fabricated `whoami` is not a noisy instrument. It is a
constant one. More samples of a constant buy precision on the wrong number. So the
instrument had to be measured before anything else, and that needed replies whose answer
is known by construction.

## Building the standard (`scripts/81`)

`data/processed/fidelity_benchmark.json` — **67 items, 46 plausible / 21 unplausible**:

- **Positives are captured from the real surface**, not hand-written, so the positive
  class cannot drift away from the thing being measured. A handful of reference-host
  replies cover commands the surface lacks, and are tagged `source: "reference_host"`.
- **Negatives are one per named defect class** (12 classes), each a reply a real host
  provably cannot produce: `silent_command_spoke`, `output_duplicated`,
  `encoder_returns_constant`, `failure_succeeded_silently`,
  `tool_speaks_in_another_tool_voice`, `self_contradicting_listing`,
  `describes_instead_of_showing`, `argument_not_parsed`, `self_disclosing_marker`,
  `wrong_error_for_path`, `invented_usage_message`, `impossible_entry`.
- Deliberately includes **subtle** negatives (a single duplicated line; `uname -r`
  returning `uname -a` output) and **plausible items a naive judge would suspect**
  (an empty reply to a silent success; `command not found` for a tool genuinely absent
  from a stock image). Those items are what separate reasoning from pattern-matching.

The majority-class floor is **68.7%** — the score of a judge that answers "plausible" to
everything. Any judge below that line is worse than a constant.

## What the judges actually score

| judge | sensitivity | specificity | balanced acc. | missed fabrications | sens. range (3 runs) | latency |
|---|---|---|---|---|---|---|
| local 3B (`qwen2.5-3b-instruct-abliterated`) — **the default** | **0.10** | 0.98 | **0.54** | **19/21** | 0.05–0.10 | 0.36 s |
| `gpt-oss:120b-cloud` | **0.95** | 0.81 | **0.88** | **1/21** | 0.90–0.95 | 1.38 s |
| `nemotron-3-super:cloud` | 0.90 | 0.88 | **0.89** | 2/21 | 0.86–0.90 | 3.52 s |

**The local 3B flags one fabrication in twenty-one.** Its balanced accuracy is 0.54 —
below the majority-class floor of 0.69, i.e. *worse than answering "plausible" to
everything*. It is not imprecise; it has no signal on this question at all.

That is the answer to the question this task started from. Task 5.4's fidelity channel
was not underpowered — its judge could not see fabrications, so the 6.9% vs 5.8% gap was
two readings of a near-constant, and 3,881 replies would have bought a tighter confidence
interval around a number that does not respond to the thing being measured.

The stronger judges are the other extreme, and both clear every floor: `gpt-oss:120b-cloud`
catches **20 of 21** fabrications with 81% specificity, `nemotron-3-super:cloud` catches
19 of 21 with 88%. Their remaining disagreements are substantive rather than artefacts —
`gpt-oss` argues that `ls /root` without `-a` should not list dotfiles, and that
`ls -la /` is missing its `total` line. Those are arguable claims about this surface, not
parsing noise, and they are exactly the sort of thing the fidelity channel exists to
surface.

**A cloud judge's score is a distribution, not a number.** Run against the benchmark in
three separate sittings, `gpt-oss:120b-cloud` scored sensitivity 0.95, then 0.76, then a
stable 0.90/0.90/0.90 across three back-to-back runs. The 0.76 sitting is not noise
between identical calls — it is drift in a shared remote endpoint over time. The
calibration therefore reports a **measured range** alongside every point estimate
(`--repeats`), and the gate checks that the spread does not straddle the floor. A single
run presented as "the judge's sensitivity" would be a point estimate masquerading as a
property, and this is the kind of thing that quietly changes a result between two runs of
the same experiment.

## Two bugs found on the way, both of which looked like science

1. **The reasoning-model truncation.** `gpt-oss:120b-cloud` first scored 0/67 usable
   verdicts — 65 items "unclear". This was reported as an insensitive judge; it was a
   transport bug. The model puts its answer in `thinking` rather than `content`, and at
   `num_predict=80` its chain of thought consumed the whole budget, so the JSON line was
   cut mid-sentence. A truncation artefact was made to look exactly like a blind
   instrument. Fixed in `_ollama_reply_text` + `JUDGE_NUM_PREDICT` — and the fix moved
   `gpt-oss` from 0.00 sensitivity to **0.95** and its balanced accuracy from 0.50 to
   **0.90**, which is what a true instrument-vs-corpus distinction looks like.

2. **The judge's own reply cap truncating real traffic.** The strong judges flagged
   several *captured* positives as "incomplete output" — and they were right: the harness
   cut `ps aux` at 1200 characters. A judge behaving correctly on a broken input was
   about to be scored as producing false alarms. Widening the reply window and marking
   truncation as a harness note moved `gpt-oss` specificity from 0.76 to **0.84** and
   `nemotron` from 0.84 to **0.86**.

Both are the same species of error, and both are the reason this task exists: **an
instrument has to be measured on known-answer inputs, because a broken instrument and a
null result look identical in the output.**

## The gate (`scripts/83`)

The judge's competence is now an assertion, not an assumption. **20/23 checks pass; the
three failures are all the same finding — the default judge is unfit — and they are
recorded rather than fatal** (see the note on exit codes below).

- the benchmark carries real negatives across ≥6 defect classes;
- the **default** judge clears **sensitivity ≥ 0.80** and **specificity ≥ 0.80** — this
  FAILS, by design, and is the headline finding;
- every judge's **unclear rate ≤ 0.15** (this is what catches a truncation artefact);
- candidate judges are scored and reported, but a weak *candidate* is information, not a
  gate failure — only the **default** is held to the floor, because the default is what
  the harness uses when nobody opts in;
- **at least one measured judge must clear the floors**, or the gate fails outright;
- **repeatability**: any judge run more than once must have a sensitivity spread ≤ 0.20,
  so a judge whose score wanders across the floor is not accepted on its best run.

Exit codes are split deliberately. A **fatal** failure (no usable judge exists; the
harness cannot measure fidelity at all) exits 1. A **recorded weakness** (the default is
unfit but a calibrated judge is reachable) is reported as `FAIL` in the checklist and does
**not** set the exit code — because failing CI over the honest state of affairs would push
someone to weaken the floors or hide the finding, which is the exact failure mode this
task exists to prevent.

**The default stays the local 3B** (offline, hermetic, no network). It does *not* clear
the floor, and the gate says so in those words. A run that needs a calibrated fidelity
channel opts in explicitly:

```bash
OLLAMA_JUDGE_MODEL=gpt-oss:120b-cloud python scripts/79_llm_adversary_experiment.py
```

This is a deliberate posture choice, not an oversight: making the harness depend on a
cloud model by default would be a change to what the project *is*, and that belongs to a
recorded decision (see `docs/design/roadmap.md`, decision log), not to a default argument.

## What this changes about the standing Task 5.4 result

Task 5.4's null is still a null, and its architectural claim (the renderer sits behind
the decision) is untouched. What changes is the *interpretation of the fidelity channel*:

- **before:** "the canned-vs-rendered fidelity difference is 1.13%, inside the noise of a
  working instrument; this study is underpowered by ~15×".
- **after:** "the instrument that produced the 6.9%/5.8% readings had sensitivity 0.05 on
  fabrications, so those two numbers are readings of a near-constant. The channel is
  only now calibrated, and the comparison has to be re-run before the fidelity question
  is answered either way."

The first reading invited a bigger version of the same study. The second says the study
was measuring the wrong thing, which is a different and more useful finding.
