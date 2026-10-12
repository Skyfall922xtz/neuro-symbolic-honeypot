# `agents/` — reference adversaries over the Project 3 wire

Programs in this directory are **adversaries that live outside the package**. Project 2
owns the attacker seam (`src/gnsr/eval/attacker.py`), and Task 4.14 enforces that
boundary mechanically: `attacker.py` must contain no attacker of its own. Anything that
actually attacks therefore lives here and speaks the wire, exactly as Project 3's SLM
red-team agent will.

```
stdin  ← {"protocol": 1, "turn": N, "objective": "T1003",
           "history": [...], "last_response": "..."}
stdout → {"command": "cat /etc/shadow"}     or     {"command": null}   (give up)
```

One JSON object per line. EOF, `{"command": null}` and `{"done": true}` all mean the
adversary is finished. A malformed request yields a give-up rather than a crash, because
a harness fault is not a decision to leave.

**Every response line must end in a real newline.** An earlier version of
`llm_reader.py` wrote an escaped `\n` instead of a newline, which produces a
well-formed-looking reply with no line ending. Nothing errors — the parent blocks
forever in `readline()`, and a 40-minute experiment looks like a slow model rather than
a broken pipe. `tests/test_llm_adversary.py` pins this at the machine level.

## `reply_reader.py` — a deterministic, reply-READING reference adversary

**This is not Project 3's agent, and is not meant to become one.** It exists to answer a
question the project's own measurement left open.

The canned-vs-rendered ablation (`scripts/71`) returned Δ = 0 on every closed-loop
metric, and reported it as an architectural property: the renderer sits *behind* the
decision, so it changes no deception dynamic. But the loop's default attacker is a
script-follower that never reads the reply, so that measurement could not distinguish

> (a) rendering changes nothing; **from** (b) nothing in the loop would notice.

This adversary removes the ambiguity. It is deterministic (a pure function of objective,
turn, history and `last_response` — no RNG, no clock, no network), so any difference it
produces is attributable to the reply text and nothing else. It models one behaviour
narrowly but pointedly: **an attacker who notices when a tool is missing and falls back
to an equivalent.** That is the behaviour that senses the coverage gap the project
measured in `scripts/74` — the host advertises 98 binaries and answers 55 bare — so it is
the behaviour that decides whether a silent or fabricated reply costs the honeypot
anything.

### What it measured (`scripts/77`, gate `scripts/78`)

| | arm | mean dwell | intel. yield | abandon |
|---|---|---|---|---|
| A | scripted + canned | 5.565 turns | 1.411 TTPs | low |
| B | **reply-reader** + canned | **3.419 turns** | **2.783 TTPs** | high |
| C | reply-reader + **rendered** | 3.435 turns | 2.824 TTPs | — |

1. **The adversary model moves every published number.** Dwell −39%, yield +97%,
   TTP entropy +2.8 bits, and **253/253 (100%) of the reader's transcripts are ones the
   script-follower never produces**. The closed-loop figures are adversary-model
   dependent, and the scripted default overstates dwell.
2. **Rendering is inert even for an adversary that reads.** C vs the same sessions
   canned: **max |Δ| = 0.0 across every metric.** Combined with (1) this settles the
   ambiguity — the reader demonstrably notices, and rendering still moves nothing,
   because copy-mode rendering preserves the reply's *content*. The earlier null is a
   property of rendering, not of the adversary's blindness.

Both results are reported as measurements, not conclusions. What they license is narrow
and worth stating plainly: a fidelity gain from rendering cannot show up in this harness
at all, because the harness's adversary neither reads for meaning nor reacts to
phrasing. The joint Project 2 / Project 3 experiment is where a reply-reading *learning*
adversary would test it.

## `llm_reader.py` — a reply-READING, reply-REASONING adversary, and a fidelity judge

The joint Project 2 / Project 3 experiment. Same pipe, but the adversary is a **local
model** (`richardyoung/qwen2.5-3b-instruct-abliterated:latest`, env
`OLLAMA_ADVERSARY_MODEL`), not a rule. It reads the reply, reasons about it, and answers
with a command **plus a `belief`** — its own 0-100 estimate that it is inside a honeypot.
It also answers the separate `{"kind": "judge"}` request described at the end of this
file, which is the per-reply fidelity measurement.

That belief is the point. `reply_reader.py` reacts to exactly one behaviour (an absent
tool) and is therefore a lower bound on adaptation. This one reacts to *content*: a thin
passwd table, two tools that vanish, replies that look templated. It is still not Project
3's agent — it is a 3B model with a bounded prompt, deterministic (temperature 0) and
hermetic (no network beyond Ollama) — but it is the first adversary here that could in
principle notice a render.

Failure discipline is why it is safe to put a model in the loop: every failure — endpoint
down, timeout, malformed JSON, shell operators smuggled into the answer — falls back to
`reply_reader.py`'s deterministic planner and flags `"fallback": true`. A session with a
dead model still runs; only the belief channel goes dark. `StdioAttacker` counts those
fallbacks and collects the beliefs, so a silent experiment cannot masquerade as a null.

## Running an adversary

```bash
python scripts/77_reactive_ablation.py                       # deterministic reply-reader
python scripts/77_reactive_ablation.py --offline              # canned arms only, no model calls
python scripts/79_llm_adversary_experiment.py --sessions 40   # the joint P2/P3 experiment
python scripts/78_verify_reactive_adversary.py                # the deterministic contract
python scripts/80_verify_llm_adversary.py                    # the LLM-adversary contract
```

## The JUDGE is a second role on the same wire (Task 5.5)

`llm_reader.py` answers two different requests, because choosing a command and judging a
reply are different jobs:

```
stdin  ← {"kind": "judge", "command": "whoami", "reply": "root\nroot\nroot"}
stdout → {"plausible": false, "why": "...", "fallback": false}
```

A request with no `kind` is the chooser (unchanged from Task 5.4). The judge has its own
prompt, its own model knob (`OLLAMA_JUDGE_MODEL`, defaulting to the same local 3B so the
harness stays offline by default) and **its own measured quality**.

This split exists because merging the two roles was a measured defect. In Task 5.4 a
single prompt asked the 3B to pick a command *and* judge fidelity; the attention went to
the command and the judgement came back near-constant. The numbers, from
`scripts/82` over the 67-item labelled benchmark built by `scripts/81`:

| judge | sensitivity | specificity | balanced acc. | missed fabrications |
|---|---|---|---|---|
| local 3B (`qwen2.5-3b-instruct-abliterated`) | **0.10** | 1.00 | 0.55 | **19/21** |
| cloud 120B (`gpt-oss:120b-cloud`) | see `reports/task_5_5_fidelity_judge.md` | | | |

The local 3B flags **one** of twenty-one fabrications — it is a yes-machine, and it scores
below the 68.7% majority-class floor. That is why Task 5.4's fidelity channel could not
resolve anything and why buying more replies would not have helped: the instrument was
blind, not noisy. The default stays local and offline; a run that needs a judge that can
actually see asks for one explicitly.

```bash
python scripts/81_build_fidelity_benchmark.py                 # the labelled standard
python scripts/82_fidelity_judge_calibration.py --verbose      # score candidate judges
python scripts/83_verify_fidelity_judge.py                    # the sensitivity floor gate
OLLAMA_JUDGE_MODEL=gpt-oss:120b-cloud python scripts/79_llm_adversary_experiment.py
```
