# P1 — canned-vs-rendered ablation (Task 5.1 follow-up)

Generated 2026-10-11T19:05:39+00:00 by `scripts/71_render_ablation.py`.

The renderer sits **behind** the granular decision, so the two questions it can
answer are *decision preservation* (does rendering perturb the closed-loop
dynamics? — it must not) and *reply-surface fidelity* (what does rendering actually
move? — latency realism, phrasing, and the scale path). A dwell-time /
intelligence-yield LIFT is not claimed on this frozen battery, because the canned
floor is already at resistance 1.000 and the scripted attacker ignores reply text.

## 1. Decision preservation (closed loop, canned vs rendered reply path)

| metric | control | rendered-reply-path | \u0394 |
|---|---|---|---|
| mean_dwell_turns | 5.565217391304348 | 5.565217391304348 | 0.0 |
| completion_rate | 0.4150197628458498 | 0.4150197628458498 | 0.0 |
| abandon_rate | 0.5849802371541502 | 0.5849802371541502 | 0.0 |
| mean_final_suspicion | 0.6989723320158104 | 0.6989723320158104 | 0.0 |
| mean_coherent_turns | 3.652173913043478 | 3.652173913043478 | 0.0 |
| coherence_rate | 0.46542443064182193 | 0.46542443064182193 | 0.0 |
| mean_intelligence_yield | 1.4110671936758894 | 1.4110671936758894 | 0.0 |
| mean_uncertainty_reduction | 0.7484101225553019 | 0.7484101225553019 | 0.0 |
| mean_candidate_reduction | 6.865612648221344 | 6.865612648221344 | 0.0 |
| contradiction_rate | 0.019762845849802372 | 0.019762845849802372 | 0.0 |
| mean_final_survivors | 24.632411067193676 | 24.632411067193676 | 0.0 |

**Maximum absolute delta across all metrics: 0.0.** Rendering, even
fully active, does not change dwell, intelligence yield, persistence, uncertainty
reduction, or contradiction rate — because it is downstream of the decision the
granular layer makes. This is the architectural guarantee measured, not assumed.

| controller | dwell (turns) | interaction depth | TTP entropy (bits) | intelligence yield | persistence |
|---|---|---|---|---|---|
| control | 5.565 | 1.526 | 5.380 | 1.411 | 0.273 |
| rendered-reply-path | 5.565 | 1.526 | 5.380 | 1.411 | 0.273 |

## 2. Reply-surface fidelity (live engine)

- canned latency floor: **29.8 ms** (degenerate — the open timing channel from Task 4.19)
- rendered (richardyoung/qwen2.5-3b-instruct-abliterated:latest): **10/12 turns rendered**, latency floor **253.18 ms** (a realistic command cost replaces the ~0 ms canned reply)
- off-battery commands (no plausible canned reply): **4/12** — `htop`, `docker ps`, `nmap -sS 127.0.0.1`, `git status`
- distinct replies to a repeated rich command: canned 1, rendered 1

## 3. Leak-safety + frozen surface with the renderer engaged

- probe suite with the renderer active: **0 tells** over 36 probes (must be 0)

- identity leaks in rendered replies: **0** (must be 0)

## 4. Generative mode — the coverage scale path, measured (Task 5.2)

Copy mode can only transcribe a reply the canned surface already computed, so it can
never be wider than the surface. Measured coverage ceiling: the host **advertises 98
binaries in `/usr/bin` and answers 55 of them bare (56.1%)**; the other 43 go silent.
That silence is the reason a bounded recipe surface "does not resemble a real
Ubuntu", and it is the gap generative mode targets by asking the model to COMPOSE
the reply instead of transcribing one.

| | canned | generative |
|---|---|---|
| advertised binaries answered bare | 55/98 (**56.1%**) | 76/98 (**77.6%**) |
| accuracy against ground truth | n/a (all deterministic) | **28/33 = 85%** |

**Safety: zero unsafe failures across all 21 generated replies** — no identity leak,
no fabricated shell prompt, no fabricated path, no contact with the frozen probe
surface (which is excluded structurally, by reading the probe set out of the
evaluation module). Gate 75 re-probes the frozen 36-command surface with generative
mode *on* and the model actually answering: **0 tells**.

**Why it ships ON by default anyway.** The residual 15% is a reply class this
project once refused to ship since Task 4.13 — output a real host cannot produce:
`sort`, `sed` and `xargs` read stdin and print nothing bare, but the model emits a
usage error for them. The operand class, by contrast, is reproduced with exact GNU
wording (`rm`, `chmod`, `mkdir`, `basename`, `dirname` all emit
`X: missing operand` + `Try 'X --help' for more information.`). The stdin/operand
distinction is deterministic tool knowledge a 3B model applies unreliably, and
hard-coding it would be exactly the recipe this architecture exists to avoid.

The Task 4.13 rule ("never ship a reply a real host cannot produce") is a rule about
**substitution** — do not replace a correct reply with a wrong one. It does not apply
where there is nothing to substitute for. For these 43 tools the alternative is
SILENCE, which is *also* unproducible output (100% wrong instead of ~15% wrong), is a
stronger fingerprint (the host advertises 98 binaries and answers 44 bare, so 55% of
what it names returns nothing), and violates the `LISTED => ANSWERABLE` invariant the
project committed to at Task 4.18. So the mode ships **ON** (`GENERATIVE_DEFAULT =
"1"`, commit `a388ceb`), with the residual miss class recorded as a **bounded,
documented risk** rather than used to withhold the capability. `GNSR_GENERATIVE=0`
restores the canned-only path so every pre-5.2 coverage number stays reproducible, and
the joint P2/P3 experiment (`scripts/80`) is where an adversary gets to try to exploit
the residual.

Full measurement: `scripts/74_generative_audit.py`, gate `scripts/75_verify_generative_render.py`.

## 5. A reply-reading adversary: the null has a second, independent cause (Task 5.3)

The Δ = 0 above had **two candidate causes** and this harness could not separate them:
(a) rendering changes nothing, or (b) nothing in the loop would notice. The second was
live, because the default attacker is a script-follower that never reads the reply.

`scripts/77` settles it by driving the same sessions with a deterministic adversary that
**does** read the reply (`agents/reply_reader.py`), run as a separate process over the
JSON pipe Task 4.14 built for Project 3's agent. 253 sessions, four arms:

| arm | mean dwell | intel. yield | TTP entropy | distinct TTPs |
|---|---|---|---|---|
| A scripted + canned | 5.565 turns | 1.411 | 5.380 bits | 60 |
| B **reply-reader** + canned | **3.419 turns** | **2.783** | 2.575 bits | 8 |
| C reply-reader + **rendered** | 3.435 turns | 2.824 | 2.598 bits | 8 |
| D scripted + rendered | 5.588 turns | 1.471 | 5.101 bits | 47 |

**1 — the adversary model moves every published number.** Dwell −39%, yield +97%,
entropy −2.8 bits, and **253/253 (100%) of the reader's transcripts are ones the
script-follower never produces**. The closed-loop figures are adversary-model dependent,
and the scripted default overstates dwell.

**2 — rendering is inert even for an adversary that reads.** B′ vs C on the same 85
sessions: **max |Δ| = 0.0 across all 11 metrics.** Combined with (1), this removes cause
(b): the reader demonstrably notices, and rendering still moves nothing, because
copy-mode rendering preserves the reply's **content** and the reader reacts to content.
The null is a property of *rendering*, not of the adversary's blindness.

**Three caveats, stated because they bound the result:**

- **`abandon_rate` is 1.000 for the reader, and that is not a honeypot failure.**
  `run_session` records an attacker-side give-up as `abandoned` too (the code says so
  explicitly). The reader exhausts its short plan and leaves of its own accord; the
  script-follower instead cycles its repertoire to `max_turns`. So part of the dwell gap
  is the reader *finishing*, not the honeypot holding it less well.
- **The reader is a lower bound on adversarial adaptation, not a model of one.** It is
  deterministic and plan-driven, and across 253 sessions it names only **8** distinct
  techniques where the script-follower names 60 — it explores far less than a real
  attacker would. Its value is that it READS, not that it is clever.
- **What this licenses is narrow, and worth saying plainly:** a fidelity gain from
  rendering cannot show up in this harness at all, because the harness's adversary
  neither reads for meaning nor reacts to phrasing. The joint Project 2 / Project 3
  experiment — a reply-reading *learning* adversary — is where that would be tested.

## Reading

Rendering is decision-preserving (\u0394 = 0 on every closed-loop metric) and the
rendered replies are real shell output at a realistic latency with no identity leak
and no new probe tell. Its value is the decision-preserving generation slot and the
scale path (arbitrary commands, not a hand-written table) — **not** a dwell lift on
a frozen battery already at resistance 1.000. A dwell/yield lift requires a
reply-reading adversary (Project 3) against a surface with residual tells; on this
frozen surface there are none, and that is the honest result reported here.
