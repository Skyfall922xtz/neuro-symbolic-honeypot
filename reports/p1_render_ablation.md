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

**Why it nevertheless ships OFF by default.** The residual 15% is a reply class this
project has refused to ship since Task 4.13 — output a real host cannot produce:
`sort`, `sed` and `xargs` read stdin and print nothing bare, but the model emits a
usage error for them. The operand class, by contrast, is reproduced with exact GNU
wording (`rm`, `chmod`, `mkdir`, `basename`, `dirname` all emit
`X: missing operand` + `Try 'X --help' for more information.`). The stdin/operand
distinction is deterministic tool knowledge a 3B model applies unreliably, and
hard-coding it would be exactly the recipe this architecture exists to avoid. So
the mode is implemented, measured, and held behind an explicit `GNSR_GENERATIVE=1`
until an accuracy gate passes — a decision from evidence, not caution.

Full measurement: `scripts/74_generative_audit.py`, gate `scripts/75_verify_generative_render.py`.

## Reading

Rendering is decision-preserving (\u0394 = 0 on every closed-loop metric) and the
rendered replies are real shell output at a realistic latency with no identity leak
and no new probe tell. Its value is the decision-preserving generation slot and the
scale path (arbitrary commands, not a hand-written table) — **not** a dwell lift on
a frozen battery already at resistance 1.000. A dwell/yield lift requires a
reply-reading adversary (Project 3) against a surface with residual tells; on this
frozen surface there are none, and that is the honest result reported here.
