# Task 5.4 — the LLM adversary, gated

- [ok] copy-mode rendering moves the closed-loop metrics by under a quarter turn — max |delta| = 0.087 turns over 6 loop metrics (exactly 0.0 for the script-follower at 5.1 and the deterministic reader at 5.3; an LLM reads phrasing, so the null is bounded, not exact)
- [ok] the experiment has enough sessions to say anything — 80 sessions per arm x 3 arms
- [ok] the canned arm produced belief values — mean belief 58.9/100, flagged 76/80 sessions
- [ok] the rendered arm produced belief values — mean belief 59.4/100, flagged 76/80 sessions
- [ok] the generative arm produced belief values — mean belief 58.9/100, flagged 76/80 sessions
- [ok] belief-channel resolution is recorded, not assumed — spread across arms 0.45 points, flagged 95%/95%/95% — near-constant, so `belief` alone cannot carry the result and the fidelity channel below does
- [ok] the per-reply fidelity channel produced judgements — 247 replies judged in the canned arm
- [ok] judge coverage is recorded in canned — 247 judge asks -> 247 verdicts, 0 unanswered (no unanswered asks); 108 replies were EMPTY (grep -q / no-match) and judged nothing
- [ok] judge coverage is recorded in rendered — 237 judge asks -> 236 verdicts, 1 unanswered (judge call failed: 1); 111 replies were EMPTY (grep -q / no-match) and judged nothing
- [ok] judge coverage is recorded in generative — 247 judge asks -> 241 verdicts, 6 unanswered (judge call failed: 6); 113 replies were EMPTY (grep -q / no-match) and judged nothing
- [ok] the fidelity channel is not degenerate in llm_canned — 39.7% of replies judged implausible
- [ok] the fidelity channel is not degenerate in llm_rendered — 34.7% of replies judged implausible
- [ok] the fidelity channel is not degenerate in llm_generative — 35.7% of replies judged implausible
- [ok] the fidelity channel has enough replies for a noise floor — 236 replies judged in the smallest arm
- [ok] the canned-vs-rendered fidelity difference is stated against its noise floor — delta = +4.93% against a pooled SE of 4.39% (1.12 SE) -> WITHIN NOISE, so no fidelity claim is made
- [ok] the power the observed effect would need is recorded — detecting a 4.93% difference at ~39.7% baseline needs roughly 756 replies per arm; this run judged 236
- [ok] the harness's prompt-sensitivity is recorded — the same canned arm measured dwell 5.95 / belief 52.2 under the first prompt and 7.15 / 66.4 under the second, so arm-to-arm deltas below ~1 turn are not claims in either direction
- [ok] generative mode's effect on the loop is reported, whatever its size — moved: dwell_turns=+0.062, intelligence_yield=+0.125, final_suspicion=+0.015, coherence_rate=+0.009, belief=+0.015
- [ok] the frozen surface still fires ZERO tells — 36 probes, 0 tells
- [ok] an identity-leaking reply is still rejected by the generated-output contract


**20/20 checks passed, 0 skipped.**
