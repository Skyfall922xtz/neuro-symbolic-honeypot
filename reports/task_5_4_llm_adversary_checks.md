# Task 5.4 — the LLM adversary, gated

- [ok] copy-mode rendering moves the closed-loop metrics by under a quarter turn — max |delta| = 0.125 turns over 6 loop metrics (exactly 0.0 for the script-follower at 5.1 and the deterministic reader at 5.3; an LLM reads phrasing, so the null is bounded, not exact)
- [ok] the experiment has enough sessions to say anything — 40 sessions per arm x 3 arms
- [ok] the canned arm produced belief values — mean belief 66.4/100, flagged 40/40 sessions
- [ok] the rendered arm produced belief values — mean belief 65.6/100, flagged 40/40 sessions
- [ok] the generative arm produced belief values — mean belief 66.6/100, flagged 40/40 sessions
- [ok] belief-channel resolution is recorded, not assumed — spread across arms 0.97 points, flagged 100%/100%/100% — near-constant, so `belief` alone cannot carry the result and the fidelity channel below does
- [ok] the per-reply fidelity channel produced judgements — 261 replies judged in the canned arm
- [ok] the fidelity channel is not degenerate in llm_canned — 6.9% of replies judged implausible
- [ok] the fidelity channel is not degenerate in llm_rendered — 5.8% of replies judged implausible
- [ok] the fidelity channel is not degenerate in llm_generative — 6.9% of replies judged implausible
- [ok] the fidelity channel has enough replies for a noise floor — 260 replies judged in the smallest arm
- [ok] the canned-vs-rendered fidelity difference is stated against its noise floor — delta = +1.13% against a pooled SE of 2.13% (0.53 SE) -> WITHIN NOISE, so no fidelity claim is made
- [ok] the power the observed effect would need is recorded — detecting a 1.13% difference at ~6.9% baseline needs roughly 3881 replies per arm; this run judged 260
- [ok] the harness's prompt-sensitivity is recorded — the same canned arm measured dwell 5.95 / belief 52.2 under the first prompt and 7.15 / 66.4 under the second, so arm-to-arm deltas below ~1 turn are not claims in either direction
- [ok] generative mode's effect on the loop is reported, whatever its size — moved: intelligence_yield=+0.100, abandon_rate=+0.025, final_suspicion=+0.030, coherence_rate=-0.001, deception_persistence=-0.025, belief=+0.251, distinct_ttps_named=+2.000
- [ok] the frozen surface still fires ZERO tells — 36 probes, 0 tells
- [ok] an identity-leaking reply is still rejected by the generated-output contract


**17/17 checks passed, 0 skipped.**
