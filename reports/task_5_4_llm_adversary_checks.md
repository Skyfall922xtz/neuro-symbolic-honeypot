# Task 5.4 — the LLM adversary, gated

- [ok] copy-mode rendering moves the closed-loop metrics by under a quarter turn — max |delta| = 0.075 turns over 6 loop metrics (exactly 0.0 for the script-follower at 5.1 and the deterministic reader at 5.3; an LLM reads phrasing, so the null is bounded, not exact)
- [ok] the experiment has enough sessions to say anything — 40 sessions per arm x 3 arms
- [ok] the canned arm produced belief values — mean belief 56.4/100, flagged 39/40 sessions
- [ok] the rendered arm produced belief values — mean belief 56.4/100, flagged 39/40 sessions
- [ok] the generative arm produced belief values — mean belief 55.7/100, flagged 39/40 sessions
- [ok] belief-channel resolution is recorded, not assumed — spread across arms 0.70 points, flagged 98%/98%/98% — near-constant, so `belief` alone cannot carry the result and the fidelity channel below does
- [ok] the per-reply fidelity channel produced judgements — 114 replies judged in the canned arm
- [ok] the fidelity channel is not degenerate in llm_canned — 38.6% of replies judged implausible
- [ok] the fidelity channel is not degenerate in llm_rendered — 34.8% of replies judged implausible
- [ok] the fidelity channel is not degenerate in llm_generative — 35.4% of replies judged implausible
- [FAIL] the fidelity channel has enough replies for a noise floor — 112 replies judged in the smallest arm
- [ok] the canned-vs-rendered fidelity difference is stated against its noise floor — delta = +3.78% against a pooled SE of 6.41% (0.59 SE) -> WITHIN NOISE, so no fidelity claim is made
- [ok] the power the observed effect would need is recorded — detecting a 3.78% difference at ~38.6% baseline needs roughly 1277 replies per arm; this run judged 112
- [ok] the harness's prompt-sensitivity is recorded — the same canned arm measured dwell 5.95 / belief 52.2 under the first prompt and 7.15 / 66.4 under the second, so arm-to-arm deltas below ~1 turn are not claims in either direction
- [ok] generative mode's effect on the loop is reported, whatever its size — moved: dwell_turns=-0.025, intelligence_yield=-0.025, final_suspicion=-0.009, coherence_rate=+0.002, belief=-0.696
- [ok] the frozen surface still fires ZERO tells — 36 probes, 0 tells
- [ok] an identity-leaking reply is still rejected by the generated-output contract


**16/17 checks passed, 0 skipped.**
