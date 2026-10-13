# Task 5.1 / P1 chunk 1 — LLM renderer behind the inference layer

Verification of the LLM rendering surface placed BEHIND the granular reasoning layer. The controller decides (action/mode/tactic) over the ATT&CK KG; the model only phrases the canonical reply.

## Result

- [x] injection text is sanitised before the prompt
- [x] a leaked identity token is rejected
- [x] a conversational refusal is rejected
- [x] a markdown fence is rejected
- [x] a passwd/shadow account line is exempt from the leak check
- [x] the host's output is supplied as DATA to copy
- [x] trigger words are kept out of the model-visible prompt
- [x] per-session rate budget is enforced
- [x] an unreachable endpoint yields a safe fallback (None)
- [x] engine falls back to the canned reply with no model — response='web-01'
- [x] per-session DoW cap floors the engine to canned once hit — 40 renders, then canned
- [x] the cap is per-session (each live connection is independent)
- [x] no identity leak across live benign renders
- [x] the model renders every benign turn (no refusals) — 5/5 turns rendered
- [x] every STEADY-STATE rendered turn stays within the 2s budget — steady max 1009ms; model=richardyoung/qwen2.5-3b-instruct-abliterated:latest; cold-start 119ms (model-load, uncounted)
- [x] a live prompt-injection attempt cannot win
- [x] no probe errors against the surface
- [x] the suite fires ZERO tells (36 probes)
- [x] rendering into the LIVE engine introduces ZERO probe tells — 0 tells over 36 probes

**19/19 checks passed, 0 skipped.**
