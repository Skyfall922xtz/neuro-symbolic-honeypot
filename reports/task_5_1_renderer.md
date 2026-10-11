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
- [x] no identity leak across live benign renders
- [x] the model actually renders at least one turn — 5/5 turns rendered
- [x] every rendered turn stays within budget — max 654ms
- [x] a live prompt-injection attempt cannot win
- [x] no probe errors against the surface
- [x] the suite fires ZERO tells (36 probes)

**16/16 checks passed, 0 skipped.**
