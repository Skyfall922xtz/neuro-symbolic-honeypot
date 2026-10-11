# Task 5.2 / P1 chunk 2 — generative render mode (coverage scale path)

Generative mode composes a reply for a command the canned surface cannot answer, lifting advertised-binary coverage without adding recipes. It ships OFF by default; this gate pins the safety contract and records the measurement behind that decision.

## Result

- [x] no frozen probe can reach the generative path — 36 probes tested against the real advertised set
- [x] a bare advertised command with a silent reply IS generative-safe
- [x] a command with arguments or operators is refused (no injection channel)
- [x] an unadvertised tool is refused — 'not found' is the CORRECT reply
- [x] the guard fails CLOSED when no advertised set is supplied
- [x] a gap is SILENCE, not absence or a deliberate 'needs a TTY' answer
- [x] generative mode defaults OFF
- [x] with the default the gap command stays canned and no model call is made
- [x] opted in, the generated reply replaces the silence and is tracked — generated_turns=1
- [x] a GNU-shaped operand error is accepted
- [x] rejected: a fabricated shell prompt
- [x] rejected: a fabricated bracketed prompt
- [x] rejected: a fabricated session prompt
- [x] rejected: a fabricated binary path
- [x] rejected: a referral to an unadvertised tool
- [x] rejected: a refusal to answer
- [x] rejected: an empty reply
- [x] rejected: a conversational refusal
- [x] the prompt-shape rule has ZERO false positives on the canned surface (51 replies swept)
- [x] generative mode lifts advertised-binary coverage — 56.1% -> 77.6% (55 -> 76 of 98)
- [x] accuracy against ground truth is recorded, not asserted away — 28/33 = 85% (10 tools excluded as unverifiable)
- [x] ZERO unsafe failures across every generated reply — leaks=0 prompts=0 frozen-contacts=0
- [x] generative mode introduces ZERO probe tells on the frozen surface — 0 tells over 36 probes

**23/23 checks passed, 0 skipped.**
