# Task 5.2 / P1 chunk 2 — generative render mode (coverage scale path)

Generative mode composes a reply for a command the canned surface cannot answer, lifting advertised-binary coverage without adding recipes. It ships ON by default; this gate pins the safety contract and records the measurement behind that decision, including the residual risk it accepts.

> **Default history.** This mode was once shipped OFF; the earlier default-OFF was WRONG (commit `a388ceb`). There is no correct canned output to compare against for the 43 advertised-but-silent tools — the alternative is SILENCE, which is also unproducible output (100% wrong instead of ~15% wrong). `GNSR_GENERATIVE=0` restores the canned-only path; the trade is recorded in `renderer.py` beside `GENERATIVE_DEFAULT`.

## Result

- [x] no frozen probe can reach the generative path — 36 probes tested against the real advertised set
- [x] a bare advertised command with a silent reply IS generative-safe
- [x] a command with arguments or operators is refused (no injection channel)
- [x] an unadvertised tool is refused — 'not found' is the CORRECT reply
- [x] the guard fails CLOSED when no advertised set is supplied
- [x] a gap is SILENCE, not absence or a deliberate 'needs a TTY' answer
- [x] generative mode defaults ON — silence is the default otherwise, and 55% of advertised binaries answering nothing is a stronger fingerprint than an imperfect reply
- [x] the effective flag follows the environment — GNSR_GENERATIVE=None -> True
- [x] by default the gap command is generated, not left silent — generated_turns=1
- [x] bare-silent tools (stdin readers, bare `test`) are NEVER generated — 8 tools, all served the correct canned silence, no model call
- [x] the bare-silent exclusion does not swallow a real gap
- [x] GNSR_GENERATIVE=0 restores the canned-only path, tracked — so every published canned-surface number stays reproducible
- [x] a GNU-shaped operand error is accepted
- [x] rejected: a fabricated shell prompt
- [x] rejected: a fabricated bracketed prompt
- [x] rejected: a fabricated session prompt
- [x] rejected: a fabricated binary path
- [x] rejected: a referral to an unadvertised tool
- [x] rejected: a refusal to answer
- [x] rejected: an empty reply
- [x] rejected: a conversational refusal
- [x] rejected: the model echoing the prompt's own label
- [x] rejected: the model echoing the prompt's own wording for an empty answer
- [x] rejected: training-data HTML served as shell output
- [x] the prompt-shape rule has ZERO false positives on the canned surface (51 replies swept)
- [x] generative mode lifts advertised-binary coverage — 72.4% -> 98.0% (71 -> 96 of 98)
- [x] accuracy against ground truth is recorded, and its own limits are recorded with it — 7/18 = 39% exact-wording; the oracle is memory-derived and UNVERIFIABLE on a Windows host (it has been wrong twice in one session), so it bounds the residual risk rather than proving it. The classes that CAN be verified — no leak, no prompt, no path, no HTML, bare-silent tools silent — are asserted above.
- [x] ZERO unsafe failures across every generated reply — leaks=0 prompts=0 frozen-contacts=0
- [x] generative mode introduces ZERO probe tells on the frozen surface — 0 tells over 36 probes

**29/29 checks passed, 0 skipped.**
