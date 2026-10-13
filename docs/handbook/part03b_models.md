## Chapter 5.5 — The model menagerie, and why size is not the point

Every neural component in this project was chosen by measurement, and the measurements
consistently humbled the intuition that bigger is better.

### The actors

| model | role | measured behaviour |
|---|---|---|
| `bge-m3` (1024-d) | the semantic arm | top-1 20.0% on held-out technique retrieval; ~70 ms per query once addressed correctly |
| `richardyoung/qwen2.5-3b-instruct-abliterated` | the renderer | 5/5 benign renders, no refusals, ~65–685 ms warm, ~2.2 s cold; Q4, ~2 GB VRAM |
| `llama3.2:latest` | retired renderer candidate | **refused** benign render tasks when the prompt held deception vocabulary — 4/5 with one cold/refusal fallback |
| `qwen2.5-3b-instruct-abliterated` (as judge) | fidelity judge | sensitivity **0.10** on known fabrications; balanced accuracy 0.54 — below the majority-class floor |
| `gpt-oss:120b-cloud` | calibrated judge candidate | sensitivity 0.95 (one run), 0.76 (another run), 0.90/0.90/0.90 (three back-to-back); ~1.4 s latency |
| `nemotron-3-super:cloud` | calibrated judge candidate | sensitivity 0.90, specificity 0.88; ~3.5 s |
| Ternary-Bonsai-2-27B | deferred SLM arm | 432 s per 90 items in an early trial — **off the interactive path entirely** |

### What the menagerie teaches

**1. Role fit beats raw capability.** The same family (Qwen 2.5, 3B) is an acceptable
renderer and a blind judge. Rendering asks for fluent local phrasing of text you provide;
judging asks for global discrimination ("would a real host ever say this?"). The 3B model
does the first and cannot do the second — and nobody knew that until the judge was measured
on inputs whose answers were known by construction (Chapter 12).

**2. Safety tuning is a behaviour, not a feature.** llama3.2's refusal on benign tasks was
not a bug in llama3.2; it was the policy-gradient-tuned refusal behaviour firing on the
*vocabulary* of deception. Two fixes were possible — prompt gymnastics ("do not say the
trigger words", which worked: ~0% → 5/5 success) or a model without the mapping (the
abliterated Qwen, which removes the problem rather than routing around it). The second
shipped. The general lesson: **what a small model will not do is as much a property of its
tuning as of its weights.**

**3. A cloud model is a shared remote service, so its scores are distributions.** The
120B judge measured 0.95 in one sitting and 0.76 in another, then 0.90/0.90/0.90
back-to-back. A single-run score from a cloud endpoint is a sample, not a property; every
reported judge figure is now a range across repeats, and the gate checks that the spread
does not straddle the floor.

**4. Latency is a role constraint, not a nicety.** A 27B model at 432 s per 90 items is
fine for an overnight batch and useless in a per-command loop; a 3B at ~0.7 s warm is fine
for rendering and useless for judging. The interactive budget here is ~75 ms for the whole
pipeline, and only the deterministic path fits it.

**5. The models share a GPU with everything else.** The 8 GB RTX 4060 hosts the renderer,
the embedding server, *and* the OpenViking memory stack's models (its embedding index, its
VLM, its query planner all route through the same Ollama). `keep_alive` on the renderer is
set to 5 minutes so it yields VRAM between turns. On a shared box, "the model is fine" and
"the model is loaded" are different states, and only one of them is visible in a latency
measurement you did not warm up first.

### The division of labour this project lands on

The deterministic core interprets; the small model phrases; the big models audit. That
inversion of the usual LLM-honeypot pattern (where the model *is* the responder) is the
project's architectural claim, and every chapter of Part II is an elaboration of it.
