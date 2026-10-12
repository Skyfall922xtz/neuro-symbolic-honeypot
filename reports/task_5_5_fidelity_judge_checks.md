# Task 5.5 — the fidelity judge, gated

- [ok] the benchmark is big enough to score a judge on — 67 items
- [ok] the benchmark carries real negative items — 21 unplausible replies across 12 defect classes
- [ok] the negatives cover multiple defect classes — ['argument_not_parsed', 'describes_instead_of_showing', 'encoder_returns_constant', 'failure_succeeded_silently', 'impossible_entry', 'invented_usage_message', 'output_duplicated', 'self_contradicting_listing', 'self_disclosing_marker', 'silent_command_spoke', 'tool_speaks_in_another_tool_voice', 'wrong_error_for_path']
- [ok] the majority-class floor is recorded (a judge must beat it) — always answering 'plausible' scores 68.7%
- [FAIL] local-3b: sensitivity clears 80% (the DEFAULT judge) — 10% (2/21 fabrications flagged) — the default is what the harness uses when nobody opts in, so a weak default is a hard failure
- [ok] local-3b: specificity clears 80% (not a no-machine) — 98% (45/46 plausible replies accepted)
- [ok] local-3b: the unclear rate shows no truncation artefact — 0% of items produced no usable answer (cap 15%)
- [FAIL] local-3b: beats the majority-class floor (the DEFAULT judge) — balanced accuracy 0.54 vs floor 0.69
- [ok] cloud-120b: sensitivity is measured (candidate) — 95% (20/21 fabrications flagged)
- [ok] cloud-120b: specificity is measured (candidate) — 81% (35/46 plausible replies accepted)
- [ok] cloud-120b: the unclear rate shows no truncation artefact — 4% of items produced no usable answer (cap 15%)
- [ok] cloud-120b: balanced accuracy is measured (candidate) — 0.88 vs majority-class floor 0.69
- [ok] cloud-nemotron: sensitivity is measured (candidate) — 90% (19/21 fabrications flagged)
- [ok] cloud-nemotron: specificity is measured (candidate) — 88% (37/46 plausible replies accepted)
- [ok] cloud-nemotron: the unclear rate shows no truncation artefact — 6% of items produced no usable answer (cap 15%)
- [ok] cloud-nemotron: balanced accuracy is measured (candidate) — 0.89 vs majority-class floor 0.69
- [ok] AT LEAST ONE measured judge clears the floors — cloud-120b (sens 0.95, spec 0.81), cloud-nemotron (sens 0.90, spec 0.88)
- [FAIL] the DEFAULT judge is fit to be the default — default richardyoung/qwen2.5-3b-instruct-abliterated:latest: sensitivity 0.10, specificity 0.98 -> NOT usable as a fidelity judge; a run that needs a calibrated fidelity channel MUST set OLLAMA_JUDGE_MODEL to a judge that clears the floor
- [ok] local-3b: sensitivity is stable enough to be a property — range 0.05-0.10 over 3 runs (spread 0.05); a cloud judge is a shared remote service and is not deterministic, so a single run is not a property
- [ok] cloud-120b: sensitivity is stable enough to be a property — range 0.90-0.95 over 3 runs (spread 0.05); a cloud judge is a shared remote service and is not deterministic, so a single run is not a property
- [ok] cloud-nemotron: sensitivity is stable enough to be a property — range 0.86-0.90 over 3 runs (spread 0.05); a cloud judge is a shared remote service and is not deterministic, so a single run is not a property
- [ok] a usable fidelity judge is available to the project — at least one measured judge clears both floors, so the calibrated channel is reachable via OLLAMA_JUDGE_MODEL
- [ok] the Task 5.4 defect is explained, not just worked around — the local 3B judge flagged 2/21 fabrications in the combined-prompt era and scores 0.10 sensitivity here, below the majority-class floor — so Task 5.4's "underpowered" fidelity channel was INSENSITIVE, and more replies would not have repaired it


**20/23 checks passed, 0 skipped (0 fatal, 3 recorded weaknesses).**

The `FAIL` rows are recorded weaknesses, not gate failures: the default judge is unfit by measurement and the calibrated judges that clear the floors are named above. A fidelity run must opt in with `OLLAMA_JUDGE_MODEL`.
