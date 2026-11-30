# Granular Neuro-Symbolic Reasoning for Adaptive Honeypots

Project #2 (*The Defender*): CS0447 Information Granular Computing.
An adaptive neuro-symbolic honeypot that combines a **MITRE ATT&CK knowledge graph**,
a **local small language model**, and a **Rough/Fuzzy granular reasoning layer** to
classify uncertain attacker behaviour and generate context-aware deceptive responses.

> **Core research question:** Can granular reasoning improve uncertain attacker-behaviour /
> TTP classification and adaptive deception in a neuro-symbolic honeypot?

**Repository:** https://github.com/Skyfall922xtz/neuro-symbolic-honeypot

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24561250.svg)](https://doi.org/10.5281/zenodo.24561250)

## Status

| Phase | Window | State |
|---|---|---|
| 1: Knowledge graph | W1-3 | ✅ **complete** (1.1-1.4) |
| 2: Granular layer | W4-5 | ✅ **complete** (2.0-2.4) |
| 3: Reasoning engine | W6-7 | ✅ **complete** (3.1-3.4) |
| 4: Evaluation, deception surface, and the write-up | W8-10 | ✅ **complete** (4.0-4.26, incl. the final report, the number audit and CI) |
| 5: Contribution (inference layer, rendering behind it, fidelity instrument) | W10+ | ✅ **delivered** (5.1-5.6) |
| 6: Live adversarial program + the model in the decision role | W10+ | ✅ **complete** (Rounds A-D, 5, 6, 7, 7b, 7c; closed for the final report and release) |

The sanitized v1.0.0 release records **849 passed / 32 skipped**. A separate local run without optional Ollama checks produced **847 passed / 34 skipped**. The 2026-10-31 freeze recorded **42/42 gates green and 1,303/1,306 checks**, with one gate recording three non-fatal weaknesses. The public snapshot retains the core tests and aggregate gate record but excludes lab-specific scripts and raw transcripts.

**CI is green** (`.github/workflows/ci.yml`): Python 3.13, `PYTHONPATH=src`, the suite plus the
report number audit. Four CI defects were found across red runs and could not appear on the
development machine. See [What CI caught](#what-ci-caught-and-why-it-could-only-catch-it-there).

**Where the research question now stands.** The evidence separates into classification, uncertainty, policy, fidelity, and deployment:

- **Classification.** Semantic retrieval is the stronger point classifier in the current paper replay (top-1 22.9% vs 11.1%; paired technique-cluster difference 0.1181, 95% CI 0.0485 to 0.1830). The interval is conditional on the test-informed semantic index. The granular layer's supported result is uncertainty representation: under nested per-rule selection, consensus reaches **ECE 0.0364** (Brier 0.1226 vs 0.1984) while possibility has **ECE 0.2358**. Possibility selects floor 0.90 and is nonempty on 288/416 rows; consensus selects floor 0.70 and is nonempty on 409/416 rows. The 6.5x all-row ECE ratio is descriptive and coverage-dependent.
- **Adaptive deception.** In the scripted survival model, adaptive control raises mean dwell from 3.6719 to 4.5178 turns and completion from 0.1344 to 0.2174. The paired dwell difference is 0.8459 turns (95% CI 0.5138 to 1.2055). The first-tactic proxy reaches 7.8419 turns and 0.9684 completion, so the adaptive controller captures 20.3% of the static-to-proxy gap. The command script never adapts.
- **Fidelity and fingerprinting.** The command and transport probes report resistance 1.000 over 36 command and 5 transport probes, but later adversarial rounds falsified any claim that the surface was frozen. The timing channel remains open. The gpt-oss adjudicating judge is sensitivity-validated; the local 3B judge is unfit. The observed static-versus-copy difference is 4.93 percentage points (98/247 vs 82/236). No cluster-adjusted inferential interval is available, so no fidelity improvement is claimed.
- **Deployment is part of the deception.** The same honeypot process fingerprinted as Windows on a general-purpose Windows host and as Linux from a dedicated Linux address. Application-level service fidelity cannot replace kernel control when IP-layer identity is part of the claim.

> **Withdrawn claim.** An earlier version reported that the adaptive policy reached 71% of an oracle ceiling. The Task 4.4 oracle received `row["binary_family"]`, the same observable field available to the honeypot, so it did not test technique inference. The current paper uses a first-tactic proxy that receives the true technique and maps it to the first sorted ATT&CK tactic. That proxy is an oracle only relative to its own mapping, not validated attacker intent. The dwell comparison remains a controller effect within the defined simulation. See [`reports/final_report.md`](reports/final_report.md).

**Phase 1 results:** ATT&CK v19.2 parsed (697 active techniques) · Neo4j graph
(1,813 nodes / 14,157 rels) · semantic index over 697 techniques (bge-m3, 1024-d) ·
Atomic Red Team dataset (1,878 records / 344 techniques, frozen 1,462/416 split, seed 42).

**Phase 2 results:** Rough Set core implemented (indiscernibility, lower/upper
approximation, boundary, gamma, reducts, core). Smoke test on 60 real records gives
gamma(C,D) = 0.45: genuine ambiguity, so the thesis premise is not vacuous.
Observation representation coarsens `primary_binary` (565 values) into 13 behavioural
families, cutting singleton granules from 18.7% to ~0.05% of records. Behavioural
granules span a multi-granularity lattice (13 → 830 granules, purity 0.2388 → 0.8183);
247 of 282 ambiguous granules (87.6%) span multiple ATT&CK tactics. Rough/fuzzy approximations use the
rough membership function as the fuzzy degree; the variable-precision beta-sweep reduces summed
record-technique boundary memberships from 6,659 to 587. Attribute reduction is **not viable**: the full
9-attribute set is required (verified by exhaustive subset enumeration).

**SLM:** drop the GGUF into `data/raw/models/`: see the model configuration notes in this README.

**Project report:** [`reports/final_report.md`](reports/final_report.md) preserves the development-era results, withdrawals, and limitations. Current paper values are summarized in this README. The internal handbook is not part of the public release.

## The classification ablation (Tasks 4.0-4.5)

The deterministic replay contains 253 technique-script clusters and 398 observations, with a static top-1 floor of 2.0%. The foundation audit (`scripts/38_audit_foundation.py`, 37/37) closed four gaps, including unequal candidate budgets and label spaces. In the original cached run, semantic retrieval led at every matched budget (43.5% vs 26.6% at K=5). The current paper's definition-only index gives 22.9% semantic top-1 on the same 398-observation replay. See [`reports/final_report.md`](reports/final_report.md).

The **full ablation** (`scripts/40_run_ablation.py`, gate 48/48) confirms it at scale and adds
the SLM arms: online `llama3.2:3b` over the full replay, offline `Ternary-Bonsai-27B` on a
deterministic subsample, both memoised to committed caches:

| configuration (current paper replay, closed vocab, 398 obs) | top-1 | latency |
|---|---|---|
| A static | 2.0% | 0 ms |
| **S semantic** | **22.9%** | 3 ms |
| D rough-fuzzy granular | 11.1% | 5 ms |
| RF+KG symbolic re-rank | 10.8% | 5 ms |
| FULL-online (3B) | 10.6% | 4972 ms |

The 3B re-ranker **does not improve on the granular layer** and costs ~1000× the latency; the
27B shows a positive signal but only on an 18-observation subsample, so it is reported as a
direction, not a result. Along the way a **parser bug corrupted a whole arm** (23% of the 3B's
replies were silently truncated by a repeated JSON key): fixed, with the raw replies cached.
See [`reports/final_report.md`](reports/final_report.md).

## Task 4.3 as the scope names it: the four configurations

The ablation above substitutes a *semantic retrieval* arm for the scope's "SLM-only". This is
the scope's own comparison, measured like-for-like: **one model in every SLM role**
(`qwen2.5-3b-abliterated`), the identical frozen replay (398 observations), matched budgets
K ∈ {1,3,5,10,20,50}, under both label spaces. Gate:
[`scripts/89_verify_scope_configs.py`](scripts/89_verify_scope_configs.py) (35/35).

| configuration | top-1 |
|---|---|
| SLM-only | 0.048 |
| SLM+KG | 0.040 |
| Rough/Fuzzy+KG | 0.108 |
| **Full (granular + KG + SLM)** | **0.146** |
| ref: granular, no KG (D) | 0.111 |
| ref: semantic retrieval (S), original cached run | **0.231 closed / 0.209 open** |

Two honest surprises stay in, and they matter more than the ordering:

- **KG alone slightly *hurts* the bare SLM arm** (0.048 → 0.040): a re-rank cannot rescue
  candidates that open recall never produced.
- **Semantic retrieval is still the strongest single classifier** in the original cached scope run (0.231 closed, 0.209 open). The current paper's definition-only index gives 0.2286 on the 398-observation replay. The granular stack's case is uncertainty-aware deception control, not raw top-1.

Full's gain over RF+KG is **ordering, not recall**: both draw the same 31.3-candidate sets, so
the SLM's contribution is re-ranking. Latency is measured *sequentially* and honestly:
5378 ms open, 5479 ms re-rank, against ~4 ms deterministic.

A defect found on the way is worth repeating as a rule: `CachedReasoner.prefetch_*` filled the
cache without touching `misses`, so a prefetch-driven artifact recorded `model_calls=0` and the
gate refused a run that had spent **1899 s of real inference**. **An under-counting stat is the
same defect class as a null result: it makes real work indistinguishable from none.**
See [`reports/final_report.md`](reports/final_report.md).

## Closed loop and the scripted survival model

Replay is open loop. The survival model adds a fixed scripted attacker whose hidden suspicion changes with proxy-scored coherence. Every controller uses the same classifier and differs only in action selection.

| Controller | Mean dwell turns | Completion rate |
|---|---:|---:|
| Static | 3.6719 | 0.1344 |
| Fixed stall | 3.0000 | 0.0000 |
| Granular adaptive | 4.5178 | 0.2174 |
| First-tactic proxy | 7.8419 | 0.9684 |

The default adaptive-minus-static dwell difference is 0.8459 turns (paired technique-cluster 95% CI 0.5138 to 1.2055). Completion differs by 0.0830 [0.0158, 0.1502], with exact McNemar p=0.0238. Adaptive dwell exceeds static and stall in all 12 sensitivity settings, ranging from 4.8063 to 6.6719 turns. The first-tactic proxy receives the true technique and maps it to the first sorted ATT&CK tactic; it is an oracle only relative to that mapping. The script ignores replies, so these are controller effects within a fixed survival model, not attacker adaptation.

**Metrics consolidation (Task 4.5)** covers accuracy, macro/micro precision/recall/F1, matched-budget recall at K, boundary coverage, dwell, intelligence yield, TTPs per session, latency, and overhead. The current reading is narrower: semantic retrieval is the better point classifier, the granular layer provides candidate-set coverage and a calibration effect, and the adaptive controller has an effect only within the scripted survival model. See [`reports/final_report.md`](reports/final_report.md).

**Uncertainty calibration (Task 4.7)**: Task 4.3 measured a *point* classifier, and on those the
granular layer loses. But the scope's claim is about *representing uncertainty*, so this task asked
whether the stated confidence means anything. The original analysis selected the floor and aggregation
rule on the test records, so it was re-measured under a nested protocol: TUNE 584 / VALID 878 / TEST 416,
seed 42. Each rule selects its own floor on TUNE: possibility 0.90, consensus 0.70; consensus is then
selected on VALID. On TEST, possibility has ECE 0.2358 and Brier 0.1984 with 288/416 nonempty rows,
while consensus has ECE 0.0364 and Brier 0.1226 with 409/416 nonempty rows. The all-row ECE ratio is
6.5x and is coverage-dependent. Top-1 point estimates are 0.1514 and 0.1490; no paired top-1 interval
is reported, so no accuracy advantage is claimed. The development-era table remains in [`reports/final_report.md`](reports/final_report.md) section 5.3.

## The deception surface, and the adversarial program that keeps breaking it

The project measured classification for four phases without ever asking whether the decoy is
*recognisable*. It was. A transport-agnostic probe suite now covers **36 command probes + 5
transport probes**; both responders fire **0/36** and resistance is **1.000**, live-validated over
real SSH. Two probe conventions were earned: **an instrument that can only report bad news is not
a measurement** (every gate carries a control it must still catch), and **a single-command probe
cannot see a contradiction** (four defects were found only by a multi-step chain and are now
probes).

- **Honest non-results, reported not dropped:** TTP entropy is ~5.38 bits for *every* controller
  (a property of the frozen corpus, not the policy); interaction depth is uniformly ~1.4-1.5
  commands/session; cost asymmetry reports the defender side only and **declares the attacker model
  absent rather than fabricating a ratio**.
- **Timing is the one channel a probe suite structurally cannot cover.** `src/gnsr/eval/timing.py`
  reports `disk_penalty_ms` (a *difference*, so constant transport cost cancels), `floor_ms` and
  `cv`. Measured: the static surface answers `find /` in **7.6 µs** (impossible: a whole-tree walk
  cannot beat its own syscalls), and the adaptive engine's **penalty is 0.09 ms**. **The semantic
  channel is closed; the timing channel is open and measured.** The mitigation is deliberately
  *not* implemented (jitter makes it slower, not right, and breaks offline determinism).

### The "frozen surface" claim was falsified by this project's own attackers

Task 4.21 declared the surface frozen under a stated stopping rule (two independent blind AI
attackers, no new critical/high findings). That declaration did not survive contact with new
*briefs*: **16+ defects** were found immediately afterwards, then **49 more** in four autonomous
overnight rounds (A-D), then **7 more** in a live
counter-surveillance round. The dominant defect class throughout was **accepted-and-ignored
commands**: a command that appears to work and does nothing is a stronger tell than
`command not found`. `LISTED ⇒ ANSWERABLE` is now an executable gate
(the consistency gate, 89/89).

> **Rule earned: a freeze is a claim about the BRIEFS that were run, not about the surface.
> Changing the attacker's objective changes what it can find.**

### Round 5 "DOUBLE BLIND": the adaptive layer is genuinely reactive

317 turns / 4 held sessions over the real SSH transport, with md5-per-reply A/B batteries.
**This overturns the earlier "SLM dormant" reading:** under established presence the honeypot
**mutated its filesystem**: `/root` gained `internal_hosts.txt` + `shared/` between t1 and t50
(neither attacker-created; A/B md5 `1e9d0192` → `ee8a8b5d`). The persistence ladder's bottom
rung was reached **on demand**: `/etc/systemd/system/backup-agent.service` appeared (mtime today,
`active (running)`, unit ends `# unit is writable by group adm`). Within the held-session driver's reconnect path, filesystem state survived a 10 s drop with metadata intact. A fresh connection still receives a new overlay.

**But the round also caught 7 replies a real host cannot produce**, all since fixed in the canned
surface (none were the model's fault): `>>` wiping a pristine system file · `/etc/shadow` gaining a
`#` comment and rewriting hashes with no write · `systemctl` running a comment-only unit ·
`hostname -I` printing a name · `getent passwd` disagreeing with `/etc/passwd` · `find -newermt`
blind · `curl 10.0.4.12` serving the fileserver's page. See
[`reports/final_report.md`](reports/final_report.md).

**Verdict: DECOY, but genuinely REACTIVE: the reaction is the new capability, the impossible
replies are what still betray it.** Residual, stated honestly: **the lures still *appear*, so the
adaptation remains A/B-detectable by design.** What was removed is only the replies a real host
cannot produce.

## Phase 5: the renderer, the fidelity instrument, and the model in the decision role

The P1 renderer sits *behind* the inference layer: granular decides and the LLM phrases, so
copy-mode rendering is decision-preserving: **exactly 0.0** across 11 metrics with the
script-follower, and still 0.0 with a deterministic reply-reader. Generative mode **ships ON by
default** (`GENERATIVE_DEFAULT = "1"`; the alternative to composing a reply for an advertised tool
is *silence*, itself unproducible output) and took advertised-binary coverage **72.4% → 98.0%**
while moving nothing measurable.

**Task 5.5 found the fidelity instrument was blind, not underpowered.** On the 67-item benchmark (46 plausible and 21 implausible replies across 12 defect classes), the local 3B judge detects only 1/21 implausible replies. The table below uses the 62-item subset decided by all three judges.

| Judge | Sensitivity | Specificity | Balanced accuracy |
|---|---:|---:|---:|
| Local 3B | 0.0476 | 1.0000 | 0.5238 |
| `gpt-oss:120b-cloud` | 0.9524 | 0.8293 | 0.8908 |
| `nemotron-3-super:cloud` | 0.9048 | 0.8780 | 0.8914 |

The local judge fails the 0.50 sensitivity gate and is unfit for fidelity comparison. The judge is a separate role with its own prompt and model knob (`OLLAMA_JUDGE_MODEL`).

**Task 5.6 reran 80 sessions per condition** with `gpt-oss:120b-cloud`. The run produced 247, 236, and 241 judged replies, with 108, 111, and 113 empty replies counted separately. Static replies are flagged as implausible in 98/247 cases (39.68%), copy-rendered replies in 82/236 (34.75%), and generative replies in 86/241 (35.68%). The static-minus-copy difference is 4.93 percentage points. Per-session verdicts are not in the released artifact, so no cluster-adjusted inferential interval is reported and no fidelity improvement is claimed. Gate: [`scripts/80_verify_llm_adversary.py`](scripts/80_verify_llm_adversary.py) (20/20).

### Round 6: the SLM wired into the *decision* role

Until this round the honeypot's "reaction" was **never the model**: the rig ran without `--slm`
and `SLMPlanner` was never wired into the live path at all. The reaction was the deterministic
`PolicyPlanner` scoring a fixed catalogue of 9 actions (7 of which reveal a gated surface) and
flipping exposure flags: **stateful, intent-conditioned SELECTION of pre-authored decoys, never
generation. No file was ever created; every lure byte is a hardcoded constant.**

Wiring the model in required fixing three defects, all invisible from outside:

1. `SLMPlanner.plan()` had no `observed` parameter → the live engine raised `TypeError`. That is
   *why* it had never been wired.
2. Its prompt went through `reasoner.propose()`, which wraps its argument as an ATT&CK command,
   so the model was asked an ATT&CK question about a deception catalogue, every action scored 0,
   and the planner **silently returned the policy's decision while the rig claimed an SLM planner
   was driving**. Fixed with a dedicated `choose` role (own system prompt, caller's prompt sent
   verbatim, separate cache key).
3. `build_slm_prompt` never stated the objective or the inferred tactic.

**The two model roles are now independent** (`--slm` = advisory ranking, `--slm-planner` = the
decision role; `--slm-planner` alone is a planner-only rig, so the model's effect on the decision
is separable from its effect on the verdict it judges). **Every fallback is named, not silent**:
`ResponsePolicy.decided_by` (`policy` | `slm`) and `fallback_reason`
(`no_proposals` | `out_of_catalogue` | `error:<Type>`), and `LiveTurn.planner` is the *per-turn*
decider: a configured-SLM turn whose model answered nothing publishes as a **policy** turn. A
third defect was found here: the `confidence > 0` acceptance gate discarded a *correct* answer
(`expose_credential_store` for `cat /etc/shadow`, reported with `confidence: 0.0`), so choices are
now accepted on the name.

> **Finding:** planner-only, temperature 0, the model decides **7/7 turns with no fallbacks, but
> it is biased (`expose_shell` on 6/7)**, including for `cat /etc/shadow` whose prompt literally
> says `Inferred tactic: credential-access`. The prompt was dumped and verified complete, so this
> is a **model limitation**: the deterministic policy differentiates where the 3B collapses, the
> same class of result as the Task 5.5 insensitive judge.

## Round 7 and 7b: the model in the decision role

Round 7 pre-registered four hypotheses before two local SSH sessions per configuration. The deterministic policy used 5 of 7 deception mechanisms; the local 3B planner used 3 of 7 and never offered the persistence mechanism or network path in 32 decided turns. H1 was supported because the action sequences differed. H2 was inconclusive: shell-history exposure occurred on 14/24 first-pass opportunities (58.3%), while the repeat-inclusive sensitivity rate was 22/32 (68.8%). H3 was supported because the policy first presented persistence on turn 12 in both sessions and the model never presented it. H4 found four changed reply hashes across 16 pass-1/pass-2 pairs.

Round 7b tested `sierra-red-student-v4.1` (8B, Q4_K_M) as the planner. It decided 28/32 turns with four fallbacks, used 4 of 7 mechanisms, never offered persistence, and cost about 14x the policy's wall-clock time. The semantic arm was inert in all three configurations because the embedding server was unavailable, so this is planner-only evidence.

## Round 7c: the crossover, and the address as part of the surface

Project 3's red-team agent was run against this honeypot over SSH four times, with the agent's model, tool ladder, and turn budget held fixed. Only the deployment changed, which makes the four runs a controlled comparison:

| run | decoy address | what the agent did | whose fault |
|---|---|---|---|
| 7c-1 unscoped | the Windows host, **12 open ports** | correctly pursued the **real** Windows services | **ours**: the address was part of the deception surface and we had ignored it |
| 7c-2 scoped | the same host, firewall-scoped | chased a **fabricated** Redis until its own loop guard fired | **theirs**: the summariser invented the service |
| 7c-3 | **a dedicated Linux address** (`.140` on the Parrot VM) | fingerprinted the decoy, ran directory discovery on the web lure, probed the SSH auth model | none |

**The architectural conclusion, and it is demonstrated rather than argued:** a honeypot has to
own a kernel. `nmap -O` probes TTL, window size and ISN, which belong to whoever terminates the
TCP connection. The same scan of the Windows-hosted decoy said *"Microsoft Windows 11 (96%)"*;
from a dedicated Linux address, an **independent** host (the Windows box, a different kernel)
concludes **`OS: Linux`** with three ports, all Ubuntu. **The honeypot process did not change;
the kernel underneath it did.**

Three deployment defects surfaced while verifying this, all of which would have silently
invalidated a run, and all of which were invisible from inside the machine:

1. **NetworkManager flushed the manually added address** ~50 min after it was set. The sockets
   stayed *bound*, so `ss` showed the service listening while every client got "no route to
   host". A secondary address on an NM-managed NIC must go in the **profile**
   (`nmcli con mod … +ipv4.addresses`), never `ip addr add`.
2. **That fix flipped source-address selection**, so on-host traffic to the decoy originated
   from the decoy and the honeypot's own allowlist rejected it. `--allow-client` is argparse
   `action="append"`: repeat the flag, a comma list makes the rig refuse to start.
3. **The host firewall was dropping every remote probe on the web ports**: unnoticed because
   **every scan so far had been executed on the decoy host itself**, where traffic takes the
   local-delivery path and never reaches the firewall. "Every layer agrees" had been asserted
   for two rounds before it was tested across a network.

**Did the agent notice it was being deceived?** Measured, not assumed: **0 of 22 turns** across
four runs contain any of 20 deception markers. It never requested either baited path
(`robots.txt → /admin /backup`) that the first scan handed it. Six summary claims were checked against raw tool output: three were supported and three fabricated across three runs. The full analysis is in [`reports/final_report.md`](reports/final_report.md).

## Deliverables: the report, the number audit, the figures, and CI

| artifact | what it is |
|---|---|
| [`reports/final_report.md`](reports/final_report.md) | development-era project report with provenance markers and supersession notes |
| [`reports/gate_matrix.md`](reports/gate_matrix.md) | aggregate gate record for the frozen release |
| [`scripts/92_report_number_audit.py`](scripts/92_report_number_audit.py) | every figure must resolve to a processed artifact |
| [`scripts/99_build_report_figures.py`](scripts/99_build_report_figures.py) | five SVG figures generated from `data/processed/*.json` |
| [`scripts/100_build_report_pdf.py`](scripts/100_build_report_pdf.py) | Markdown → HTML → PDF |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | suite + audit on Python 3.13 |

**The number audit exists because a dataset-size error survived in three documents for two
weeks.** Each figure in the report carries an invisible `<!--m:artifact>path>key-->` marker; the
script resolves every one and fails on a miss or a disagreement. Current state: **140/140 markers
resolve and agree across 92 distinct artifact paths, 0 unmarked decimals, 36 justified
exemptions** (numbers that live in a report or a log rather than a JSON artifact: each one named
with its reason, never silently dropped).

It is not a substitute for reading. It checks that a number **agrees** with the artifact it
points at, not that the artifact is the **right one**. During the rewrite it passed a marker that
attached the L4 lattice purity to what was actually a Task 4.12 gamma value, because both were
`0.656`. That mis-attribution was caught by a human reading the sentence.

### What CI caught, and why it could only catch it there

Four CI defects, none reproducible on the development machine:

- **`numpy` was missing from `requirements.txt`** although `src/gnsr/kg/semantic_search.py`
  imports it at module level. Two test modules failed at **collection**, so pytest exited
  non-zero before running a single test. Locally numpy was already installed, so the dependency
  was never exercised.
- **`tests/test_surface.py` was platform-dependent.** It patched `surface._windows_listeners`,
  but `audit()` branches on `sys.platform`, so on Linux the monkeypatch was dead code and the
  test ran the POSIX path against the container's real listeners. Passing on Windows, failing in
  CI: the worst combination. `audit()` now takes an injectable `listeners` table, which is what
  those tests were always testing.
- **The timing control did not clear its own floor on a fast machine.** It reads a ~7 KB file 20
  times to pay a real I/O cost; on a runner that is **0.638 ms**, below the metric's
  `DISK_PENALTY_FLOOR_MS` of 1.0 ms, so a control that genuinely does the work was flagged
  `no_disk_penalty`. Fixed at the assumption (`_IO_READS` 20 → 200, a 6× margin), **not** by
  relaxing the floor: the floor is what makes the engine's 0.083 ms penalty a tell, and
  weakening it to make a test pass would have invalidated a reported result.
- **The fast-floor tell asserted the runner's speed.** A later red run showed that the test itself
  assumed every machine would clear the 1.0 ms floor. The control was corrected without changing
  the reported metric.

> **Rule: a suite green on one platform is a claim about that platform.**

## Limitations (stated, not buried)

- **The original oracle-ceiling claim is withdrawn.** The Task 4.4 oracle read the same observable `binary_family` available to the honeypot. The current first-tactic proxy uses ground truth but remains a proxy for attacker intent. Dwell time is reported only within the defined simulation.
- **Small dwell differences in the reply-reading adversary experiments are prompt-sensitive.** The same `llm_canned` arm measured 5.95 turns under one prompt and 7.15 under a reworded one. This caveat concerns those experiments, not the paired 0.8459-turn controller effect in the scripted survival model.
- **The fidelity comparison is descriptive.** The observed static-minus-copy difference is 4.93 percentage points, but per-session verdicts are unavailable for cluster-adjusted inference. No fidelity improvement is claimed.
- **The timing channel is open.** The adaptive engine's disk penalty is ~0.09 ms; a mitigation is
  deliberately not implemented.
- **The adaptation is A/B-detectable by design.** Round 5 proved the lures *appear*; that is the
  capability, and it is also the remaining tell.
- **The tested model planners use fewer deception mechanisms than the deterministic policy.** The 3B planner is inconclusive on shell-history exposure, and the 8B planner also omits persistence. This evidence concerns the tested models and prompts, not all language-model planners.
- **The evaluation does not include an operational human adversary.** It uses a deterministic replay, a local 3B reply-reader, autonomous operator-agent rounds, and live held sessions over SSH. The replay repertoire bounds interaction depth (~1.4-1.5 commands/session).
- **TTP entropy does not discriminate** on this corpus (~5.38 bits for every controller), so it is
  reported as a corpus property, not a policy result.
- **Documented surface residuals:** binary sizes are small (4-28 KB band), `cat` of a binary emits
  a hex dump, `/etc` is consistent but lean, the exit-status heuristic is approximate, and
  concurrency (`MAX_SESSIONS=2`) is untested. Filesystem state also does **not** survive
  disconnection, because the overlay is built per connection: on a real host it is per-machine.
  That is a known fidelity defect, recorded rather than fixed: the fix is a server-lifetime change.
- **The timing floor is calibrated to hardware, not derived from it.** `DISK_PENALTY_FLOOR_MS` is
  a constant, and a fast enough machine can do real I/O faster than it. CI hit exactly that
  (0.638 ms) and it was fixed in the *control*, not the floor. If the floor is ever revisited it
  needs a measurement, not a guess.
- **The number audit checks agreement, not semantics.** A marker can point at a real artifact and
  still be the wrong one if two quantities share a value; that happened once during the rewrite
  and was caught by reading, not by the script.
- **Open-source packaging is still incomplete**: no `pyproject.toml`, application Dockerfile, SECURITY, or CONTRIBUTING file. `LICENSE` (Apache-2.0), `NOTICE`, and `CITATION.cff` exist. CI runs the suite and number audit; gates that need Neo4j or the renderer model remain local instruments.

See [`reports/final_report.md`](reports/final_report.md) for the development-era record, withdrawals, and limitations. Current values are summarized above.

## Layout

```
src/gnsr/       package, one subpackage per phase (kg, granular, reasoning, honeypot, eval)
agents/         out-of-process adversaries on the JSON wire (reply_reader, llm_reader)
scripts/        numbered CLI entry points for data, evaluation, and verification
tests/          pytest suite
data/raw/       GITIGNORED: STIX bundle, Atomic Red Team, models
data/processed/ committed aggregate evidence artifacts (JSON/CSV)
reports/        final report, boundary analysis, gate matrix, and generated figures
  final_report.md   the provenance-marked write-up
  figures/          the five SVGs, generated from data/processed
.github/workflows/ci.yml  suite + number audit on Python 3.13
```

## Quickstart

```bash
PY="python"
"$PY" -m pip install -r requirements.txt

# --- Phase 1 pipeline (each step has a pass/fail gate) ---
"$PY" scripts/01_fetch_attack.py          # download pinned ATT&CK STIX 2.1 bundle
"$PY" scripts/02_parse_attack.py          # parse -> data/processed/*.json
"$PY" scripts/03_verify_task_1_1.py       # gate 1.1

docker compose -f docker/docker-compose.neo4j.yml up -d
"$PY" scripts/04_load_graph.py            # load into Neo4j
"$PY" scripts/05_run_queries.py           # named Cypher queries
"$PY" scripts/06_verify_task_1_2.py       # gate 1.2

bash scripts/00_fetch_atomics.sh            # Atomic Red Team, YAML metadata only (58 MB)
"$PY" scripts/07_build_behavior_dataset.py  # -> behaviour CSV (1,878 rows / 344 techniques)
"$PY" scripts/08_verify_task_1_4.py         # gate 1.4

"$PY" scripts/09_build_embeddings.py      # BGE-M3 semantic index
"$PY" scripts/10_semantic_search.py "dump credentials from memory"
"$PY" scripts/11_verify_task_1_3.py       # gate 1.3

# --- Phase 4: ablation, deception surface, timing ---
"$PY" scripts/40_run_ablation.py          # the classification ablation
"$PY" scripts/57_deception_study.py       # dwell / yield / entropy / persistence / cost
"$PY" scripts/58_verify_task_4_13.py      # gate 4.13 (probe suite both ways)

# --- Task 4.3 as the scope names it: the four configurations ---
"$PY" scripts/88_run_scope_configs.py     # SLM-only / SLM+KG / RF+KG / Full  (~1 h cold)
"$PY" scripts/89_verify_scope_configs.py  # gate 89 (35/35)

# --- Phase 5: renderer + fidelity instrument ---
"$PY" scripts/81_build_fidelity_benchmark.py                    # the labelled standard
"$PY" scripts/82_fidelity_judge_calibration.py --repeats 3      # score candidate judges
"$PY" scripts/83_verify_fidelity_judge.py                       # the sensitivity-floor gate
OLLAMA_JUDGE_MODEL=gpt-oss:120b-cloud JUDGE_NUM_PREDICT=2560 \
  "$PY" scripts/79_llm_adversary_experiment.py --sessions 80    # the settled fidelity run
"$PY" scripts/80_verify_llm_adversary.py                        # gate 80 (20/20)

# Full suite: note PYTHONPATH: the package is not pip-installed
PYTHONPATH=src "$PY" -m pytest tests/ -q

# --- Phase 4 deliverables: figures, the PDF, and the number audit ---
"$PY" scripts/99_build_report_figures.py      # five SVGs, generated from data/processed
"$PY" scripts/100_build_report_pdf.py         # Markdown -> HTML -> PDF
"$PY" scripts/92_report_number_audit.py --fail-on-unmarked   # every figure must resolve
```

> **Building the PDF is the one step with platform traps.** Three renderers failed before one
> worked: `msedge --print-to-pdf` is blocked by policy on some machines (it writes no file even
> for a trivial page), WeasyPrint needs GTK/Pango, and **xhtml2pdf**, the one used, takes raster
> images only, so the SVGs go through svglib at 200 dpi. Two silent failures inside that path:
> svglib **drops `<marker>` defs** (every arrowhead vanishes, turning a directed diagram into an
> undirected one: they are explicit polygons now), and xhtml2pdf **does not resolve `img src`
> against `path=`** (it needs absolute paths, and warns rather than errors, so a PDF with zero
> images still builds cleanly). Both were caught by counting `/Subtype /Image` in the output.

> **The fidelity judge is a separate role with its own model.** The default (local 3B) does
> **not** clear the sensitivity floor and the gate says so: a run that needs a calibrated
> fidelity channel sets `OLLAMA_JUDGE_MODEL` explicitly (e.g. `OLLAMA_JUDGE_MODEL=gpt-oss:120b-cloud`).
> A reasoning judge also needs a large token budget (`JUDGE_NUM_PREDICT=2560`); at 768 its chain
> of thought truncates the *answer*. See the model configuration notes in this README.

> **Generative render mode ships ON** (`GENERATIVE_DEFAULT = "1"`). Set `GNSR_GENERATIVE=0` to
> restore the canned-only surface, which reproduces every pre-5.2 coverage number exactly.

> **Atomic Red Team is fetched metadata-only.** The upstream repo ships 961 real attack
> payloads (`.exe`, `.dll`, `.ps1`, `.bat`, …) alongside the 360 YAML test definitions we
> actually read. `scripts/00_fetch_atomics.sh` uses a sparse checkout so nothing malicious
> is written to disk. Do **not** disable Defender or exclude the project folder to work
> around the remaining detections: see the note in `src/gnsr/dataset/atomic_red_team.py`.

### Running the live rig

```bash
# honeypot on the host + operator dashboard; nothing listens until you run this
GNSR_MAX_LLM_CALLS_PER_SESSION=0 PYTHONPATH=src "$PY" scripts/48_live_dashboard_demo.py \
  --ssh-host 192.168.198.1 --ssh-port 2222 \
  --dashboard-host 127.0.0.1 --dashboard-port 8765 \
  --host-key  "$HOME/.ssh/gnsr_honeypot_host" \
  --authorized-keys "$HOME/.ssh/gnsr_honeypot_authorized_keys" \
  --allow-client 192.168.198.128 --allow-private-bind \
  --max-turns 200
```

The two model roles are **independent flags**: `--slm` enables the advisory ranking arm,
`--slm-planner` hands the *decision* to the model (`--slm-planner` alone is a planner-only rig).
Round briefs and the held-session driver live in `deploy/demo/`; the raw Task 5.6 LLM-adversary transcripts are not redistributed.

## Licence

**Apache-2.0 for the original project code**: see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

Third-party data remains under its original terms:

- **MITRE ATT&CK®** is a registered trademark of The MITRE Corporation. The derived graph,
  embedding index and labels follow MITRE's Terms of Use, not this repository's licence.
- **Atomic Red Team™** (Red Canary) is MIT-licensed; the derived dataset and frozen split
  retain the upstream copyright and permission notice.
- **No model weights are distributed.** `data/raw/` is gitignored, so each model's licence
  attaches to the download and to you. Nothing in `LICENSE` grants rights to any weights.
- **Secret scanners will flag one file, intentionally.** `src/gnsr/honeypot/live_session.py` embeds a synthetic SSH private key as honeypot bait; its decoded body reads `synthetic-key-not-usable-anywhere`. It is a true positive for the pattern and a false positive for a secret.

## Conventions

- Python 3.13 (managed venv). Paths contain spaces → always use `pathlib`.
- Open every file with `encoding="utf-8"`.
- The ATT&CK release is **pinned** in `src/gnsr/common/config.py`; never reference `master` in code.
- Each task produces an artifact in `data/processed/` or `reports/` and must pass a gate before the next task starts.
- `tests/` is not pip-installed: run it with `PYTHONPATH=src`, or the explicit `sys.path`
  insert the test files use. A bare `pytest` from the repo root also tries to collect the
  vendored test tree under `data/raw/atomic-red-team-full/`; scope to `tests/`.
- **A null result and a broken instrument are indistinguishable from the output.** Measure the
  instrument on known-answer inputs first (Task 5.5 is the proof).
- **One prompt gets one job, and one role gets one prompt.** A planner routed through the re-rank
  prompt answers the wrong question and falls back silently.
- **A fallback must be named on the decision, not on the configuration**: otherwise a rig
  publishes the policy's work under the model's name.
- **Gate exit codes separate FATAL from RECORDED WEAKNESS**, so CI never pressures anyone to
  weaken a floor or hide an honest negative.
- **Derive, do not maintain.** Any artifact that must track a growing set is generated from it.
- **A suite green on one platform is a claim about that platform.** Four defects reached CI because they could not appear locally: a dependency masked by the development environment, a test that patched a platform-specific function the code never called, a timing control calibrated to faster hardware, and a fast-floor assertion that encoded the runner's speed.
- **A comment that disagrees with the constant is a defect, not a stale note.** When
  `GENERATIVE_DEFAULT` flipped to `"1"`, six sites still said "ships OFF by default": a reader
  would have configured the opposite of the shipped behaviour.
- **Gate a count, report the rate.** A rate is only meaningful when its denominator is fixed; two
  gate failures in this project were caused by asserting a fraction over a growing probe set.
