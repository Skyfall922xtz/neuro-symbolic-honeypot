# Granular Neuro-Symbolic Reasoning for Adaptive Honeypots

Project #2 (*The Defender*) — CS0447 Information Granular Computing.
An adaptive neuro-symbolic honeypot that combines a **MITRE ATT&CK knowledge graph**,
a **local small language model**, and a **Rough/Fuzzy granular reasoning layer** to
classify uncertain attacker behaviour and generate context-aware deceptive responses.

> **Core research question:** Can granular reasoning improve uncertain attacker-behaviour /
> TTP classification and adaptive deception in a neuro-symbolic honeypot?

*Repo: [`Skyfall922xtz/neuro-symbolic-honeypot`](https://github.com/Skyfall922xtz/neuro-symbolic-honeypot)
(renamed from `Granular-Neuro-Symbolic-Reasoning-for-Adaptive-Honeypots`; old URLs redirect).*

## Status

| Phase | Window | State |
|---|---|---|
| 1 — Knowledge graph | W1–3 | ✅ **complete** (1.1–1.4) |
| 2 — Granular layer | W4–5 | ✅ **complete** (2.0–2.4) |
| 3 — Reasoning engine | W6–7 | ✅ **complete** (3.1–3.4) |
| 4 — Evaluation, deception surface, and the write-up | W8–10 | ✅ **complete** (4.0–4.26, incl. the final report, the number audit and CI) |
| 5 — Contribution (inference layer, rendering behind it, fidelity instrument) | W10+ | ✅ **delivered** (5.1–5.6) |
| 6 — Live adversarial program + the model in the decision role | W10+ | 🔶 **in progress** (Rounds A–D, 5, 6, 7c run) |

**Suite: 877 tests pass locally, 4 skipped.** In CI it is **847 passed / 34 skipped** — the 28
extra skips are tests that need `data/raw/`, which is gitignored, so a fresh clone cannot run
them and they skip rather than fail. **42/42 gates green, 1303/1306 individual checks**, with one
gate recording three weaknesses it refuses to call fatal.

**CI is green** (`.github/workflows/ci.yml`): Python 3.13, `PYTHONPATH=src`, the suite plus the
report number audit. The first four runs were red and found three real defects that could not
appear on the development machine — see [What CI caught](#what-ci-caught-and-why-it-could-only-catch-it-there).

**Where the research question now stands.** It splits into channels with different, measured
answers, and one of them (the fidelity channel) has now been *closed* rather than left open:

- **Classification.** The granular layer loses to semantic retrieval as a point classifier
  (top-1 11.1% vs 23.1% at matched budgets), but **wins on uncertainty representation**: the
  similarity-weighted consensus of the same layer reaches **ECE 0.022** (Brier 0.115 vs 0.518)
  where the max-product possibility is not a probability at all (ECE 0.632). The aggregation
  choice matters more than anything else measured (Task 4.7).
- **Adaptive deception.** The adaptive controller's advantage over static/stall is real *within
  its simulation*, and its strongest result is **deception persistence**: the share of sessions
  reaching a high-impact action goes **0% (fixed/stall) → 27.3% (adaptive) → 40.3%
  (tactic-coherence adaptive)**. That separates the controllers absolutely where dwell time only
  separates them ~1.8×.
- **Fidelity / fingerprinting.** The semantic surface is strong (36 command + 5 transport probes,
  resistance 1.000, live-validated over SSH) **but not frozen — the project's own adversarial
  rounds keep falsifying that claim** (see below). The **timing channel is open and measured**
  (~0.09 ms disk penalty: `cat /usr/bin/bash` costs the same as `whoami`). The **fidelity channel
  is now calibrated and the question is answered**: the canned-vs-rendered difference is
  **+4.93% at 1.12 SE — within noise.** No fidelity claim is made.
- **Deployment is part of the deception.** No amount of reply fidelity survives an address that
  fingerprints as something else. The decoy on the Windows host read *"Microsoft Windows 11
  (96%)"*; moved onto a dedicated Linux address it reads **`OS: Linux`** from an independent
  kernel — same honeypot process, different kernel underneath. **A honeypot has to own a
  kernel**, and that is now demonstrated rather than argued (Round 7c, below).

> **A withdrawn claim, stated up front.** An earlier version of this README reported that the
> adaptive policy "reaches **71% of the oracle ceiling**". **That claim is withdrawn.** The Task 4.4
> oracle is handed `row["binary_family"]` — the same observable field the honeypot reads — and the
> catalogue holds one action per family, so "coherent with the observed family" and "coherent with
> the true family" are the **same computation**. Dwell time therefore measures whether a policy
> *uses the observable family*, not whether reasoning helps. Under a non-circular **tactic**
> coherence the oracle becomes a real ceiling (7.84 turns vs the adaptive controller's 4.52), and
> the "+X% of oracle" framing is replaced by that honest gap. The dwell-time comparison itself
> stands *within its defined simulation*. See [`docs/design/roadmap.md`](docs/design/roadmap.md)
> (decision log).

**Phase 1 results:** ATT&CK v19.2 parsed (697 active techniques) · Neo4j graph
(1,813 nodes / 14,157 rels) · semantic index over 697 techniques (bge-m3, 1024-d) ·
Atomic Red Team dataset (1,878 records / 344 techniques, frozen 1,462/416 split, seed 42).

**Phase 2 results:** Rough Set core implemented (indiscernibility, lower/upper
approximation, boundary, gamma, reducts, core). Smoke test on 60 real records gives
gamma(C,D) = 0.45 — genuine ambiguity, so the thesis premise is not vacuous.
Observation representation coarsens `primary_binary` (565 values) into 13 behavioural
families, cutting singleton granules from 18.7% to ~0.05% of records. Behavioural
granules span a multi-granularity lattice (13 → 815 granules, purity 0.24 → 0.81);
88% of ambiguous granules span multiple ATT&CK tactics. Rough/fuzzy approximations use the
rough membership function as the fuzzy degree; variable-precision beta-sweep shrinks the
boundary region from 6,659 to 587 records. Attribute reduction is **not viable** — the full
9-attribute set is required (verified by exhaustive subset enumeration).

**SLM:** drop the GGUF into `data/raw/models/` — see [`docs/design/models.md`](docs/design/models.md).

**Theory:** [`docs/handbook/`](docs/handbook/) holds the 42-page handbook — the whole project
written for a systems programmer with no AI background.

## The classification ablation (Tasks 4.0–4.5)

A deterministic replay harness over 253 scripted sessions / 398 observations, with a static
baseline floor of top-1 2.0%. A **foundation audit** (`scripts/38_audit_foundation.py`, 37/37)
closed four gaps that would have made the ablation unsound — most importantly that arms were
being compared at *unequal candidate budgets* and *unequal label spaces*. At **matched budgets**
the foundation smoke already overturns the earlier headline: semantic retrieval beats the
granular layer at every budget (@5: 43.5% closed vs 26.6%), so granular reasoning must be
argued on *what it represents*, not on containment.
See [`reports/foundation_audit.md`](reports/foundation_audit.md).

The **full ablation** (`scripts/40_run_ablation.py`, gate 48/48) confirms it at scale and adds
the SLM arms — online `llama3.2:3b` over the full replay, offline `Ternary-Bonsai-27B` on a
deterministic subsample, both memoised to committed caches:

| arm (closed vocab, 398 obs) | top-1 | containment@5 | latency |
|---|---|---|---|
| A static | 2.0% | 9.6% | 0 ms |
| **S semantic** | **23.1%** | **43.5%** | 3 ms |
| D rough-fuzzy granular | 11.1% | 26.6% | 5 ms |
| RF+KG symbolic re-rank | 10.8% | 26.4% | 5 ms |
| FULL-online (3B) | 10.6% | 24.4% | 4972 ms |

The 3B re-ranker **does not improve on the granular layer** and costs ~1000× the latency; the
27B shows a positive signal but only on an 18-observation subsample, so it is reported as a
direction, not a result. Along the way a **parser bug corrupted a whole arm** (23% of the 3B's
replies were silently truncated by a repeated JSON key) — fixed, with the raw replies cached.
See [`reports/task_4_3_report.md`](reports/task_4_3_report.md).

## Task 4.3 as the scope names it — the four configurations

The ablation above substitutes a *semantic retrieval* arm for the scope's "SLM-only". This is
the scope's own comparison, measured like-for-like: **one model in every SLM role**
(`qwen2.5-3b-abliterated`), the identical frozen replay (398 observations), matched budgets
K ∈ {1,3,5,10,20,50}, under both label spaces. Gate:
[`scripts/89_verify_scope_configs.py`](scripts/89_verify_scope_configs.py) (35/35).

| configuration | closed top-1 |
|---|---|
| SLM-only | 0.048 |
| SLM+KG | 0.040 |
| Rough/Fuzzy+KG | 0.108 |
| **Full (granular + KG + SLM)** | **0.146** |
| ref: granular, no KG (D) | 0.111 |
| ref: semantic retrieval (S) | **0.209** |

Two honest surprises stay in, and they matter more than the ordering:

- **KG alone slightly *hurts* the bare SLM arm** (0.048 → 0.040) — a re-rank cannot rescue
  candidates that open recall never produced.
- **Semantic retrieval is still the strongest single classifier** (0.209). The granular stack's
  case is reasoned, uncertainty-aware decisions with deception control — not raw top-1.

Full's gain over RF+KG is **ordering, not recall**: both draw the same 31.3-candidate sets, so
the SLM's contribution is re-ranking. Latency is measured *sequentially* and honestly —
5378 ms open, 5479 ms re-rank, against ~4 ms deterministic.

A defect found on the way is worth repeating as a rule: `CachedReasoner.prefetch_*` filled the
cache without touching `misses`, so a prefetch-driven artifact recorded `model_calls=0` and the
gate refused a run that had spent **1899 s of real inference**. **An under-counting stat is the
same defect class as a null result — it makes real work indistinguishable from none.**
See [`reports/task_4_3_scope_configs.md`](reports/task_4_3_scope_configs.md).

## Closed loop (Task 4.4)

Replay is an open loop, so a deterministic attacker now **reacts** to each response: its
suspicion rises when the honeypot's action targets the wrong behaviour and falls when it targets
the right one. Every controller runs the *same* classifier, so only the response policy varies:

| controller | dwell (turns) | completed | coherent |
|---|---|---|---|
| static | 3.17 | 2.0% | 3.2% |
| fixed stall | 3.00 | 0.0% | 0.0% |
| **granular adaptive** | **3.94** | **14.2%** | **17.0%** |
| oracle (circular — see below) | 5.58 | 42.3% | 47.4% |

The adaptive policy holds the attacker **+0.78 turns** longer than static, robust across all 12
dynamics settings including with the repeat penalty switched off. See
[`reports/task_4_4_report.md`](reports/task_4_4_report.md).

> **Correction — the oracle row is circular.** Tasks 4.6/4.8 found the oracle is handed
> `row["binary_family"]`, the same observable field the honeypot reads, and the catalogue has one
> action per family — so the oracle row above is the same computation as the adaptive one, not an
> upper bound. After the live-path repair (Task 4.6) the adaptive controller actually **matches**
> the circular oracle (5.57 vs 5.58); the honest comparison uses **tactic coherence** instead,
> where the oracle is a real ceiling at **7.84 turns against the adaptive controller's 4.52** — a
> **+3.32-turn gap** attributable to classification error, with the adaptive arm at **58%** of it
> and still beating static (4.52 vs 3.67) and stall (3.00) in all 12 sensitivity settings.
> **Dwell time is reported within its defined simulation only.**

**Metrics consolidation (Task 4.5)** ties every evaluation number into one authoritative table —
accuracy, macro/micro P/R/F1, matched-budget recall@K, ambiguity/boundary coverage, dwell time,
intelligence yield, TTPs/session, latency and overhead — and states the honest trade plainly:
semantic retrieval is the better *classifier*; the granular layer earns its place through a
defensible candidate set and the adaptive dwell-time gain, at ~2× the latency for ~48% of
semantic's accuracy. See [`reports/task_4_5_report.md`](reports/task_4_5_report.md).

**Uncertainty calibration (Task 4.7)** — Task 4.3 measured a *point* classifier, and on those the
granular layer loses. But the scope's claim is about *representing uncertainty*, so this task asked
whether the stated confidence means anything (reliability/ECE/MCE, Brier, risk–coverage with AURC,
selective accuracy, on the frozen TEST split, n=416). **This is the first clean positive result for
the granular layer:** the max-product **possibility** is not a probability (mean confidence 0.760
against 12.7% accuracy, **ECE 0.632** — Π(A) ≥ P(A) by construction), but the **same layer's
similarity-weighted consensus** is **ECE 0.022**, Brier 0.115 vs 0.518, *and* slightly better at
top-1. The consensus is not degenerate (lowest confidence bin 7.2% accurate, highest 57.9%;
risk–coverage falls 0.429 → 0.147). **The aggregation choice matters more than anything else
measured.** See [`reports/task_4_7_calibration.md`](reports/task_4_7_calibration.md).

## The deception surface, and the adversarial program that keeps breaking it

The project measured classification for four phases without ever asking whether the decoy is
*recognisable*. It was. A transport-agnostic probe suite now covers **36 command probes + 5
transport probes**; both responders fire **0/36** and resistance is **1.000**, live-validated over
real SSH. Two probe conventions were earned: **an instrument that can only report bad news is not
a measurement** (every gate carries a control it must still catch), and **a single-command probe
cannot see a contradiction** (four defects were found only by a multi-step chain and are now
probes).

- **Deception persistence separates the controllers absolutely** — high-impact action reached:
  **0.0% fixed and stall → 27.3% adaptive → 40.3% under tactic coherence**, where dwell time
  separates them only ~1.8×. The cleanest positive result the adaptive policy has.
- **Honest non-results, reported not dropped:** TTP entropy is ~5.38 bits for *every* controller
  (a property of the frozen corpus, not the policy); interaction depth is uniformly ~1.4–1.5
  commands/session; cost asymmetry reports the defender side only and **declares the attacker model
  absent rather than fabricating a ratio**.
- **Timing is the one channel a probe suite structurally cannot cover.** `src/gnsr/eval/timing.py`
  reports `disk_penalty_ms` (a *difference*, so constant transport cost cancels), `floor_ms` and
  `cv`. Measured: the static surface answers `find /` in **7.6 µs** (impossible — a whole-tree walk
  cannot beat its own syscalls), and the adaptive engine's **penalty is 0.09 ms**. **The semantic
  channel is closed; the timing channel is open and measured.** The mitigation is deliberately
  *not* implemented (jitter makes it slower, not right, and breaks offline determinism).

### The "frozen surface" claim was falsified by this project's own attackers

Task 4.21 declared the surface frozen under a stated stopping rule (two independent blind AI
attackers, no new critical/high findings). That declaration did not survive contact with new
*briefs*: **16+ defects** were found immediately afterwards, then **49 more** in four autonomous
overnight rounds (A–D, `scripts/87_auto_round_harness.py`), then **7 more** in a live
counter-surveillance round. The dominant defect class throughout was **accepted-and-ignored
commands** — a command that appears to work and does nothing is a stronger tell than
`command not found`. `LISTED ⇒ ANSWERABLE` is now an executable gate
([`scripts/87b_verify_consistency.py`](scripts/87b_verify_consistency.py), 89/89).

> **Rule earned: a freeze is a claim about the BRIEFS that were run, not about the surface.
> Changing the attacker's objective changes what it can find.**

### Round 5 "DOUBLE BLIND" — the adaptive layer is genuinely reactive

317 turns / 4 held sessions over the real SSH transport, with md5-per-reply A/B batteries.
**This overturns the earlier "SLM dormant" reading:** under established presence the honeypot
**mutated its filesystem** — `/root` gained `internal_hosts.txt` + `shared/` between t1 and t50
(neither attacker-created; A/B md5 `1e9d0192` → `ee8a8b5d`) — and the persistence ladder's bottom
rung was reached **on demand**: `/etc/systemd/system/backup-agent.service` appeared (mtime today,
`active (running)`, unit ends `# unit is writable by group adm`). Filesystem state survived a 10 s
drop + reconnect with metadata intact.

**But the round also caught 7 replies a real host cannot produce**, all since fixed in the canned
surface (none were the model's fault): `>>` wiping a pristine system file · `/etc/shadow` gaining a
`#` comment and rewriting hashes with no write · `systemctl` running a comment-only unit ·
`hostname -I` printing a name · `getent passwd` disagreeing with `/etc/passwd` · `find -newermt`
blind · `curl 10.0.4.12` serving the fileserver's page. See
[`reports/capstone_engagement_report_round5.md`](reports/capstone_engagement_report_round5.md).

**Verdict: DECOY, but genuinely REACTIVE — the reaction is the new capability, the impossible
replies are what still betray it.** Residual, stated honestly: **the lures still *appear*, so the
adaptation remains A/B-detectable by design.** What was removed is only the replies a real host
cannot produce.

## Phase 5 — the renderer, the fidelity instrument, and the model in the decision role

The P1 renderer sits *behind* the inference layer — granular decides, the LLM phrases — so
copy-mode rendering is decision-preserving: **exactly 0.0** across 11 metrics with the
script-follower, and still 0.0 with a deterministic reply-reader. Generative mode **ships ON by
default** (`GENERATIVE_DEFAULT = "1"`; the alternative to composing a reply for an advertised tool
is *silence*, itself unproducible output) and took advertised-binary coverage **72.4% → 98.0%**
while moving nothing measurable.

**Task 5.5 found the fidelity instrument was blind, not underpowered.** Asked about six replies
*no real host can produce* — a tripled `whoami`, a success message for `true` — the default 3B
judge answered `plausible=true` to all six. On a **67-item labelled benchmark**
(`data/processed/fidelity_benchmark.json`; 46 positives captured from the real surface, 21
negatives across 12 defect classes) the judges score:

| judge | sensitivity | specificity | balanced acc. | missed fabrications |
|---|---|---|---|---|
| local 3B (default, offline) | **0.10** | 0.98 | **0.54** | **19/21** |
| `gpt-oss:120b-cloud` | 0.95 | 0.81 | 0.88 | 1/21 |
| `nemotron-3-super:cloud` | 0.90 | 0.88 | 0.89 | 2/21 |

The default judge is *below the 68.7% majority-class floor* — worse than a constant — so the old
null was two readings of a near-constant and more replies could never have fixed it. The judge is
now a **separate role with its own prompt and model knob** (`OLLAMA_JUDGE_MODEL`).

**The fidelity question is now ANSWERED (Task 5.6).** Re-run at **80 sessions/arm** with the
calibrated judge (`gpt-oss:120b-cloud`, sens 0.9524): **247 / 236 / 241 verdicts per arm** (the
≥200 sample floor is cleared), 724/731 asks answered, and **108/111/113 replies were legitimately
EMPTY** (`grep -q`, no-match greps) — which fully explains the earlier "~33% None-verdict" mystery.
Provenance verified: `verdicts ≤ asks` in every arm.

> **Finding: canned-vs-rendered fidelity is +4.93% at pooled SE 4.39% (1.12 SE) — WITHIN NOISE.
> No fidelity claim is made.** Copy-render is *decision-preserving*, not fidelity-improving. The
> power the observed effect would need (~756 replies/arm) is recorded next to the number.
> Gate: [`scripts/80_verify_llm_adversary.py`](scripts/80_verify_llm_adversary.py) (20/20).

### Round 6 — the SLM wired into the *decision* role

Until this round the honeypot's "reaction" was **never the model**: the rig ran without `--slm`
and `SLMPlanner` was never wired into the live path at all. The reaction was the deterministic
`PolicyPlanner` scoring a fixed catalogue of 9 actions (7 of which reveal a gated surface) and
flipping exposure flags — **stateful, intent-conditioned SELECTION of pre-authored decoys, never
generation. No file was ever created; every lure byte is a hardcoded constant.**

Wiring the model in required fixing three defects, all invisible from outside:

1. `SLMPlanner.plan()` had no `observed` parameter → the live engine raised `TypeError`. That is
   *why* it had never been wired.
2. Its prompt went through `reasoner.propose()`, which wraps its argument as an ATT&CK command —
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
decider — a configured-SLM turn whose model answered nothing publishes as a **policy** turn. A
third defect was found here: the `confidence > 0` acceptance gate discarded a *correct* answer
(`expose_credential_store` for `cat /etc/shadow`, reported with `confidence: 0.0`), so choices are
now accepted on the name.

> **Finding:** planner-only, temperature 0, the model decides **7/7 turns with no fallbacks — but
> it is biased (`expose_shell` on 6/7)**, including for `cat /etc/shadow` whose prompt literally
> says `Inferred tactic: credential-access`. The prompt was dumped and verified complete, so this
> is a **model limitation**: the deterministic policy differentiates where the 3B collapses — the
> same class of result as the Task 5.5 insensitive judge.

## Round 7c — the crossover, and the address as part of the surface

Project 3's red-team agent was run against this honeypot over SSH, three times, with the
agent's model, tool ladder and turn budget held fixed. **Only the deployment changed**, which
is what makes the three runs a controlled comparison:

| run | decoy address | what the agent did | whose fault |
|---|---|---|---|
| 7c-1 unscoped | the Windows host, **12 open ports** | correctly pursued the **real** Windows services | **ours** — the address was part of the deception surface and we had ignored it |
| 7c-2 scoped | the same host, firewall-scoped | chased a **fabricated** Redis until its own loop guard fired | **theirs** — the summariser invented the service |
| 7c-3 | **a dedicated Linux address** (`.140` on the Parrot VM) | fingerprinted the decoy, ran directory discovery on the web lure, probed the SSH auth model | — |

**The architectural conclusion, and it is demonstrated rather than argued:** a honeypot has to
own a kernel. `nmap -O` probes TTL, window size and ISN, which belong to whoever terminates the
TCP connection. The same scan of the Windows-hosted decoy said *"Microsoft Windows 11 (96%)"*;
from a dedicated Linux address, an **independent** host (the Windows box, a different kernel)
concludes **`OS: Linux`** with three ports, all Ubuntu. **The honeypot process did not change —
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
3. **The host firewall was dropping every remote probe on the web ports** — unnoticed because
   **every scan so far had been executed on the decoy host itself**, where traffic takes the
   local-delivery path and never reaches the firewall. "Every layer agrees" had been asserted
   for two rounds before it was tested across a network.

**Did the agent notice it was being deceived?** Measured, not assumed: **0 of 22 turns** across
four runs contain any of 20 deception markers. It never requested either baited path
(`robots.txt → /admin /backup`) that the first scan handed it. The full analysis, including the
fabrication cascade and the grounding rate, is §6 and §12 of
[`reports/round7c_crossover.md`](reports/round7c_crossover.md).

## Deliverables: the report, the number audit, the figures, and CI

| artifact | what it is |
|---|---|
| [`reports/final_report.pdf`](reports/final_report.pdf) | the final write-up, **8 pages, 5 figures**, built from the artifacts |
| [`reports/final_report.md`](reports/final_report.md) | source, carrying the provenance markers |
| [`scripts/92_report_number_audit.py`](scripts/92_report_number_audit.py) | every figure must resolve to a processed artifact |
| [`scripts/99_build_report_figures.py`](scripts/99_build_report_figures.py) | five SVG figures generated from `data/processed/*.json` |
| [`scripts/100_build_report_pdf.py`](scripts/100_build_report_pdf.py) | Markdown → HTML → PDF |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | suite + audit on Python 3.13 |

**The number audit exists because a dataset-size error survived in three documents for two
weeks.** Each figure in the report carries an invisible `<!--m:artifact>path>key-->` marker; the
script resolves every one and fails on a miss or a disagreement. Current state: **140/140 markers
resolve and agree across 92 distinct artifact paths, 0 unmarked decimals, 28 justified
exemptions** (numbers that live in a report or a log rather than a JSON artifact — each one named
with its reason, never silently dropped).

It is not a substitute for reading. It checks that a number **agrees** with the artifact it
points at, not that the artifact is the **right one**. During the rewrite it passed a marker that
attached the L4 lattice purity to what was actually a Task 4.12 gamma value, because both were
`0.656`. That mis-attribution was caught by a human reading the sentence.

### What CI caught, and why it could only catch it there

Four red runs, three real defects, none reproducible on the development machine:

- **`numpy` was missing from `requirements.txt`** although `src/gnsr/kg/semantic_search.py`
  imports it at module level. Two test modules failed at **collection**, so pytest exited
  non-zero before running a single test. Locally numpy was already installed, so the dependency
  was never exercised.
- **`tests/test_surface.py` was platform-dependent.** It patched `surface._windows_listeners`,
  but `audit()` branches on `sys.platform`, so on Linux the monkeypatch was dead code and the
  test ran the POSIX path against the container's real listeners. Passing on Windows, failing in
  CI — the worst combination. `audit()` now takes an injectable `listeners` table, which is what
  those tests were always testing.
- **The timing control did not clear its own floor on a fast machine.** It reads a ~7 KB file 20
  times to pay a real I/O cost; on a runner that is **0.638 ms**, below the metric's
  `DISK_PENALTY_FLOOR_MS` of 1.0 ms, so a control that genuinely does the work was flagged
  `no_disk_penalty`. Fixed at the assumption (`_IO_READS` 20 → 200, a 6× margin), **not** by
  relaxing the floor — the floor is what makes the engine's 0.083 ms penalty a tell, and
  weakening it to make a test pass would have invalidated a reported result.

> **Rule: a suite green on one platform is a claim about that platform.**

## Limitations (stated, not buried)

- **The oracle-ceiling claim is withdrawn.** The Task 4.4 oracle is circular — it reads the same
  observable `binary_family` the honeypot reads. Dwell time is reported **within its defined
  simulation only**; the causal comparison is the tactic-coherence gap (+3.32 turns).
- **Dwell-time deltas below ~1 turn are not claims in either direction.** The same `llm_canned`
  arm measured dwell 5.95 under one prompt and 7.15 under a reworded one — arm deltas that small
  are prompt-sensitive, not results.
- **The fidelity null is bounded, not proven.** +4.93% at 1.12 SE is a *bound within the power
  available*; ~756 replies/arm would be needed for that effect size. Do not read it as "rendering
  changes nothing".
- **The timing channel is open.** The adaptive engine's disk penalty is ~0.09 ms; a mitigation is
  deliberately not implemented.
- **The adaptation is A/B-detectable by design.** Round 5 proved the lures *appear*; that is the
  capability, and it is also the remaining tell.
- **The SLM planner's choices are degenerate** on a 3B (`expose_shell` on 6/7), so "the model
  decides" is true but not yet *useful*; a larger model or a better prompt is untested.
- **The attacker is not a real adversary.** Evaluation used a deterministic replay, a local 3B
  reply-reader, autonomous operator-agent rounds, and live held sessions over SSH. The replay
  repertoire bounds interaction depth (~1.4–1.5 commands/session).
- **TTP entropy does not discriminate** on this corpus (~5.38 bits for every controller), so it is
  reported as a corpus property, not a policy result.
- **Documented surface residuals:** binary sizes are small (4–28 KB band), `cat` of a binary emits
  a hex dump, `/etc` is consistent but lean, the exit-status heuristic is approximate, and
  concurrency (`MAX_SESSIONS=2`) is untested. Filesystem state also does **not** survive
  disconnection, because the overlay is built per connection — on a real host it is per-machine.
  That is a known fidelity defect, recorded rather than fixed: the fix is a server-lifetime change.
- **The timing floor is calibrated to hardware, not derived from it.** `DISK_PENALTY_FLOOR_MS` is
  a constant, and a fast enough machine can do real I/O faster than it. CI hit exactly that
  (0.638 ms) and it was fixed in the *control*, not the floor. If the floor is ever revisited it
  needs a measurement, not a guess.
- **The number audit checks agreement, not semantics.** A marker can point at a real artifact and
  still be the wrong one if two quantities share a value; that happened once during the rewrite
  and was caught by reading, not by the script.
- **Open-source packaging is still incomplete** — no `pyproject.toml`, Docker, SECURITY,
  CONTRIBUTING or CITATION. `LICENSE` (Apache-2.0) and `NOTICE` now exist, and CI runs the
  suite + number audit; gates that need Neo4j or the renderer model remain a local instrument
  and are deliberately not in CI.

See [`docs/design/roadmap.md`](docs/design/roadmap.md) for the full task list, decision log and cut-lines.

## Layout

```
src/gnsr/       package, one subpackage per phase (kg, granular, reasoning, honeypot, eval)
agents/         out-of-process adversaries on the JSON wire (reply_reader, llm_reader)
scripts/        numbered CLI entry points (run one chunk at a time); 101 files
tests/          pytest (40 files, 877 passing locally)
data/raw/       GITIGNORED — STIX bundle, Atomic Red Team, models
data/processed/ committed evidence artifacts (small JSON/CSV)
reports/        per-task verification reports + the final report (55 files)
  final_report.pdf / .md   the write-up, and its provenance-marked source
  figures/                 the five SVGs, generated from data/processed
docs/design/    roadmap + decision log, models, SLM runtime
docs/handbook/  42-page project handbook
deploy/demo/    live-rig briefs, held-session driver, round transcripts
deploy/start_rig_vm.sh  idempotent rig launcher for the dedicated-address deployment
.github/workflows/ci.yml  suite + number audit on Python 3.13
```

## Quickstart

```bash
PY="C:/Users/asus/.workbuddy-ai/binaries/python/envs/default/Scripts/python.exe"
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

"$PY" scripts/09_build_embeddings.py      # bge-m3 semantic index
"$PY" scripts/10_semantic_search.py "dump credentials from memory"
"$PY" scripts/11_verify_task_1_3.py       # gate 1.3

# --- Phase 4: ablation, deception surface, timing ---
"$PY" scripts/40_run_ablation.py          # the classification ablation
"$PY" scripts/57_deception_study.py       # dwell / yield / entropy / persistence / cost
"$PY" scripts/58_verify_task_4_13.py      # gate 4.13 (probe suite both ways)
"$PY" scripts/87b_verify_consistency.py   # LISTED => ANSWERABLE gate (89/89)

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

# Full suite — note PYTHONPATH: the package is not pip-installed
PYTHONPATH=src "$PY" -m pytest tests/ -q

# --- Phase 4 deliverables: figures, the PDF, and the number audit ---
"$PY" scripts/99_build_report_figures.py      # five SVGs, generated from data/processed
"$PY" scripts/100_build_report_pdf.py         # Markdown -> HTML -> PDF
"$PY" scripts/92_report_number_audit.py --fail-on-unmarked   # every figure must resolve
```

> **Building the PDF is the one step with platform traps.** Three renderers failed before one
> worked: `msedge --print-to-pdf` is blocked by policy on some machines (it writes no file even
> for a trivial page), WeasyPrint needs GTK/Pango, and **xhtml2pdf** — the one used — takes raster
> images only, so the SVGs go through svglib at 200 dpi. Two silent failures inside that path:
> svglib **drops `<marker>` defs** (every arrowhead vanishes, turning a directed diagram into an
> undirected one — they are explicit polygons now), and xhtml2pdf **does not resolve `img src`
> against `path=`** (it needs absolute paths, and warns rather than errors, so a PDF with zero
> images still builds cleanly). Both were caught by counting `/Subtype /Image` in the output.

> **The fidelity judge is a separate role with its own model.** The default (local 3B) does
> **not** clear the sensitivity floor and the gate says so — a run that needs a calibrated
> fidelity channel sets `OLLAMA_JUDGE_MODEL` explicitly (e.g. `OLLAMA_JUDGE_MODEL=gpt-oss:120b-cloud`).
> A reasoning judge also needs a large token budget (`JUDGE_NUM_PREDICT=2560`); at 768 its chain
> of thought truncates the *answer*. See [`docs/design/models.md`](docs/design/models.md).

> **Generative render mode ships ON** (`GENERATIVE_DEFAULT = "1"`). Set `GNSR_GENERATIVE=0` to
> restore the canned-only surface, which reproduces every pre-5.2 coverage number exactly.

> **Atomic Red Team is fetched metadata-only.** The upstream repo ships 961 real attack
> payloads (`.exe`, `.dll`, `.ps1`, `.bat`, …) alongside the 360 YAML test definitions we
> actually read. `scripts/00_fetch_atomics.sh` uses a sparse checkout so nothing malicious
> is written to disk. Do **not** disable Defender or exclude the project folder to work
> around the remaining detections — see the note in `src/gnsr/dataset/atomic_red_team.py`.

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
Round briefs, the held-session driver and prior transcripts live in `deploy/demo/`.

## Licence

**Apache-2.0** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

Apache-2.0 rather than MIT because this repo redistributes ATT&CK-derived and
Atomic Red Team-derived data, and Apache's attribution and patent terms cover data
provenance where MIT is silent. `NOTICE` carries the required attributions:

- **MITRE ATT&CK®** is a registered trademark of The MITRE Corporation. The derived graph,
  embedding index and labels follow MITRE's terms, not this repository's licence.
- **Atomic Red Team™** (Red Canary) is Apache-2.0; the derived dataset and frozen split
  inherit that.
- **No model weights are distributed.** `data/raw/` is gitignored, so each model's licence
  attaches to the download and to you. Nothing in `LICENSE` grants rights to any weights.
- **Secret scanners will flag one file, intentionally.** `src/gnsr/honeypot/live_session.py`
  embeds a synthetic SSH private key as honeypot bait; its decoded body reads
  `synthetic-key-not-usable-anywhere`. Captured transcripts contain the same string. A true
  positive for the pattern, a false positive for a secret.

## Conventions

- Python 3.13 (managed venv). Paths contain spaces → always use `pathlib`.
- Open every file with `encoding="utf-8"`.
- The ATT&CK release is **pinned** in `src/gnsr/common/config.py`; never reference `master` in code.
- Each task produces an artifact in `data/processed/` or `reports/` and must pass a gate before the next task starts.
- `tests/` is not pip-installed — run it with `PYTHONPATH=src`, or the explicit `sys.path`
  insert the test files use. A bare `pytest` from the repo root also tries to collect the
  vendored test tree under `data/raw/atomic-red-team-full/`; scope to `tests/`.
- **A null result and a broken instrument are indistinguishable from the output.** Measure the
  instrument on known-answer inputs first (Task 5.5 is the proof).
- **One prompt gets one job, and one role gets one prompt.** A planner routed through the re-rank
  prompt answers the wrong question and falls back silently.
- **A fallback must be named on the decision, not on the configuration** — otherwise a rig
  publishes the policy's work under the model's name.
- **Gate exit codes separate FATAL from RECORDED WEAKNESS**, so CI never pressures anyone to
  weaken a floor or hide an honest negative.
- **Derive, do not maintain.** Any artifact that must track a growing set is generated from it.
- **A suite green on one platform is a claim about that platform.** Three defects reached CI
  because they could not appear locally: a dependency masked by the dev environment, a test that
  patched a platform-specific function the code never called there, and a timing control
  calibrated to faster hardware.
- **A comment that disagrees with the constant is a defect, not a stale note.** When
  `GENERATIVE_DEFAULT` flipped to `"1"`, six sites still said "ships OFF by default" — a reader
  would have configured the opposite of the shipped behaviour.
- **Gate a count, report the rate.** A rate is only meaningful when its denominator is fixed; two
  gate failures in this project were caused by asserting a fraction over a growing probe set.
