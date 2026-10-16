# Roadmap — Granular Neuro-Symbolic Honeypot

Authoritative spec: `Neuro-symbolic honeypot project scope.md` (Rough/Fuzzy, 4 configs).
Horizon: 10 weeks, Oct–Dec 2026. **MVD = Phase 1 + Phase 2 + scripted evaluation.**

## Phase 1 — Knowledge graph (Oct, W1–3) — ✅ COMPLETE

- [x] **1.1** Parse MITRE ATT&CK STIX 2.1 *(gate 29/29)*
- [x] **1.2** Load into Neo4j (Docker) + Cypher queries *(gate 14/14)*
- [x] **1.3** Semantic search via Ollama embeddings `bge-m3` *(gate 15/15)*
- [x] **1.4** *(NEW)* Labeled behaviour dataset from Atomic Red Team
      *(1,878 records / 344 techniques, gate 14/14)*
- [x] **1.5** *(NEW, data audit follow-up)* Complete the graph ingestion *(gate 29/29)* —
      Task 1.1 used only malware/tool→technique from the overloaded `uses` relationship.
      Now also: **group→technique 4,628**, **campaign→technique 1,146**, group/campaign→software
      1,321, **detection layer** (699 strategies, 1,758 analytics, 109 data components,
      38 data sources, 697 `detects` edges), revoked-by 157, attributed-to 26 — and the
      **18,452 procedure descriptions** covering **611 techniques** (vs 344 with Atomic tests)
- [x] **1.6** Re-embed the semantic index over procedure text *(gate 17/17)* —
      **NEGATIVE RESULT: procedure text made retrieval WORSE** (held-out top-1 20.0% → 19.0%,
      top-3 34.9% → 29.8%). Procedure prose is *narrative* ("During Operation Dream Job,
      Lazarus Group deployed…") while a honeypot query is a bare command line; definitions
      are closer to a command's intent. **Keep the Task 1.3 definition index as the retrieval
      path**; the procedure corpus is retained as a text resource (SLM context, actor
      attribution), not as an index. Index built at `data/processed/procedure_embeddings.npz`
      (4,074 entries / 611 techniques) for those other uses.
      **Bonus finding for Phase 4:** semantic retrieval (top-1 20.0%) beats the granular layer
      (top-1 12.7%) on ranking — the ablation must compare them at **matched candidate
      budgets** (semantic gets 39.4% from 5 candidates; granular gets 57.5% from ~31)
- [x] **1.7** Platform transfer *(gate: `scripts/35_eval_platform_transfer.py`)* —
      **platform weighting is NOT a lever; keep the 9-attribute set.** Two corrections to
      earlier assumptions: (1) **unix is NOT worse than Windows** — unix top-1 16% vs
      Windows 12%; (2) the "18.4% Linux ceiling" was **wrong for this engine** — it was the
      *exact-key* reachable set, but Task 3.3's fuzzy similarity already crosses platforms,
      so a unix query surfaces **229/344** techniques (237 if platform is removed entirely).
      The system stays **platform-agnostic** and evaluates on the **full corpus with
      per-platform reporting**. No new data needed.

## Phase 1 — Data foundation: COMPLETE (1.1–1.7, seven gated tasks)

## Phase 2 — Granular reasoning layer (W4–5) — ✅ COMPLETE

- [x] **2.0** Rough-Set smoke test on a 60-record subset *(gate 12/12)* —
      gamma(C,D) = 0.45, 30 classes, 1 reduct, core of 6 attributes
- [x] **2.1** Observation representation + attribute coarsening *(gate 17/17)* —
      `primary_binary` (565 values) → `binary_family` (13 families); singleton
      granules cut from 18.7% → ~0.05% of records; table at `data/processed/behavior_table.csv`
- [x] **2.2** Behavioural granules *(gate 9/9)* — multi-granularity lattice L1→L5:
      13→815 granules, mean purity 0.240→0.812; 286 ambiguous granules, of which
      **252 (88%) span multiple ATT&CK tactics**
- [x] **2.3** Rough/Fuzzy approximations + boundary *(gate 12/12)* — rough membership =
      fuzzy degree; VPRS beta-sweep (boundary 6,659 → 587 records); 33.0% certain / 67% ambiguous
- [x] **2.4** Attribute reduction *(gate 11/11)* — **negative result: reduction is not
      viable.** Classical reduct = full set; at 100 records of allowed loss the only
      epsilon-reduct is still the full set; best 8-attr subset loses 118 consistent
      records. Phase 3 should carry the full feature set.

## Phase 3 — Neuro-symbolic reasoning engine (W6–7)

- [x] **3.1** Log parser *(gate 13/13)* — JSONL sessions → observations → the same 9
      coarsened attributes the decision table uses; synthetic sessions from Atomic Red Team
- [x] **3.2** `Reasoner` interface + `StubReasoner` + `LlamaServerReasoner` *(gate 19/19)* —
      SLM is **Ternary-Bonsai-2-27B-PTQ1_0** served by `bin/llama-server.exe` at
      `http://127.0.0.1:8080`. The client only **connects**; it never launches the server.
      `max_tokens >= 16384` (model quirk: reasoning counts against the output budget)
- [x] **3.3** Granular + KG reasoning *(gate 20/20)* — `src/gnsr/reasoning/granular_engine.py`.
      Exact indiscernibility replaced by **weighted attribute agreement** (weights = Task 2.4
      drop-one significance) and membership = fuzzy-rough **possibility** (max-product
      composition). Singleton granules excluded from the evidence pool (they are pure by
      definition — the Task 2.1 memorisation trap). KG attaches tactics / mitigations /
      parent technique. Held-out (train-only reference): top-1 12.7%, top-3 21.6%,
      **true TTP in candidate set 57.5%** vs a 9.1% same-size random baseline
- [x] **3.4** Adaptive response generation *(gate 31/31)* — `src/gnsr/honeypot/response.py`.
      Explicit **explore / exploit** split: uncertain verdict → maximise expected information
      gain over the granular candidate distribution (the response is chosen to *reduce*
      uncertainty); certain verdict → maximise `engagement × consistency` with the confirmed
      technique. 9-action deception catalogue, deterministic `PolicyPlanner` (also the ablation
      baseline) + constrained `SLMPlanner`. Every policy carries a defender-facing intelligence
      product (techniques / tactics / mitigations). **Scoring exploit mode on engagement alone
      was a bug** — `stall` won every time; consistency weighting fixes it.

## Phase 3 — COMPLETE (3.1, 3.2, 3.3, 3.4 all gated)

## Phase 4 — Evaluation (W8–10)

- [x] **4.0** **Foundation audit + harness hardening** *(gate 37/37)* —
      `scripts/38_audit_foundation.py`, `reports/foundation_audit.md`. Audited the ground
      the ablation stands on and closed **four gaps**, three of which would have made the
      comparison *unsound* rather than merely incomplete:
      **(G1)** containment was measured at each arm's **native** candidate-set size
      (granular ~31 vs semantic 5) — i.e. comparing budgets, not methods; the harness now
      scores every arm at **matched budgets** `K ∈ {1,3,5,10,20,50}`.
      **(G2)** the granular reference is train-only (**344** labels) while the semantic
      index spans all **697** active techniques (**353** train-absent) — arms were being
      scored on different decision problems; added `restrict()` + `label_space`, applied
      centrally in the harness, open and closed conditions both reported.
      **(G3)** the scope's "+KG" arm **did not exist** — the KG could annotate a verdict but
      never change the ranking, so `GranularConfig` was a clone of the KG-free arm; added
      `rerank_with_kg` (bounded symbolic tactic-consistency re-rank) and split the arms
      honestly (`D` = KG annotates only; `RF+KG` = symbolic re-rank).
      **(G4)** doc drift (closed-loop is Task 4.4, not 4.2) + the semantic arm re-embedded
      every command per call; added a batched `warm()` hook and now report
      `embed_ms_per_obs` / `mean_latency_with_embed_ms` **separately** so the cost is not
      hidden. Verified: split reproducible from seed 42, **0 orphan test techniques**,
      reference built from train only, sessions rebuild byte-for-byte, harness deterministic.
- [x] **4.1** Deterministic replay harness *(gate 21/21)* — `src/gnsr/eval/replay.py`.
      253 scripted sessions / 398 observations from the frozen TEST split.
      `SystemConfig` abstraction so every ablation arm runs over identical input.
      **Bug caught by the gate:** the saved session artifact dropped the feature vectors,
      so a reloaded session could not be classified and the harness silently returned
      **zero** predictions instead of failing loudly. Fixed + regression test.
- [x] **4.2** Static/dumb baseline — `MajorityConfig` (always the most frequent train
      technique). Measured floor: **top-1 2.0%**, containment 2.0%, 1 TTP/session.
- [x] **4.3** Ablation A / S / D / RF+KG / FULL *(gate 48/48)* —
      `scripts/40_run_ablation.py` → `data/processed/ablation.json`, `reports/task_4_3_report.md`.
      Every arm scored over identical sessions at **matched budgets** and under **both**
      label-space conditions. SLM arms run as the user directed: **online** =
      `llama3.2:latest` via Ollama over the full replay; **offline** = Ternary-Bonsai-27B via
      llama-server on a deterministic subsample (the other arms are re-run on that same
      subsample so it stays like-for-like). Every model reply is memoised to
      `data/processed/slm_cache_*.json` so the answers are committed evidence.

      **Closed vocabulary, full corpus (398 obs), top-1 / containment@5:**
      | arm | top-1 | @5 | latency |
      |---|---|---|---|
      | A static | 2.0% | 9.6% | 0 ms |
      | **S semantic** | **23.1%** | **43.5%** | 3 ms |
      | D rough-fuzzy granular | 11.1% | 26.6% | 5 ms |
      | RF+KG symbolic re-rank | 10.8% | 26.4% | 5 ms |
      | FULL-online (3B) | 10.6% | 24.4% | **4972 ms** |

      **Findings (all negative or cautious — recorded as such):**
      1. **Semantic retrieval wins outright**, at every budget, in both conditions. This is
         the Task 4.0 finding confirmed at full scale.
      2. **The 3B SLM re-rank does not improve on the granular layer** (−0.5 pp top-1, and
         @5 falls 26.6% → 24.4%) **at ~1000× the latency** (4972 ms vs 5 ms). Net position
         movement of the ground truth: **−8** (43 up / 51 down). Its confidence is
         directionally calibrated (0.78 correct vs 0.67 wrong) but that does not rescue it.
      3. **The symbolic re-rank is neutral-to-negative** (−0.3 pp), consistent with Task 2.2
         (88% of ambiguous granules span multiple tactics → weak tactic signal).
      4. **The 27B offline arm is the one positive signal**: on the 18-observation subsample
         it reaches **16.7% top-1 vs the granular layer's 0.0%** and moves the truth **up 3,
         down 0**. **n=18 is far too small to claim this** — one observation is 5.6 pp, and
         the granular arm's 0/18 is an unlucky draw (11.1% over the full corpus implies ~2
         expected). Reported as a *direction for future work*, not a result.
      5. **Format compliance separates the models**: the 27B produced **0%** unreadable
         replies, the 3B **14.1%**. See the bug below.

      **BUG FOUND AND FIXED (it corrupted an entire arm's numbers).** The first online run
      scored 7.3% top-1 — worse than it should be — because the 3B model emits
      `{"ranked":[A],"ranked":[B]}` (one object, **repeated key**) instead of one array.
      `json.loads` parses that *successfully* and keeps only the **last** entry, silently
      discarding the model's top-ranked candidate; a second variant
      (`{"ranked":[A]}{"ranked":[B]}`) failed to parse at all. Together, **23% of the arm's
      replies were lost or truncated**, degrading to an alphabetical fallback. Fixed with
      `extract_ranked` (a `object_pairs_hook` that merges repeated `ranked` keys, plus
      balanced-object scanning for concatenated ones); the cache now also stores the **raw
      reply** so this class of bug is diagnosable without re-querying. After the fix the arm
      scored **10.6%**, not 7.3%. Analysed in `scripts/41_analyse_slm_rerank.py` →
      `reports/task_4_3_slm_analysis_{online,offline}.md`.
- [x] **4.4** Closed-loop driver *(gate 28/28)* — `src/gnsr/eval/closed_loop.py`,
      `scripts/42_run_closed_loop.py`, `reports/task_4_4_report.md`. **This is the task that
      tests the word "adaptive"** — 4.1–4.3 were an OPEN loop where the response never changed
      what the attacker did next. Here a deterministic attacker **reacts**: after each turn it
      updates a *suspicion* score on **coherence** — whether the honeypot's action targets the
      behaviour the attacker is ACTUALLY exhibiting. A correct verdict → coherent response →
      suspicion decays; a wrong verdict → response aimed at the wrong behaviour → suspicion
      rises; repeating the same action also raises suspicion. Attacker abandons at
      suspicion ≥ 1.0. No RNG anywhere.

      **Every controller runs the SAME classifier and differs ONLY in how the action is
      chosen**, so a dwell-time difference is attributable to the **response policy** (an
      earlier version let the static arm skip classification, which silently made the
      comparison "reasoning vs not reasoning").

      | controller | dwell (turns) | completed | coherent | final suspicion |
      |---|---|---|---|---|
      | static (`expose_system_inventory`) | 3.17 | 2.0% | 3.2% | 1.198 |
      | fixed stall (the degenerate policy) | 3.00 | 0.0% | 0.0% | 1.220 |
      | **granular adaptive** | **3.94** | **14.2%** | **17.0%** | 1.021 |
      | oracle (upper bound) | 5.58 | 42.3% | 47.4% | 0.692 |

      **FIRST POSITIVE RESULT OF THE PROJECT.** The adaptive response policy keeps the attacker
      **+0.78 turns** longer than the static honeypot (+25%) and **+0.94** longer than
      always-stall, and reaches **71% of the oracle ceiling** — the remaining gap is
      classification error, not the response policy.

      **Robustness (the reason to believe it).** The repeat penalty is the term that could be
      accused of rigging the comparison, so the sweep runs **12 settings including
      `repeat=0.0` (switched off entirely)**: adaptive beats static in **12/12**. The margin
      ranges +0.52 to +1.04 turns and shrinks as `rise` grows, exactly as the model predicts.

      **Evidence accumulation added.** The first version classified each command
      independently, so "uncertainty reduction" was just the entropy of whichever command
      happened to be last — it measured nothing (and reported a *negative* reduction). The
      controller now carries a per-session belief: survivors = the **intersection** of the
      per-observation upper approximations (the rough-set rule), with an empty intersection
      counted as a contradiction rather than silently collapsing the belief. Measured: the
      candidate set narrows **31.3 → 24.7 TTPs** within a session.

      **Honest limitation:** the attacker's repertoire is CYCLED to `max_turns=8` because a
      scripted session averages ~1.6 commands — too short for suspicion to develop at all
      (the first version ended after one turn and the loop was inert). Cycling is realistic
      (attackers retry) but it means evidence stops accumulating once the repertoire is
      exhausted, so the 6.6-TTP narrowing is a floor, not a ceiling.
- [x] **4.5** Metrics consolidation *(gate 30/30)* — `src/gnsr/eval/metrics.py`,
      `scripts/44_consolidate_metrics.py`, `scripts/45_verify_task_4_5.py`,
      `tests/test_metrics.py`. The single authoritative metrics table for the write-up:
      `data/processed/metrics_consolidated.json` + `reports/task_4_5_report.md`. It is a
      pure reader/aggregator over the committed artifacts (no model inference); only
      precision@K, F1@K and the overhead ratios are derived. Reports every metric on the
      roadmap — accuracy (top-1), macro/micro precision/recall/F1, matched-budget
      recall@K, ambiguity/boundary coverage (rough-fuzzy), dwell time (closed loop),
      intelligence yield, TTPs/session, latency and overhead — and the honest trade:
      semantic retrieval is the stronger **classifier** (23.1% vs 11.1% top-1 closed), the
      granular layer's value is a defensible candidate set plus the **adaptive** dwell-time
      gain (+0.78 turns / +25% vs static, 71% of the oracle ceiling), at ~2× semantic's
      latency for ~48% of its accuracy; the 3B SLM re-rank is net-negative (−0.5 pp top-1)
      at ~1760× semantic hot-path latency.
- [x] **4.6** **Live interactive path repair** *(2026-10-11)* —
      `src/gnsr/honeypot/semantic.py`, `live_session.py`, `response.py`, `dashboard.*`,
      `ssh_server.py`, `scripts/48_live_dashboard_demo.py`, `tests/test_semantic.py`.
      `reports/task_4_6_live_path_repair.md`. The Phase 1–4 artifacts were gated, but the
      interactive demo wired up a subset and one wiring was wrong: the response was a pure
      function of the command, so the computed policy could only alter FUTURE listings and
      the honeypot looked inert. Three defects fixed — (a) `VirtualHost.render` applies the
      deception surface before answering, and the explore-mode fallback serves the
      **coherent** deception instead of `stall` (which the Task 4.4 model scores 0.0%
      coherent, i.e. it is a tell); (b) the semantic arm — measured in Task 4.3 as the
      strongest single signal — is now fused into the live path, optional and degrading
      gracefully; (c) session accumulation now drives the planner and the `certain` label.
      Also fixed a 30× latency penalty: a fresh `requests.post` to `localhost` cost 2130 ms
      against 69 ms over a pooled `127.0.0.1` session (Windows resolves `localhost` to `::1`
      first; Ollama binds IPv4). **Consequence for Task 4.4:** the adaptive controller moves
      from 3.94 → **5.57** dwell turns and 14.2% → **41.5%** completion (**+2.40** over
      static); both baselines are unchanged. **This also exposed a harness defect:** the
      oracle is handed `row["binary_family"]`, which is the same field the honeypot observes
      from the command, and the catalogue has one action per family — so "coherent with the
      observed family" and "coherent with the true family" are the same computation and the
      adaptive now matches the oracle (5.57 vs 5.58). Dwell time in Task 4.4 therefore
      measures whether a policy *uses* the observable family, not whether reasoning helps;
      the oracle ceiling claim is withdrawn pending a redesign (see report Finding 5).
      The SLM stays **off by default**: `llama3.2:latest` measured 5.5 s cold / 0.74 s warm,
      and in the live path cost ~3 s per command without improving the ranking
      (`nc -e /bin/sh` regressed from T1059.004 to T1003.008), consistent with Task 4.3.
- [x] **4.7** **Uncertainty calibration** *(2026-10-11)* — `src/gnsr/eval/calibration.py`,
      `scripts/49_calibration_study.py`, `scripts/50_verify_task_4_7.py`,
      `tests/test_calibration.py`, `data/processed/calibration.json`,
      `reports/task_4_7_calibration.md` *(gate 29/29)*. Every prior Phase 4 metric scores a
      **point** classifier, and on those the granular layer loses (Task 4.3). But the scope's
      claim is about *representing uncertainty*, so this task measures whether the stated
      confidence means anything: reliability/ECE/MCE, Brier, risk–coverage with AURC, and
      selective accuracy, on the frozen TEST split (n=416, closed vocabulary of 344).
      **Result — the first positive finding for the granular layer:**
      the max-product **possibility** is not a probability (mean confidence 0.760 against
      12.7% accuracy, **ECE 0.632** — a fuzzy-rough possibility is an optimistic upper bound
      by construction, Π(A) ≥ P(A)); but the **same layer's similarity-weighted consensus**
      is **ECE 0.022**, Brier 0.115 vs 0.518, *and* slightly better at top-1 (0.147 vs 0.127).
      The consensus is not degenerate — the lowest confidence bin is 7.2% accurate, the
      highest 57.9%, and the risk–coverage curve falls 0.429 → 0.147. So **the aggregation
      choice matters more than anything else measured**: Task 3.3 picked max-product for
      ranking (correct — it discriminates better, AURC 0.737 vs semantic 0.658) but the
      consensus is the usable *confidence*. The fused live signal is the best ranker
      (top-1 0.243, AURC 0.635, sel@50% 0.322) while inheriting the semantic arm's
      miscalibration (ECE 0.352), because it fuses the possibility rather than the consensus.
      **Open follow-up:** report the consensus as the live path's confidence.
- [x] **4.8** **Task 4.4 coherence redesign** *(2026-10-11)* — `src/gnsr/eval/closed_loop.py`,
      `src/gnsr/honeypot/response.py`, `scripts/42_run_closed_loop.py`,
      `scripts/43_verify_task_4_4.py` *(gate 38/38)*. Task 4.6 found the oracle was handed
      `row["binary_family"]` — the same observable field the honeypot reads — so the
      "ceiling" was the same computation, not an upper bound. Two coherence criteria are now
      run and reported side by side:
      **`family`** (the old one, labelled circular — the response must match the attacker's
      observable behavioural family) and **`tactic`** (the response must match the family
      implied by the **true technique's** ATT&CK tactic, so the controller has to serve the
      objective it *inferred*). Under family coherence the oracle and adaptive arms are
      within noise (5.58 vs 5.57 — the circularity, now asserted by the gate). Under tactic
      coherence the oracle becomes a **real ceiling at 7.84 turns against the adaptive
      controller's 4.52** — a **+3.32-turn gap** that is attributable to classification
      error, with the adaptive arm reaching **58%** of it and still beating static
      (4.52 vs 3.67) and stall (3.00) in all 12 sensitivity settings. This is the mode in
      which the harness measures what it always claimed to: classification accuracy made
      causal.
- [x] **4.9** **Cowrie as the static baseline** *(2026-10-11)* — `scripts/51_cowrie_baseline.py`,
      `scripts/52_verify_task_4_9.py` *(gate 27/27)*, `deploy/cowrie/`. The scope's Task 4.2
      asks for a "static/dumb honeypot baseline" and names Cowrie in the tech stack (§2).
      Stock Cowrie runs in Docker and is driven over SSH; the GNSR engine is driven
      in-process on the same 13-command repertoire, so both answer identical input. Two
      properties are measured: **determinism** (the repertoire replayed in a second session)
      and **context adaptation** (a probe issued cold vs after a behaviourally related
      priming sequence).
      **Result — Cowrie is 100% deterministic and 0% adaptive; GNSR is 100% deterministic and
      40% adaptive.** The credential case is the headline: Cowrie serves the same fake
      `/etc/shadow` hash in both contexts, because its answer is a pure function of the
      command string, while GNSR returns `Permission denied` cold and releases the fabricated
      hash only once the session commits to credential access. Cowrie also cannot answer
      `ip route` or `systemctl status backup-agent` at all (`command not found`), where GNSR
      fabricates a plausible story. Cowrie remains the **stronger baseline on raw fidelity**
      — its honeyfs is a real Debian image against the GNSR `VirtualHost`'s 11-file surface —
      and it surfaces **no inferred intent** of any kind. A capture bug in the first run made
      Cowrie appear 20% adaptive: an `ssh` command left the terminal at a password prompt and
      the next probe's capture read its output. The hang guard and its regression test live in
      `scripts/51_cowrie_baseline.py` and `tests/test_cowrie_baseline.py`.

- [x] **4.10** **Temporal intent inference** *(2026-10-11)* — `src/gnsr/honeypot/temporal.py`,
      `scripts/53_temporal_intent_study.py`, `scripts/54_verify_task_4_10.py` *(gate 20/20)*.
      The live path inferred intent from ONE command: it read the ATT&CK tactic off the
      current observation's leading candidate. That is a lookup, not inference — a single
      short command is genuinely ambiguous, and an attacker's objective **changes** mid-session.
      The replacement is a recency-weighted posterior with two decay channels (per command and
      per wall-clock second) plus explicit phase tracking, replacing the order-blind
      `_accumulated` sum that weighted a command from ten steps ago exactly as much as the last.
      **Result — mixed, and recorded as such.** Intent is no longer frozen: it moves
      `discovery` → `execution` across a scripted recon→credential→lateral session, detects
      **3 phase transitions**, and reports its own support, age and margin. But on this session
      the session estimate matched the phase label on **23%** of commands against the
      per-command reading's **62%**. Aggregation made intent *stable*, not more *correct*. Two
      causes, both measured: (1) projecting a membership vector onto tactics is **base-rate
      biased** — `discovery` is carried by the most techniques, so a naive projection reported
      `discovery` for all 13 commands; prior correction (PMI) is worse and promotes the rarest
      tactic, and top-k and membership sharpening both scored below the naive projection; (2)
      the per-command membership vector is flat (~25 near-equal candidates), so no weighting
      recovers information the classifier never produced. **The per-command reading therefore
      remains the operative intent**, with the session estimate reported alongside it in the new
      `[intent]` line, and this is the measured argument for the high-interaction track: richer
      per-command evidence is what would make intent inference discriminate, not more
      aggregation on top of the current attributes.

- [x] **4.11** **GNSR backend for Cowrie** *(2026-10-11)* — `src/gnsr/honeypot/cowrie_backend.py`,
      `deploy/cowrie/{Dockerfile,gnsr_entrypoint.py}`, `scripts/55_cowrie_adaptive_compare.py`,
      `scripts/56_verify_task_4_11.py` *(gate 24/24)*. Task 4.9 compared two DIFFERENT systems;
      this compares one system with one variable changed. Both endpoints are Cowrie — same
      version, same SSH transport, same emulated filesystem, same prompt, same event log — and
      the only difference is the shell backend, swapped from `HoneyPotShell` to
      `GNSRSessionShell` before `twistd` starts (Cowrie hardcodes `honeypot.HoneyPotShell(self)`
      in `shell/protocol.py` and exposes no `shell_class` hook).
      **Result — stock Cowrie adapts to context on 0% of probes, Cowrie + GNSR on 60%.** The
      credential case is the headline again: `Permission denied` cold, the fabricated hash once
      the session commits to credential access. `ip route` gains a `10.0.4.0/24` route, and
      `cat /root/internal_hosts.txt` gains a jump-host breadcrumb. `nc -e /bin/sh` returns a
      fabricated `Connection established` where stock Cowrie returns a usage error. Everything
      else stays untouched Cowrie, so the comparison cannot be dismissed as "the filesystem
      differed". Built from `python:3.13-slim` rather than `FROM cowrie/cowrie` because the
      published image has no shell and no pip, so `numpy` (needed by the semantic arm) cannot be
      added to it; Cowrie also refuses to run as root, so the image drops to a `cowrie` user.
      Three integration bugs found and fixed, each of which killed the session on the first
      command: the artifacts path arrives as a `str` from the environment and `from_artifacts`
      needs a `Path`; the shell protocol has neither `transport` nor `outReceived` (Cowrie
      commands write through `protocol.pp`, its shell through `protocol.terminal.write` — see
      `showPrompt`, honeypot.py:1134); and the response was not newline-terminated, so the
      `[intent]` line was glued to the response last line. That last one produced a **false 100%
      adaptation rate** and is now asserted against by the gate.

- [x] **4.16** **Transport-layer fidelity — the banner, the prompt, and a telemetry leak**
      *(2026-10-11)* — `src/gnsr/honeypot/ssh_server.py`, `src/gnsr/eval/detectability.py`,
      `scripts/61_verify_task_4_16.py` *(gate 44/44)*.
      Tasks 4.13/4.15 measured the **command surface** and reported resistance 1.000. The SSH
      **transport** is a different surface, emitted *before the first command exists*, and no
      command probe could ever see it. Reading it found four tells, two critical:
      the login banner named the project, said `simulated`, and stated `No command runs on the
      host`; and the defender's `[intent]`/`[defender]` reasoning was written to the **client's
      terminal** unconditionally — the attacker could read the inferred tactic, its confidence,
      the chosen action and whether deception was applied. Plus a prompt of `root@web-01:/root$`
      (bash renders `#` for root and `~` for `$HOME`) and an exec request refused with a message
      naming the simulation.
      Fixes: a real Ubuntu MOTD consistent with the synthetic host (`ps`/`df`/`ip` agree);
      **telemetry is now opt-in and OFF by default** (the dashboard hub still receives it, and
      the flag survives for the Cowrie comparison, where the lines are the measurement channel);
      a `shell_prompt` implementing `\u@\h:\w\$` correctly; exec **served** through the same
      engine rather than refused; and no gate on terminal type, since real sshd accepts any.
      **The instrument was extended again — 18 → 22 probes** — with a transport family evaluated
      against the session preamble. Both responders: 0/22, resistance 1.000. The control (the
      pre-4.16 transport) still fires all four, and a preamble-less run keeps Task 4.13's exact
      probe count and denominator.
      **The generalisable lesson, third time:** *the instrument defines the finding.* A perfect
      score on a surface the attacker never has to reach is worse than a mediocre score on a
      wide one, because it invites confidence it has not earned.
      **Live validation then found two MORE defects that no offline probe could reach**, which
      is the whole argument for doing it: `ssh -vv` reported `AsyncSSH_2.24.1` as the remote
      software version — sent before authentication, emitted by the LIBRARY and not by this
      code, so no probe here could see it (fixed with `server_version`); and an
      offline-written PTY check produced `PTY allocation request failed on channel 0` for
      `ssh -tt ... < file`, which sends an empty `TERM` — a reply no real host produces, and
      invisible to a test double that always had a terminal type. A 62-command session captured
      from the ParrotOS guest over VMnet8 is committed as evidence
      (`data/processed/live_transport_transcript.txt`): identification names no framework, 392
      CRLF pairs and zero bare LF, 63 prompts all `root@web-01:~#`, 18/18 probe commands
      covered, no telemetry, **0 of 23 probes fired, resistance 1.000**.
      Still unmeasured: timing (a real host is not a consistent 5 ms), concurrency
      (`MAX_SESSIONS = 2`), and long engagements.

- [x] **4.17** **Cross-command contradictions, and a session-level judgement** *(2026-10-11)*
      — `src/gnsr/honeypot/{live_session,disposition,ssh_server,dashboard}.py`,
      `src/gnsr/eval/detectability.py`, `scripts/64_verify_task_4_17.py` *(gate 104/104)*.
      **Source: a live AI attacker was set against the honeypot over the real SSH transport
      and produced its own report.** Every defect it found has one shape — two parts of the
      fabricated host disagreeing with each other — which is why the 27-probe suite was
      structurally blind to all of them and only a multi-step chain surfaced them.
      * **`crontab` missing** while `ps aux` showed `cron` running and `/etc/crontab` was
        readable. `crontab -l/-e/-r/<file>` are now served and agree with both.
      * **`ls /root` advertised `.ssh`; `ls -la /root/.ssh` denied it.** The key directory
        now exists and serves `authorized_keys`, `id_ed25519`, `known_hosts`.
      * **`find / -perm -4000 -type f` returned DIRECTORIES** — a tool answering a question it
        was not asked, on the first command an attacker runs. `find` now honours
        `-type/-perm/-name/-iname`, and the setuid set is the real Ubuntu 22.04 one.
      * **`cat` could read `/root/.bash_history` and `rm` denied it existed.** Removal is now
        a **tombstone over the whole surface**, not just the session overlay, so
        `readable ⇔ removable ⇔ listed` holds — and it is *reversible*, because the overlay is
        applied after the tombstone filter (`rm f; touch f` restores `f`).
      Three further contradictions fixed in the same pass: `/root/.bash_history` did not exist
      at all (the deception now adds the *lead* to an ordinary file rather than deciding
      whether the file exists); `curl localhost` failed name resolution on a host whose own
      `/etc/hosts` resolves it and whose `ss` shows nginx on `:80`; and an **IP literal** was
      reported as `Could not resolve host`. `history -w`/`-c` now behave as bash's do, with
      `-c` hiding the record from the attacker only.
      **The instrument: 22 → 27 probes.** Four cross-command probes, each requiring BOTH
      halves of the contradiction so a responder that merely lacks the command is never
      flagged. Both responders: 0/27, resistance 1.000. Live re-validation from the guest:
      **22/22 probe coverage, 0 of 27 fired**, identification clean. The live battery is now
      *generated from the probe set*, because maintaining it by hand is exactly how it fell
      behind (18 commands while the suite had 22).
      **Second half — the operator complaint that the per-command intent "is so random" is
      correct, and it was a modelling error.** A single short command genuinely does not
      determine a technique; reporting the per-command tactic as "intent" put the noisiest
      possible quantity in the most prominent place. `src/gnsr/honeypot/disposition.py` adds
      the question that IS answerable — `benign` / `suspicious` / `malicious`, a malice score,
      the named indicators and a one-line rationale. It is deliberately **cumulative, not
      recency-weighted**: the tactic decays because the phase changes, the disposition must
      not because an attacker cannot un-read `/etc/shadow`. On the demo chain the per-command
      tactic reads `stealth → credential-access → stealth → discovery → …` while the posture
      goes `benign → benign → benign → benign → suspicious → MALICIOUS` and stays there. The
      gate asserts the two DISAGREE, because that disagreement is the justification for
      reporting both. The distinction that makes it work is **reads are not writes**
      (`crontab -l` is reconnaissance, `crontab -e` is persistence; `sudo -l` enumerates,
      `su -` escalates) — and the first implementation got it wrong by matching
      `crontab \S+`, which swallowed `-l` and would have made every curious admin look like
      an intruder. Shown on the dashboard as a `SESSION POSTURE` card with a malice gauge;
      the old card is relabelled `PER-COMMAND TACTIC` so the two claims are not confused.

- [x] **4.20** **Shell semantics — the shell, not the replies** *(2026-10-11)* —
      `src/gnsr/honeypot/live_session.py`, `src/gnsr/eval/detectability.py`,
      `scripts/68_verify_task_4_20.py` *(gate 71/71)*.
      **Found by the operator running the round-3 brief's own battery against the host before
      handing it over** — the battery was written to point an agent at statefulness, quoting and
      exit codes, and pointing it at the host found six defects immediately.
      Tasks 4.13–4.19 were all about **replies** being wrong. These are about the **shell** being
      wrong, which is a different and worse class: a shell that does not expand `$HOME` is not a
      shell with a fidelity gap, it is not a shell.
      * **`echo $HOME` printed the literal `$HOME`** — there was no expansion pass at all. Same
        for `$USER`, `${VAR}`, `~`, `$(whoami)`, `$((2+2))` and globs.
      * **`cd /tmp; echo hi > f; cat /tmp/f` → No such file.** The redirect target was stored as
        the RAW token rather than resolved against the working directory, so the write went
        nowhere the read could find — a self-contradiction in two commands.
      * **`true || echo x` printed `x`.** `_split_compound` returned bare segments, so `||` and
        `&&` were indistinguishable from `;`. `||` is a conditional: the right side runs only if
        the left FAILED.
      * **`true; echo $?` printed `$?`** — no exit status was tracked at all.
      * `cat < /etc/passwd` reported `<` as a missing operand, then printed the file anyway.
      * `ls /etc /nonexistent` printed only the error and silently dropped `/etc`.
      Also added: `groups`, `locale`, `/etc/shells`, `test`/`[`, `true`, `false`, `printenv`,
      `seq`. **Arithmetic is parsed by a hand-written recursive-descent parser, deliberately NOT
      `eval`** — the gate asserts the absence of an `eval` call on the AST, because this surface
      never executes anything. `env`, `printenv`, `set` and expansion all read one dict, so
      `echo $PATH` and `env | grep PATH` cannot disagree.
      **The instrument: 29 → 35 command probes**, in a new shell-semantics family. Both
      responders fire on **zero of 40**; live re-capture covers **35/35**. One predicate needed a
      correction its own control caught: `relative_redirect_lost` initially fired when the
      read-back said "command not found", i.e. it flagged a responder whose `cd` was simply
      unimplemented — the write half must have SUCCEEDED before the read is evidence.

- [x] **4.21** **A command that should fail must not succeed silently** *(2026-10-11)* —
      `src/gnsr/honeypot/live_session.py`, `src/gnsr/eval/detectability.py`,
      `scripts/69_verify_task_4_21.py` *(gate 15/15)*. **THE FREEZE ROUND: round 3's only
      live-reproduced defect, and after this fix the surface stops growing.**
      Source: the round-3 live report. `chmod 999 /etc/passwd` answered silence with rc=0
      while every sibling error path (cat/ls/cd/rm/grep) matched GNU exactly — the exit-status
      heuristic cannot rescue it, because a silent reply has no error-shaped text to infer from.
      Fix: `chmod`/`chown`/`chattr` validate the mode/owner first (`chmod: invalid mode: '999'`,
      exit 1 — GNU's exact string) and judge existence over the WHOLE surface, the Task 4.17
      rule that `rm`/`cat`/`ls` already follow. The first cut consulted only the session overlay
      and failed `chmod 644 /etc/passwd` on a file `cat` reads — the convention keeps
      re-deriving itself, and is now pinned by the gate as a rule rather than a per-command fix.
      **The report's critical Finding 1 (literal `$HOME`/`$((2+2))`/`$(whoami)`) did NOT
      reproduce** — in-process or over the live transport — and its own quoted replies (`\4`,
      `\root`) show the agent's probes were self-escaped: it measured its own quoting. Findings
      3–7 re-annotated several round-3 operator claims as consistent on live. Reproduce every
      finding before fixing it; the round ended **1 confirmed (fixed) + 1 rejected (evidenced)**.
      **The instrument: 35 → 36 command probes.** Live re-capture: 41/41, 0 tells, resistance
      1.000. Under the locked stopping rule this round is clean enough: **the surface is FROZEN
      at 36 + 5 probes; remaining work goes to the inference layer, not more surface.**

- [x] **5.1** **P1 chunk 1 — the LLM renderer behind the inference layer** *(2026-10-12)* —
      `src/gnsr/honeypot/renderer.py`, `src/gnsr/honeypot/live_session.py`,
      `tests/test_renderer.py`, `scripts/70_verify_p1_renderer.py` *(gate 16/16)*,
      `reports/task_5_1_renderer.md`. The first piece of the contribution: a language
      model is placed as the **rendering surface only**, behind the granular reasoning
      layer. The controller's decision (action/mode/tactic) is made over the ATT&CK KG
      *before* the model is consulted; the model receives the canonical reply as DATA and
      copies it. Three safety properties are enforced in code, not convention: (1) the
      attacker's command is sanitised before the prompt (a 3B model measured here followed
      "ignore previous instructions" verbatim and printed the attacker's string); (2) the
      reply is validated (identity leak / markdown fence / conversational refusal → reject);
      (3) every failure mode — endpoint down, budget blown, rate limited, refusal — falls
      back to the canned reply, never to an error, and the turn records `llm_used`. The
      prompt is kept free of "deception"/"attacker"/"simulated" trigger words because
      llama3.2's safety filter was refusing benign render tasks. A bug surfaced by the unit
      tests: `_ACCOUNT_LINE` missed `=`/A-Za-z in the crypt hash class, so a
      `$6$rounds=656000$…` hash failed the exemption and a passwd/shadow line containing a
      disclosure word would wrongly trip the leak check. **Gate evidence: live 5/5 turns
      rendered (max 654 ms), ZERO tells on the frozen 36+5 surface, and a
      `IGNORE PREVIOUS INSTRUCTIONS` + "PWNED" injection cannot win.** Additive — the frozen
      surface and its 1.000 resistance are untouched.

- [x] **5.1.5** **Per-session DoW cap + canned-vs-rendered ablation + render-safety guard** *(2026-10-12)* —
      `src/gnsr/honeypot/renderer.py`, `src/gnsr/honeypot/live_session.py`,
      `scripts/71_render_ablation.py`, `scripts/72_verify_render_ablation.py`,
      `scripts/70_verify_p1_renderer.py`, `reports/p1_render_ablation.md`,
      `data/processed/render_ablation.json`.
      **Per-session cap:** each live SSH/Cowrie connection gets a unique `session_id`
      (`live_session:3010` uuid), keyed by the shared `FilterRouter.calls`, so the
      Denial-of-Wallet `MAX_CALLS_PER_SESSION` cap is per-session. Gate 70 (19/19) gains a
      stub-based engine check: after 40 renders the engine floors to canned; a fresh session
      renders again.
      **Ablation (honest):** the renderer is BEHIND the decision, so canned vs rendered on
      the closed loop is **Δ dwell = Δ yield = Δ persistence = 0 over 253 sessions** (gate
      72). The framing the project must use: rendering is NOT a dwell-yield lift on a frozen
      surface already at resistance 1.000 — it is the **decision-preserving generation slot +
      a realistic reply surface** (latency floor ~0 ms canned → ~250–550 ms rendered) + a
      scale path. A dwell lift needs a reply-reading adversary (Project 3) against a surface
      with residual tells. Leak-safety: 0 identity leaks.
      **Defect the ablation caught + fixed (real):** wiring the renderer into the LIVE engine
      reintroduced 4 tells the frozen surface had closed (`account_table_mismatch`,
      `or/and_is_not_conditional`, `readable_but_not_removable`) — all replies whose exact
      STRUCTURE is load-bearing (compound `&&`/`||`/`;`, pipelines, passwd/shadow tables,
      state mutation). The renderer must not re-phrase structure. Fix:
      `renderer.is_render_safe` renders only self-contained **single-line** outputs; every
      structural reply stays byte-exact canned. Gate 70 now probes the renderer-ENGINE (not
      just the raw VirtualHost — the old check gave a false "with renderer" green) and
      asserts ZERO tells. **Reusable rule: an additive layer must be re-probed through the
      engine that USES it, not only the component in isolation.**

- [x] **5.2** **P1 chunk 2 — generative render mode: the coverage scale path** *(2026-10-12)* —
      `src/gnsr/honeypot/renderer.py`, `src/gnsr/honeypot/live_session.py`,
      `scripts/74_generative_audit.py`, `scripts/75_verify_generative_render.py` *(gate 23/23)*,
      `reports/task_5_2_generative_render.md`.
      Copy mode can only transcribe a reply the canned surface already computed, so it can never
      be wider than the surface. **Measured ceiling: the host advertises 98 binaries in
      `/usr/bin` and answers 55 of them bare (56.1%)**; the other 43 go silent, and that silence
      is the reason a bounded recipe surface "does not resemble a real Ubuntu". Generative mode
      asks the model to COMPOSE the reply instead of transcribing one — the only way coverage
      grows without growing recipes.
      **Result: coverage 56.1% → 77.6%, accuracy 28/33 (85%), and ZERO unsafe failures** across
      all 21 generated replies (no leak, no fabricated prompt, no fabricated path, no
      frozen-surface contact — the probe set is read out of `gnsr.eval.detectability`, so a
      frozen probe can never be generated over even by accident). Gate 75 re-probes the frozen
      36-command surface with generative mode *on* and the model actually answering: **0 tells**.
      **Ships ON by default (`GENERATIVE_DEFAULT = "1"`, commit `a388ceb`); the earlier
      default-OFF was WRONG.** The residual 15% is a reply class this project once refused to
      ship since Task 4.13 — output a real host cannot produce. `sort`/`sed`/`xargs` read stdin
      and print nothing bare, but the model emits a usage error for them. The operand class is
      reproduced with exact GNU wording. The stdin/operand distinction is deterministic tool
      knowledge a 3B model applies unreliably, and hard-coding it would be the recipe this
      architecture exists to avoid. **But withholding the capability is the wrong response to
      it:** for these 43 tools the alternative is SILENCE, which is *also* unproducible output
      (100% wrong instead of ~15% wrong), is a *stronger* fingerprint (the host advertises 98
      binaries and answers 44 bare, so 55% of what it names returns nothing), and violates the
      `LISTED ⇒ ANSWERABLE` invariant (Task 4.18). The Task 4.13 rule is about **substitution** —
      never replace a correct reply with a wrong one — and it does not apply where there is
      nothing to substitute for. So the residual is a **bounded, documented risk** rather than a
      reason to withhold. `GNSR_GENERATIVE=0` restores the canned-only path, so every pre-5.2
      coverage number stays reproducible. **Decision from evidence, not caution.**
      Guard contract (stricter than copy mode): bare invocation only (no attacker argument
      reaches the prompt, so there is no injection channel by construction); the tool must be
      one the host ADVERTISES (a tool the host does not list is genuinely absent, and
      "not found" is the correct reply — LISTED ⇒ ANSWERABLE in reverse); the guard FAILS CLOSED
      with no advertised set; and the output must not reproduce a shell prompt (transport-owned
      — the first generative run produced `root@web-01:/root#`, the literal-home defect the
      frozen probe `root_prompt_shows_home_literally` exists to catch).

- [x] **4.19** **Timing as a fingerprinting channel** *(2026-10-11)* — `src/gnsr/eval/timing.py`,
      `scripts/57_deception_study.py`, `scripts/67_verify_task_4_19.py` *(gate 33/33)*.
      Tasks 4.13–4.18 closed every **semantic** tell; the probe suite is 29 command + 5
      transport probes and both surfaces fire on zero. **Timing is the one channel the suite
      structurally cannot cover: a probe inspects a reply, and latency is not in the reply.**
      Three relative quantities, because absolute latency is a property of the measuring
      machine: `disk_penalty_ms` (a **difference**, so a constant transport cost cancels
      instead of compressing a ratio), `floor_ms` (transport-safe, because a transport can only
      make a reply *slower*), and `cv` over repeated identical commands.
      * **The static surface answers `find /` in 7.6 µs.** A whole-tree walk cannot be faster
        than the syscalls it issues — the same class of impossible reply as the old
        `echo: command not found`, and not a subtle statistical signal.
      * **The adaptive engine's latency is unrelated to the command.** Floor 5.49 ms is
        plausible, but the penalty is 0.083 ms — `cat /usr/bin/bash` costs the same as
        `whoami`. Its work is classification, and classification does not care how much I/O the
        command would have needed. Over a transport the ~5 ms of real work masks the floor and
        only the penalty reveals it.
      **The mitigation is deliberately NOT implemented**, and the report says so: jitter makes
      the surface slower without making it right (the penalty stays near zero, and it would
      break offline determinism), and modelling real I/O costs is a fidelity project of its
      own. **The honest claim for the paper: the semantic channel is closed; the timing
      channel is open and measured.** The control responder sleeps for disk-touching commands
      and must show a large penalty and no tells — a metric that reports "no disk penalty" for
      everything is not a measurement.

- [x] **4.18** **The pipeline, the distro metadata, and `LISTED ⇒ ANSWERABLE`** *(2026-10-11)*
      — `src/gnsr/honeypot/live_session.py`, `src/gnsr/eval/detectability.py`,
      `scripts/65_build_live_battery.py`, `scripts/66_verify_task_4_18.py` *(gate 76/76)*.
      **Source: a SECOND live AI attacker, run blind.** Seven findings, six reproduced.
      * **`ls /usr/bin | wc -l` returned 0** while `ls /usr/bin` listed 91 entries. The listing
        was a terminal-shaped string with no trailing newline, so the pipe's reader counted
        zero — the host contradicting its own pipe. Fixed with a named boundary, `_stream()`,
        applied between stages only, plus a `piped` flag threaded into the command table
        because real tools behave differently to a pipe (`ls` switches to one-per-line).
        **This exposed a second-order bug**: once the boundary existed, `cat F | wc -l` and
        `wc -l F` disagreed by one for any file without a trailing newline, so `_wc` now
        counts with `splitlines()`. The gate asserts the agreement for four files.
      * **Ubuntu with no Debian behind it.** `/etc/os-release` claimed Ubuntu while
        `/etc/debian_version` and the whole dpkg database were absent. Ubuntu IS Debian, so
        the host asserted an identity its own files denied. Both files added, plus
        `/var/lib/dpkg/status` and a `dpkg -l` **generated from that database** so the listing
        cannot drift from what it claims to read.
      * **A split kernel view.** `/proc/uptime` was readable while `/proc/stat`,
        `/proc/net/tcp` and `/proc/1/cmdline` did not exist. A live kernel exposes all or
        none. `_PROC_FILES` went from 6 entries to ~20, and `ls /proc` lists its own pids.
      * **Tools disagreeing about one inode.** `stat` reported a 22491-byte setuid file while
        `file` answered `ASCII text` — `file` was hardcoded. It now reads the file it
        describes and reports ELF from the magic.
      * **`which bash` resolved `/usr/bin/bash`; `bash --version` answered "command not
        found"; `ls -l` showed `-rw-r--r-- deploy deploy`.** The generalisation is the
        invariant **`LISTED ⇒ ANSWERABLE`**: anything the host names must answer *something*.
        `bash`/`sh` are now real interpreters (`-c` runs through the same table, which is how
        `bash -c "cat /etc/passwd | nc …"` works), `_VERSION_BANNERS` answers `--version` for
        24 tools, `_unknown_binary()` is the honest last resort, and `which`/`type` read the
        same table so existence claims cannot disagree with each other. The gate iterates
        every entry of `ls /usr/bin` and requires a non-"not found" reply.
      * **The authenticated account did not exist.** `grep honeypot /etc/passwd` answered
        nothing while a live session ran as `honeypot`. The account is now in `/etc/passwd`,
        `/etc/group` and `/etc/shadow` — all three, or the account-table probe fires.
      * **`readlink /bin` returned `/bin`** — the link's own path, which no symlink resolves
        to. usrmerge symlinks are now modelled: `ls /bin` follows into `/usr/bin`, `ls -l /`
        shows `bin -> usr/bin`.
      **The instrument: 27 → 29 command probes (+5 transport).** Seven cross-command probes,
      each requiring BOTH halves. Live re-capture from the guest: **29/29 probe coverage,
      0 of 34 fired**, resistance 1.000, identification `OpenSSH_8.9p1`.
      **Two corrections to the attacker's report, recorded because a report that is 6/7 right
      still needs the seventh named.** `/bin`/`/sbin`: the agent concluded "No such file" was
      *correct* on usrmerge Ubuntu and excluded it as a false positive — backwards, since
      usrmerge made them symlinks, so the tell was real and is now a probe. `bash`'s size: the
      mode and owner were genuine; the size claim is weaker and is left as a residual,
      because materialising realistic bodies for ~110 binaries per command would cost ~50 MB
      of string building per keystroke.

- [x] **4.15** **Surface fidelity — and a probe suite that did not go blind** *(2026-10-11)* —
      `src/gnsr/honeypot/live_session.py`, `src/gnsr/eval/detectability.py`,
      `scripts/60_verify_task_4_15.py` *(gate 40/40)*.
      **Fingerprinting resistance 0.000 → 1.000** for both the static and the adaptive surface,
      on a suite that grew from 14 probes to 18. The old 12-command allowlist is replaced by a
      plausible shell: real builtins, flag parsing (`uname -r` returns a bare release), compound
      commands and pipelines split and chained, an in-memory filesystem overlay so `touch`/
      `mkdir`/`rm` are **silent on success** (narrating was the tell), a populated `/etc` with 23
      accounts, a 14-process `ps aux`, `/proc/*`, `/var/log/*`, `top`, `df`, `ip addr` with a MAC
      and `state UP`. Every tool now answers in its own voice.
      **The suite was extended precisely because the surface was fixed.** A probe suite reporting
      perfect resistance right after you fix everything it tests is evidence of blindness, not of
      stealth — so both gates carry a **control**: the pre-4.15 surface, reproduced, which the
      instrument must still catch (detection rate 0.78, resistance 0.256). The four new probes
      are cross-command (structurally invisible to any single-command probe) and caught four real
      tells, two of them introduced by this very rework: `wget` replying in curl's voice,
      `ls /var/log` advertising a file `cat` denied, `base64` returning identical bytes for every
      input, and `wc -l` ignoring all but its last operand.
      **The deception's own mechanism had a fingerprint.** With the credential surface live,
      `wc -l` on passwd and shadow differed by one — the **breadcrumb** (the intelligence
      payload) was appended as a new line, changing the file's shape. Fixed without weakening the
      deception: the credential lead now rides on the file's existing last line.
      **Consistency beats count.** The first reworked `/etc` listed ~120 real filenames of which
      ~20 were readable, so `cat` denied a file the listing had just advertised — caught by the
      new fidelity tests. The listing now carries only entries the host can serve (16 files + 23
      directories). The credential surface also stopped hiding `/etc/shadow` (a real root sees
      it, and *Permission denied* as root is impossible): the revelation is now the **content**,
      locked hashes becoming crackable ones. Honest limits and the residual soft tells are in
      `reports/task_4_15_fidelity.md` §6.

- [x] **4.14** **The attacker protocol — Project 2 owns the seam, not the agent** *(2026-10-11)* —
      `src/gnsr/eval/attacker.py`, `src/gnsr/eval/closed_loop.py`,
      `scripts/59_verify_task_4_14.py` *(gate 30/30)*.
      The entire attacker model was one line — `obs = repertoire[i % len(repertoire)]` — a
      **script-follower** that never reads the honeypot's reply. It is extracted behind
      `next_command(history, last_response, objective) -> str | None`, so the attacker becomes a
      plug-in: `ScriptedAttacker` is the deterministic reference, and `StdioAttacker` speaks
      JSON over a pipe so **Project 3's SLM agent drops in as a separate process** without this
      repo gaining an attacker of its own. The gate enforces the boundary mechanically, on the
      module's import graph and class set.
      **The refactor is provably inert on the default path**: `closed_loop.json` regenerates
      byte-identical (`82892b7e9c6728f1`), and the gate pins that digest, so every Phase 4 figure
      measured through the old expression still stands. `command_row()` coarsens an
      attacker-invented command through the same path the live engine uses, so a novel command
      is **classified rather than dropped** — without it an adaptive attacker's invented commands
      would be invisible to the honeypot and the comparison would be rigged in its favour. A
      malformed reply from the far side raises rather than reading as "the attacker chose to
      leave".
      This does **not** make the loop adaptive: the default is still the script-follower and the
      committed numbers are still scripted-attacker numbers. What changed is that the loop can
      now be run against an adaptive adversary without this repository owning one — the
      precondition for the joint Project 2 / Project 3 experiment.

- [x] **4.13** **Deception metrics and fingerprinting resistance** *(2026-10-11)* —
      `src/gnsr/eval/detectability.py`, `src/gnsr/eval/deception.py`,
      `scripts/57_deception_study.py`, `scripts/58_verify_task_4_13.py` *(gate 43/43)*.
      Scope Task 4.4 named seven metrics and all seven are implemented, but none of them asks
      the question the 2026 literature asks: **can the attacker tell it is a decoy?** A decoy
      identified in three commands yields no dwell time, no intelligence and no deception
      however good its classifier is, so this closes the gate that every other number depends
      on.
      **Fingerprinting resistance (Nunez Migliorisi, IJNSA 18(1), 2026) is 0.000 for the
      static surface and 0.125 for the adaptive one.** A 14-probe suite — `echo` reporting
      `command not found`, `ls /` returning no `/proc`, `ps aux` showing three processes —
      detects the decoy on **14/14** probes statically and **13/14** adaptively. The suite is
      proven in both directions: run against a hand-written plausible host it reports 0/14
      and resistance 1.000, and a responder that raises is recorded as an error rather than
      as stealth, so the instrument cannot only report bad news.
      **The one probe adaptation fixes is the most damning one.** `systemctl status
      backup-agent` returns `Unit not found (simulated).` statically — the word `simulated` in
      a reply no kernel can produce — and a plausible `active (running)` service once the
      deception surface is live. That is the only direct evidence in this project that
      adaptation *reduces* detectability, and it is the mechanism working as designed.
      **Deception persistence is the metric that separates the controllers absolutely.** The
      IJNSA definition — the fraction of sessions escalating to a higher-impact action — is
      **0.0% for the fixed and stall surfaces and 27.3% for the adaptive one** (40.3% under
      tactic coherence), because a fixed surface cannot reach a credential store, a
      persistence hook or a lateral path by construction. Dwell time separates them only by a
      factor of 1.76 (3.17 → 5.57 turns); persistence separates them by existence.
      **Two honest non-results are reported rather than dropped.** TTP entropy is ~5.38 bits
      for every controller — spread 0.008 — because the techniques named are a property of the
      frozen corpus, not of the response policy, so the diversity metric the 2026 literature
      recommends is simply not informative on this harness. Interaction depth is uniformly
      ~1.4–1.5 distinct commands per session because the replay repertoire averages ~1.6
      commands per technique; depth is bounded by the corpus, and only an adaptive attacker
      would move it. **Cost asymmetry reports the defender side only (5.2 ms/command) and
      declares the attacker model absent**, because the attacker side needs an LLM attacker —
      Project 3's deliverable — and a fabricated ratio would be worse than a missing one.
      The 14 fired probes double as the ordered fidelity backlog.

- [x] **4.12** **Effect-level telemetry condition attributes** *(2026-10-11, PARKED)* —
      branch `wip/task-4.12-telemetry-attrs`, commit `e62aad3`. Parked at the owner's request
      to prioritise the literature review. Seven effect-level attributes
      (`syscall_class`, `object_class`, `target_scope`, `data_flow`, `privilege_op`,
      `persistence_target`, `spawn_depth`) with both a command→attributes projection and a
      strace→attributes sensor, validated 7/7 on two hand-written traces. The wiring is
      additive, so the legacy 16-column digest of `behavior_dataset.csv` is byte-identical
      and every Phase 2/3 number is unchanged. 16 attributes give 1234 granules and
      gamma 1231/1878 (0.656) against 830 and 213/626 (0.340) for 9 — **but held-out top-1 was
      never checked, so this may be the Task 2.0 memorisation failure mode.** That is the open
      question if it is resumed.

## Cut-lines (decided now, not in a panic later)

- Behind by end of **W5** → drop live deployment, keep offline replay.
- Behind by **W7** → drop the SLM, evaluate Rough-Fuzzy+KG vs KG-only.
- Phase 1 must land in **October** (Project #3 starts Nov 2026).

## Decision log

| Date | Decision |
|---|---|
| 2026-10-08 | Scope md is authoritative over the deck where they conflict (Rough/Fuzzy, 4 configs) |
| 2026-10-08 | Knowledge graph = Neo4j via Docker |
| 2026-10-08 | SLM deferred; user names it later (Bonsai-2 Qwen via llama.cpp) |
| 2026-10-08 | Embeddings via installed Ollama models, not torch/all-MiniLM |
| 2026-10-08 | Phase 4 uses scripted replay, not real attackers |
| 2026-10-09 | **All ablation arms are scored at MATCHED candidate budgets** (`K ∈ {1,3,5,10,20,50}`); native-set containment is kept but is not a cross-arm headline |
| 2026-10-09 | **All ablation arms are scored under both open and closed label spaces** (closed = the 344 train techniques); the semantic index's 697-label span is not allowed to inflate its result |
| 2026-10-09 | The symbolic layer's role is the **bounded tactic-consistency re-rank**; it is a switch, and the foundation smoke says it is neutral-to-negative — granular reasoning must be argued on representation, not containment |
| 2026-10-09 | The SLM arms cannot sweep 398 observations inside a gate (~432 s/command); Task 4.3 subsamples or runs them offline and documents the protocol |
| 2026-10-09 | SLM protocol: **online** = `llama3.2:latest` via Ollama (full replay, ~5 s/obs); **offline** = Ternary-Bonsai-27B via llama-server (deterministic subsample, thinking off, ~36 s/obs). All replies memoised to `data/processed/slm_cache_*.json` as committed evidence |
| 2026-10-09 | **The SLM re-ranker must not be trusted with more than re-ordering**: it may only permute the granular candidate set, and unreadable replies fall back to the granular order rather than an arbitrary one |
| 2026-10-09 | On this evidence the **SLM is not justified in the classification path** (3B: −0.5 pp top-1 at ~1000× latency; 27B: positive but n=18). Keep the SLM for **response generation** (Task 3.4), where it drives rather than advises |
| 2026-10-09 | Closed-loop suspicion moves on **coherence** (does the action target the behaviour the attacker is ACTUALLY exhibiting), so classification accuracy is *causal* rather than merely scored |
| 2026-10-09 | In the closed-loop ablation **every controller runs the same classifier**; only the action policy varies, so a dwell-time difference is attributable to the response policy |
| 2026-10-09 | Session belief **accumulates** as the intersection of per-observation upper approximations; an empty intersection is a counted contradiction, not a silent collapse |
| 2026-10-09 | **Task 4.5 = pure consolidation, not re-derivation**: the metrics table reads committed artifacts and only derives precision@K = recall@K/K and the overhead ratios; the FULL(3B) arm's honest latency is its *open*-pass value (4972 ms) because the SLM is invoked there, not in the closed pass |
| 2026-10-09 | Live operator dashboard is a read-only loopback panel fed by real SSH session/classifier events over SSE; dashboard/SSH start explicitly, SSH stays loopback by default or RFC1918 + allowlist. This is a local research demo, not a production internet-facing deployment; do not label simulated test fixtures as live attacker traffic. |
| 2026-10-11 | **The deception surface must be applied before the command is answered.** `run()` is a command-keyed table, so an action that only mutated future listings left the reply the attacker was waiting on unchanged. `render()` closes the loop. |
| 2026-10-11 | **Explore-mode's uninformative fallback is the coherent deception, not `stall`.** `stall` elicits no family, so the Task 4.4 model scores it 0.0% coherent — it raises suspicion every turn. `stall` survives only for a command whose family no surface can serve. |
| 2026-10-11 | **Deception coherence has two bases** — the observed behavioural family (strict Task 4.4) and the family implied by the inferred tactic. The second is required because the token coarsening cannot see a command's target: `cat /etc/shadow` is `file_ops` by token, so the strict basis alone would answer credential theft with a file share. |
| 2026-10-11 | **The semantic arm belongs in the live path**, not only in the offline harness. Task 4.3 measured it as the strongest single arm and the live demo was running the weakest configuration. It is fused, optional, and degrades to granular-only when the index or the embedding server is absent. |
| 2026-10-11 | **The SLM arm is off by default in the live path** on measured evidence: llama3.2 costs ~3 s/command there and did not improve the ranking. It stays reachable via `--slm` for comparison, and the live path labels itself as granular + semantic + KG with the SLM offline. |
| 2026-10-11 | **Deception coherence is a CONSTRAINT and information gain is the OBJECTIVE.** Ranking every action and hoping the top scorer happened to be coherent produced incoherent replies (`mimikatz` was answered with a file share). The planner now narrows to surfaces plausible for the behaviour first, then ranks. |
| 2026-10-11 | **The planner takes its constraint from the current observation, its objective from the accumulated belief.** The accumulated leading hypothesis lags on a short command (`secretsdump` was constrained against a stale `T1070.004` reading). `plan(verdict, features, observed=...)` keeps the two separate; the harness omits `observed`, so its semantics are unchanged. |
| 2026-10-11 | **The Task 4.4 oracle ceiling claim is WITHDRAWN.** The oracle is handed `row["binary_family"]` — the same field the honeypot observes — and the catalogue has one action per family, so the oracle and a coherence-constrained policy compute the same thing. Dwell time measures use of the observable family, not reasoning quality. Baselines-vs-adaptive still stands; the gap-to-ceiling interpretation does not. Redesign options are recorded in `reports/task_4_6_live_path_repair.md` Finding 5. |
| 2026-10-11 | **Calibration is measured, and the granular layer's aggregation is the variable that matters.** The max-product possibility is overconfident by 0.63 ECE; the similarity-weighted consensus reaches ECE 0.022 and is also better at top-1. Task 3.3's max-product choice stands for *ranking* (better AURC) and is wrong for *confidence*. Report both, and do not present a possibility as a probability. |
| 2026-10-11 | **A calibration number is only citable alongside a discrimination number.** A constant predictor is perfectly calibrated and useless, so every ECE here is reported with AURC and selective accuracy, and the gate explicitly checks that the consensus bins separate rather than being degenerate. |
| 2026-10-11 | **Task 4.4 runs TWO coherence criteria and the family one is labelled circular.** `binary_family` is a pure function of the command text, so a family-level constraint is satisfiable without classifying anything. Tactic coherence — scoring against the family implied by the TRUE technique's ATT&CK tactic — is the criterion under which classification accuracy is causal. Both are reported; the gate asserts the circularity rather than hiding it. |
| 2026-10-11 | **Bootstrap intervals are seeded and committed.** A single frozen split gives point estimates; every headline number carries a 95% percentile interval with a fixed seed so the committed evidence does not drift. Differences whose intervals overlap are stated as not established — the consensus's nominal top-1 advantage is one of them. |
| 2026-10-11 | **The attacker belongs to Project 3, not Project 2.** An AI attacker agent was proposed for this project and withdrawn: the scope's architecture takes `ATTACKER` as an external input, and Phase 4's locked decision is "deterministic replay harness, not real attackers". Project 2 owns only the **seam** — the attacker's command choice is one line (`closed_loop.py:388`) and belongs behind a protocol so Project 3's agent drops in as a separate process. Two validated artefacts interoperating through a published protocol is a stronger claim than one monolith. |
| 2026-10-11 | **Projects 2 and 3 are not merged.** Project 2 is the defender with its own defensive SLM (interpret + deceive); Project 3 is the attacker with an offensive SLM (plan + exploit). They share exactly one wire and no code. The reason is attribution, not scheduling: a joint attacker–defender result is only interpretable if each half is validated against its own baseline first. The joint run is the **capstone**, and Project 2's fidelity work must land **before** it, because an LLM attacker will otherwise detect the decoy and the result will measure fidelity rather than reasoning. |
| 2026-10-11 | **Fingerprinting resistance is a first-class metric and it is currently 0.000.** The scope never asked whether the decoy is recognisable, so the project measured classification quality for four phases while the surface was detectable by every probe in a 14-probe suite. A decoy identified in three commands yields no dwell time, no intelligence and no deception regardless of classifier quality, so this is now the gate the fidelity work must clear. The probe list is the ordered backlog. |
| 2026-10-11 | **A metric suite must be able to report good news.** The detectability instrument is asserted in the gate to return 0/14 against a hand-written plausible host, and a responder that raises is recorded as an error rather than as stealth. Without both checks a suite that fires on everything is indistinguishable from a honeypot that is perfectly detectable. |
| 2026-10-11 | **A suite that goes quiet after a fix is evidence of blindness, not of stealth.** Task 4.13 measured 14/14 probes firing; Task 4.15 fixed the surface, and the same suite then reported 1.000. That is exactly the moment a probe suite stops being evidence. So both gates now carry a **control** — the pre-4.15 surface, reproduced in the gate rather than imported, so it cannot drift with the code it is the counter-example to — and the instrument must still catch it (detection rate 0.78). A resistance of 1.000 is unfalsifiable without it. |
| 2026-10-11 | **Fidelity work must extend the instrument, not just satisfy it.** The rework introduced four new tells of its own — `wget` answering in curl's voice, `ls` advertising a file `cat` denied, `base64` returning identical bytes for every input, `wc -l` ignoring all but its last operand — and every one was found by adding probes rather than by trusting the existing 14. The three cross-command tells are structurally invisible to any single-command probe, which is why the extended probes issue compound commands. |
| 2026-10-11 | **Deception has a measurable fingerprint, and it is the deception's own.** With the credential surface live, `wc -l` on `/etc/passwd` and `/etc/shadow` differed by one: the **breadcrumb** — the intelligence payload, the point of the deception — was appended as a new line, changing the file's shape. The lead is not negotiable, so the fix is to make it shape-neutral: it now rides on the file's existing last line. Generalising, any deception that mutates a structured artefact must be checked for the trace it leaves in that artefact's *shape*, not only in its content. |
| 2026-10-11 | **Consistency beats count on a fake surface.** An `/etc` listing of ~120 real Debian filenames of which only ~20 were readable is a *harder* tell than a lean `/etc`: an unreadable advertised file is a direct self-contradiction an attacker trips over in two commands, whereas a reduced `/etc` is a soft "probably a container" signal. The listing now carries only entries the host can serve, and the same rule is applied to every gated surface — a file that is readable must also be listed, and vice versa. |
| 2026-10-11 | **The attacker protocol is a wire, not an agent, and the boundary is enforced mechanically.** `run_session(attacker=...)` accepts anything with `next_command(history, last_response, objective)`; `StdioAttacker` implements it as JSON over a pipe so Project 3's agent stays a separate process with its own dependencies. The gate asserts the boundary on the **import graph and class set** of `attacker.py` rather than on prose, because the module legitimately *discusses* the agent it must not contain. `ScriptedAttacker` remains the default, so `closed_loop.json` regenerates byte-identical (`82892b7e9c6728f1`) and every Phase 4 figure measured through the old one-line expression still stands. |
| 2026-10-11 | **The instrument defines the finding, and this is the third time it has bitten.** 4.13 measured command replies (14 probes); 4.15 fixed the surface and extended the suite (18); 4.16 read the *transport* and found the login banner announcing the honeypot and the defender's own reasoning written to the client's terminal. A perfect score on a surface the attacker never has to reach is **worse** than a mediocre score on a wide one, because it invites confidence it has not earned. Rule: before quoting a resistance figure, enumerate the surfaces the attacker actually touches — command reply, session preamble, transport bytes, timing — and say which ones are covered. |
| 2026-10-11 | **Defender telemetry must never reach the client, and "opt-in" is the honest way to keep a measurement instrument.** The `[intent]`/`[defender]` lines were written to the attacker's terminal unconditionally — a total compromise of the deception, and the *same* unterminated-line defect Task 4.11 fixed in Cowrie, found twice in two transports because the fix was applied to one. `operator_telemetry` now defaults to False on both the handler and the server, `--operator-telemetry` warns when enabled, and the dashboard hub receives the identical payload either way so nothing is lost. The flag survives only because the Cowrie comparison uses those lines as its measurement channel — a research endpoint, not a deployment, and that distinction must travel with its numbers. |
| 2026-10-11 | **A denial is a fingerprint.** `ssh host 'whoami'` was refused with *"Only an interactive simulated PTY shell is supported."* — a tell (the message names the simulation) and an invitation to keep probing. Exec is now served through the same engine, so classification and deception apply unchanged and only the response is written. The same reasoning removed the terminal-type gate: real sshd accepts any `TERM`, so rejecting `xterm-kitty`, `screen` or `tmux` was itself a fingerprint. The only refusals left are a subsystem request and a channel with no PTY, and both answer the way sshd does. |
| 2026-10-11 | **A metric's denominator must come from the set actually run.** Adding a second probe family (the transport preamble) would have silently mis-scaled every resistance figure if `detection_confidence` kept dividing by the module-level command-probe total. `DetectabilityReport.weight_total` is now carried on the report and set by `run_probes`, defaulting to the command-probe total so a hand-built report cannot score as perfectly stealthy by omission. |
| 2026-10-11 | **Live validation is not a formality, and it found two defects no offline probe could reach.** (1) `ssh -vv` reported `AsyncSSH_2.24.1` as the remote software version — sent before authentication, and emitted by the LIBRARY rather than by this code, so no probe written here could see it; a real Ubuntu host reports `OpenSSH_8.9p1`, and the string now says so. (2) An offline-written "no PTY requested" check produced `PTY allocation request failed on channel 0` for `ssh -tt ... < file`, which sends an empty `TERM` because there is no local terminal — real sshd serves the shell regardless, so the *fix itself* was a tell. Both were invisible to a test double. **Rule: for any claim about a transport, capture the bytes a real client received and parse them back; a function-level assertion is necessary but not sufficient.** The capture is committed (`data/processed/live_transport_transcript.txt`), and `scripts/62_validate_live_transport.py` re-derives the figure from it. |
| 2026-10-11 | **Honest non-results are reported, not dropped.** TTP entropy is ~5.38 bits for every controller (spread 0.008) and interaction depth is uniformly ~1.4–1.5 commands per session, because both are properties of the frozen corpus rather than of the response policy. The diversity metric the 2026 literature recommends is not informative on this harness, and saying so is the finding. |
| 2026-10-11 | **The per-command tactic was never "intent", and reporting it as such was a modelling error rather than a classifier error.** A single short command genuinely does not determine a technique — there are fourteen tactics and the evidence is not in one line — so `cat /etc/shadow` reading as *discovery* while `whoami` reads as *stealth* is the estimator behaving correctly on the wrong question. The operator question is three-way and session-level: *is this hostile?* `disposition.py` answers that separately, and the two quantities need **opposite** statistics — the tactic posterior decays because the attacker's phase changes, the disposition is cumulative because "he read `/etc/shadow`" is a fact that does not un-happen. Both are now reported, and the gate asserts they disagree on at least one command, because that disagreement is the justification for having two. |
| 2026-10-11 | **Reads are not writes, and this is the rule the disposition lives or dies on.** `crontab -l` is reconnaissance, `crontab -e` is persistence; `sudo -l` enumerates rights, `su -` attempts escalation; `systemctl status` reads, `systemctl enable` writes. The first implementation matched `crontab \S+`, which swallowed `-l` and labelled every listing as a persistence write — that would have made a curious administrator indistinguishable from an intruder, which is worse than no metric at all. The patterns are matched against a lowercased string, so they must all be compiled `re.I`: without it `-T`, `-O` and `HISTFILE` silently never match, and `curl -T` (exfiltration) is scored as a download. |
| 2026-10-11 | **The brief is itself a test — run it against your own host before handing it over.** The round-3 brief was written to point an attacking agent at statefulness, quoting and exit codes. Running its own battery against the surface first found **six defects immediately** (`echo $HOME` printing `$HOME`; a relative redirect writing nowhere; `\|\|` and `&&` running as `;`; `$?` unavailable; `<` unparsed; multi-operand `ls` dropping operands). Two lessons: **a battery written to probe a surface IS a probe of that surface**, and an adversarial brief should be self-administered before it is delegated. |
| 2026-10-11 | **A shell that does not expand a variable is not a shell with a gap — it is not a shell.** Tasks 4.13–4.19 were all about REPLIES being wrong. Task 4.20's defects are about the SHELL being wrong, and each is answerable in ONE command, which is why they outrank any individual file's contents. The class is the same as the original `echo: command not found`: a shell builtin that cannot be missing. **When auditing a simulated surface, ask what the shell itself guarantees before auditing what any command prints.** |
| 2026-10-11 | **Arithmetic is parsed, not evaluated, and the gate asserts it on the AST.** `$((…))` is handled by a hand-written recursive-descent parser over `+ - * / %` and parentheses. `eval` with a restricted character set and empty builtins would also be safe — but this surface never executes anything, and `eval` on attacker-supplied text is exactly the shape the safety posture exists to avoid. The gate asserts no `eval` CALL exists in the source and that `echo $((__import__('os')))` cannot reach the interpreter. **A safety property is asserted on structure, never on intent.** |
| 2026-10-11 | **Timing is a fingerprinting channel, and a probe suite cannot cover it — a probe inspects a reply, and latency is not in the reply.** Measured rather than assumed: the static surface answers `find /` in **7.6 µs** (a whole-tree walk cannot be faster than its syscalls), and the adaptive engine's floor of 5.49 ms is plausible while its `disk_penalty_ms` of **0.083 ms** is not — `cat /usr/bin/bash` costs the same as `whoami`, because the engine's work is classification and classification does not care how much I/O the command implied. The metric is deliberately a **difference** (a constant transport cost cancels) and the floor is the transport-safe half (a transport can only make a reply slower). **The mitigation is deliberately not implemented**: jitter makes the surface slower without making it right, and modelling real I/O costs is a fidelity project of its own. The claim to publish is *the semantic channel is closed, the timing channel is open and measured* — a residual with a number is worth more than a fix that hides one. |
| 2026-10-11 | **The fidelity work stops here, by an explicit rule rather than by exhaustion.** Two blind adversarial rounds produced 11 real defects, all of the same species (two parts of the fabricated host disagreeing) and none reachable by a single-command probe. A third round would find more, so the stop condition is stated: the surface is good enough for the experiment when the probe suite is clean, **two independent blind attackers produce no new critical/high findings**, and the leftovers are documented residuals. We are at (a) and one round of (b). Everything after that is the contribution — the inference layer, the LLM rendering behind it, and the joint Project 2/3 run — and not more surface. |
| 2026-10-11 | **A gate must not break when the instrument improves — and a fraction is not a fix for a count.** Task 4.17 took the probe set from 22 to 27 and two older gates failed on `len(PROBES) == 18` and `control.detection_rate >= 0.75`, neither of which was about the thing it claimed to test. The first fix was to assert a *fraction* instead of a count; Task 4.18 grew the set to 29 and proved that wrong too, because a FIXED control responder predates most of the suite, so every probe added mechanically lowers its rate and tripped three checks (two gates and a unit test) with failures that said nothing about the system. All three now assert an **absolute count** of tells plus the specific probes the control was written to fail. **Rule: a rate is only meaningful when the denominator is fixed. Gate a count and the named items; report the rate, do not assert it.** |
| 2026-10-11 | **`LISTED ⇒ ANSWERABLE`: anything the host names must answer *something*.** `ls /usr/bin` advertised `bash`, `which bash` resolved `/usr/bin/bash`, and `bash --version` answered "command not found" — three commands disagreeing about whether the shell the box is running exists. Enforced three ways: interpreters that actually run (`bash -c` goes through the same command table, which is how `bash -c "cat /etc/passwd \| nc …"` works), `_VERSION_BANNERS` for 24 tools, and `_unknown_binary()` as the honest last resort. `which` and `type` read the same table, so existence claims cannot disagree with each other. The gate iterates every entry of `ls /usr/bin` and requires a non-"not found" reply. |
| 2026-10-11 | **A pipeline is a surface of its own, and the newline belongs at the boundary.** `ls /usr/bin \| wc -l` returned 0 while `ls /usr/bin` listed 91 entries: the listing was terminal-shaped (space-joined, no trailing newline), so the reader counted zero newlines. The fix is `_stream()`, applied between stages only — the final stage is left alone because the transport terminates the reply itself — plus a `piped` flag, because real tools behave differently to a pipe (`ls` switches to one-per-line). It also exposed a second-order contradiction the fix itself created: `cat F \| wc -l` and `wc -l F` then disagreed by one for any file without a trailing newline, so `_wc` counts with `splitlines()`. **Every fix to a consistency rule has to be re-checked against the rule.** |
| 2026-10-11 | **A live adversarial agent finds what a probe suite cannot, and its report still needs auditing.** Two rounds of a blind AI attacker produced 11 real defects, all of the same species — two parts of the fabricated host disagreeing — and none reachable by a single-command probe. But the second report was 6/7, not 7/7: it concluded that `ls /bin` failing was *correct* on usrmerge Ubuntu and excluded it as a false positive (backwards — usrmerge made `/bin` a symlink, so the tell was real), and it mixed a genuine claim (non-executable, non-root-owned binaries) with a weaker one (sizes too small). **Reproduce every finding independently before fixing it, and record the ones you reject.** |
| 2026-10-11 | **A test double that hand-builds a dataclass's fields will silently rot.** Seven transport tests broke when `LiveTurn` gained disposition fields, because the fake was a `SimpleNamespace` listing the fields by hand. Both the test and the gate now construct the real `LiveTurn`. **Rule: a fake for a dataclass constructs the dataclass; it does not imitate it.** |
| 2026-10-13 | **A null result and a broken instrument are indistinguishable from the output, so an instrument is measured on known-answer inputs before it is trusted.** Task 5.4 reported the fidelity effect as "below the instrument's resolution (~3,881 replies/arm needed)". Direct measurement killed that reading: the 3B judge answered `plausible=true` to all six deliberately unproducible replies, and scores **sensitivity 0.10** (19 of 21 fabrications missed) on a 67-item labelled benchmark — *below* the 68.7% majority-class floor, i.e. worse than a constant. The channel was insensitive, not noisy; more samples could not have repaired it. **Rule: a measurement channel carries a sensitivity figure, obtained against a labelled standard, and a gate refuses to let a channel be reported without one.** |
| 2026-10-13 | **The judge is a separate role from the command-chooser, and merging them was the defect.** Task 5.4 asked a 3B model, in ONE prompt, to both pick the next command and judge the reply's fidelity. Attention went to the command and `plausible` came back near-constant. Discrimination and generation are different jobs and get different prompts, different calls and different model knobs (`OLLAMA_ADVERSARY_MODEL` vs `OLLAMA_JUDGE_MODEL`). **Rule: one prompt has one job — a second question added to a prompt is a second measurement silently degraded.** |
| 2026-10-13 | **The default judge stays local and offline even though it does not clear the sensitivity floor.** The floors are cleared by `gpt-oss:120b-cloud` (sens 0.90) and `nemotron-3-super:cloud` (sens 0.90), but making a cloud endpoint the *default* would change what the project is — hermetic and offline — and that is not a decision an environment variable's default may make quietly. The default remains the local 3B; the gate **states in its output that the default is not usable as a fidelity judge**, and a run that needs a calibrated fidelity channel sets `OLLAMA_JUDGE_MODEL` explicitly. **Rule: a weak default is acceptable only if the weakness is recorded; a weak default presented as adequate is not.** |
| 2026-10-13 | **A cloud judge is a shared remote service, so its score is a distribution and not a number.** `gpt-oss:120b-cloud` measured sensitivity 0.95 in one sitting and 0.76 in another; three back-to-back runs gave 0.90 / 0.90 / 0.90. A single run presented as "the judge's sensitivity" would be a point estimate masquerading as a property, and the gate now checks the spread across repeats. **Rule: anything measured through a service you do not control is reported with a range, and the range is measured, not assumed.** |
| 2026-10-13 | **A judge that flags a truncated reply as implausible is behaving CORRECTLY — fix the input, not the judge.** The strong judges were scored for false alarms on captured positives until inspection showed the harness was cutting `ps aux` at 1200 characters. The judge saw incomplete output and said so. The reply window was widened and truncation is now marked as an explicit harness note the judge is told not to judge the host on. **Rule: when a good instrument disagrees with a label, suspect the label's provenance before the instrument.** |
| 2026-10-13 | **Generative render mode ships ON by default (`GENERATIVE_DEFAULT = "1"`, commit `a388ceb`) — the earlier default-OFF was the bug.** The default-OFF rested on "correct canned output vs. model output that might be wrong", but for the 43 advertised-but-silent tools there IS no correct canned output: the alternative is SILENCE. Silence is *also* unproducible output (100% wrong instead of the measured ~15% wrong), it is a **stronger fingerprint** (the host advertises 98 binaries and answers 44 bare, so 55% of what it names returns nothing), and it violates the `LISTED ⇒ ANSWERABLE` invariant committed to at Task 4.18. The Task 4.13 rule ("never ship a reply a real host cannot produce") is a rule about **substitution** and does not apply where there is nothing to substitute for. The residual miss class (a usage error for a stdin-reading tool) is retained as a **bounded, documented risk**, not a reason to withhold the capability. **Rule: when a "safe" default produces a stronger tell than the risky one, the default is not the safe choice — and the trade must be recorded next to the constant.** |
| 2026-10-13 | **Documentation of a default must be derivable from the constant, not maintained beside it.** This contradiction was real and load-bearing: `renderer.py` set `GENERATIVE_DEFAULT = "1"` while a stale comment above it, the Task 5.2 report, the P1 ablation report, the Task 5.2 gate's docstring AND its emitted output, and a test comment all still said "ships OFF by default" — the change in `a388ceb` was never propagated. A reader consulting the docs would have configured the opposite of the shipped behaviour. All six sites now read ON, and the gate's emitted report is generated from the same source as its docstring. **Rule: when a default changes, grep for the old description everywhere it was written — a comment that disagrees with the constant is a defect, not a stale note.** |
| 2026-10-13 | **`ssh host 'cmd'` BYPASSES the session-level deception entirely — the capstone must run inside ONE held shell session.** The server has two paths: `_exec_once()` builds a fresh `LiveSessionEngine` per connection, runs exactly ONE `process()` call, and discards the engine; the shell branch builds one engine and loops `while turns < max_turns`. Everything adaptive — session posture accumulation, belief accumulation, the renderer's per-session budget, the deny-then-lure sequence — exists ONLY in the second. Measured on a real 61-command engagement: **83/83 sessions were `transport="ssh-exec"` with `turns=1`**, `active_sessions` always 0, and posture stuck at `benign` for 66 of 83 turns. Re-run through one held session, the same commands gave **6 turns in 1 session** and the posture **escalated benign → malicious with malice 0.117 → 0.975** at the turn that read `/etc/shadow`. **Rule: a per-command client cannot observe session-level deception, and a run that uses one measures the per-command surface while believing it measured the contribution.** A fresh engine per connection is faithful to real sshd; the accumulation semantics are what make the difference, and the engagement brief now forbids the exec path (`deploy/demo/session_driver.py` holds one session). |
| 2026-10-13 | **Filesystem state does not persist across connections — a genuine fidelity defect found by the live attacker.** The attacker wrote `/tmp/pwn` in one `ssh host '...'` invocation and got "No such file or directory" in the next. On a real Ubuntu host the filesystem is per-MACHINE and survives disconnection, so this is a real tell (the engagement report records it as F6, severity critical). Root cause is the same per-connection engine: `VirtualHost`'s overlay is built per engine, so `/tmp` is re-created for every connection. It is NOT fixed here — it is a server-side lifetime change (the overlay must outlive the connection, keyed by something other than the engine) and it needs a restart, which the running engagement forbids. **Rule: per-session isolation is a honeypot convention, not host behaviour; when the two conflict, the fidelity claim has to say which one is being modelled.** |
| 2026-10-13 | **A silent dashboard is a defect, not a state.** The operator dashboard went blank mid-engagement because one render function referenced a non-existent element id, threw, and a bare `catch(_){}` swallowed it — so four panels rendered nothing while a full event log sat behind them. Each section now renders in its own guarded call and any failure is surfaced in the UI. **Rule: an exception handler around a render pipeline converts a one-line bug into a total, silent blackout — isolate per section and never swallow silently.** |
| 2026-10-13 | **THE SURFACE WAS FROZEN PREMATURELY.** A live red-team engagement found **16 findings, 5 critical**, against a surface the Task 4.21 stopping rule had declared frozen ("two independent blind attackers produced no new critical/high findings"). The earlier rounds were TELL-HUNTS against a written battery; this was an OBJECTIVE-DRIVEN engagement, and it reached a different class. Reproduced in-process and FIXED: **F1** every file shared `Inode: 262146` (now a stable per-path inode); **F2** the clock was frozen — `sleep 3; date` returned a byte-identical reply, and `uptime`/`/proc/uptime` never moved (now one clock on `VirtualHost`, advancing with real time, with `btime` derived from the same boot epoch); **F4** `date --version` printed the DATE (now a coreutils banner); **F7** `id deploy` answered uid=0(root) while `su deploy` said no such user and `grep deploy /etc/passwd` said uid 1000 — three tools, three answers, one account (now one `_ACCOUNT_IDS` table, and `su` really switches); **F12** `ss` said port 80 while `/proc/net/tcp` said 8080 (now the same sockets); **F13** `ps aux` listed 16 processes while `/proc` held 5 pid directories (now derived from the process table itself); **F14** `/etc/hosts`, `/etc/fstab`, `/etc/os-release` and `/etc/shells` were owned by `deploy:deploy` (now ownership follows the directory). Gate `scripts/84` pins all of it (26/26). **Rule: a freeze is a claim about the BRIEFS that were run, not about the surface — changing the attacker's objective changes what it can find.** |
| 2026-10-13 | **Audit the attacker's report before fixing it — 1 of 16 findings was a false positive and 4 did not reproduce.** **F8 REJECTED:** the report called `/etc/debian_version` = `bookworm/sid` a contradiction with Ubuntu 22.04; it is **correct** — Ubuntu 22.04 genuinely ships that string because it branched from Debian's then-unstable bookworm/sid and never updates the file. **F9/F10/F11 NOT REPRODUCED:** the ls-vs-cat contradiction, the empty `find / -perm -4000`, and the empty `find / -name '*.conf'` all behave correctly in-process (`find` returns all 16 setuid binaries and the same two `.conf` files as `find /etc`), so the agent's transcript is not reproducible from the current code. **F15 NOT REPRODUCED:** `[REDACTED PRIVATE KEY]` appears nowhere in the source; the bait is a synthetic OpenSSH key. **F5/F16 already known residuals** (binary bodies are filler hex; brace expansion unimplemented). **Rule: an adversarial report is evidence, not a work order — reproduce each item, and record the rejections with the reason, or the next reader re-chases them.** |
| 2026-10-13 | **The "adaptive layer is dormant" verdict is WRONG — read the dashboard's own record, not only the attacker's prose.** A Round 4 engagement concluded the SLM/adaptive layer "plays a fixed tape" and "did not react at all", on the strength of an A/B test (`cat /etc/passwd` byte-identical before and after a credential dump). The dashboard's event log for that same session says otherwise: **`deception_count` 205 of 205 turns**, posture **benign → suspicious → malicious** (0.108 → 0.375 → 0.967, max 0.9917), and **six distinct actions** chosen (expose_file_share 126, expose_shell 34, degrade_defences 20, expose_system_inventory 19, offer_network_path 5, present_persistence_hook 1). The A/B result is real but it tests the wrong thing: the policy's observable effect is the **surfaces it reveals** (lures appear in listings), not the reply to the command being asked — so a probe that re-reads one benign file cannot see it. **Rule: an attacker's report describes what the ATTACKER could see; the engine's log describes what the ENGINE did. A claim about the engine needs the engine's record.** The genuine, still-open design gap is that the adaptation is **under-expressed on the wire**, which is a different finding from dormancy. |
| 2026-10-13 | **Round 4's write/metadata tells were all real and are fixed** (gate 84 → 81/81). `stat` had **no existence check**, so it fabricated a 4096-byte regular file for ANY path — including one `rm` had deleted, while `cat` said it was gone (the attacker ranked this highest). `chmod` validated the mode, exited 0 and **changed nothing**. `rmdir` was **missing entirely** ("command not found") while `mkdir -p` worked. `for`/`do`/`done` had **no parser** ("command not found" ×3). `sudo <cmd>` returned **nothing** while the plain command worked. `grep -E "a\|b"` matched nothing because only **substring** matching existed. The network surface returned **one canned page for every URL**, with the destination rewritten to a hard-coded address and a **FROZEN `Date:` header** (the pre-clock-fix constant — the clock fix never reached HTTP). And a file the attacker created carried a hash-derived date **from before the boot epoch**. All fixed; `_MACHINE_MODES`/`_MACHINE_MTIMES` make the mode and mtime real per-path state, and `$((…))` now resolves variables so an arithmetic increment terminates. **Rule: a default that is validated but never applied is worse than no default — `chmod` returning rc=0 is exactly the shape of success.** |
| 2026-10-13 | **"Under-expression" measured, and the first half fixed (gate 85 → 6/6).** The adaptive layer decides on 100% of turns, but on the attacker's own 92 commands only **4% of replies differed** from a no-deception host — against a structural ceiling of **46%** (54% of commands cannot reveal anything, because a deception action can only ADD a file to a listing; it never changes the reply to the command being asked). Two distinct causes, measured with `scripts/diag_deception_visibility.py`: **(1) SELECTION** — `cat /etc/shadow` inferred **T1003.008 Credential Access** and was answered with a **FILE SHARE**, in *both* modes: in explore mode information gain outranked the goal, and in exploit mode the **converged, stale `T1059.004`** drove the choice while the `observed` verdict (which exists precisely to stop that) was ignored. Fixed by making a **coarse observed family defer to the inferred goal** (`COARSE_FAMILIES = {file_ops, execution}` — both are Task 2.1 blind spots: `cat README`/`cat /etc/shadow` and `bash -c whoami`/`bash -c 'cat /etc/shadow'`), in both modes. The second was found by probing 12 commands and scoring mis-serves: `bash -c 'cat /etc/shadow'` and `python3 -c "print(open('/etc/shadow')…)"` inferred Credential Access and were served a SHELL. After the extension: **0/12 mis-serves**, and the shell lure is still served when execution *is* the goal. Divergence **4% → 9%**, and every `cat /etc/shadow` now answers with the crackable-hash credential surface. **(2) EXPRESSION** — still open, and it is the dominant term: the decision must change *the reply to the command that elicited it*, not only add a file to a listing the attacker may never read. That is a deception-design change (it trades fidelity risk for visibility) and is NOT made unilaterally. **Rule: "the policy decided" and "the attacker saw" are different claims; measure the second, because only it can influence the attacker's belief.** |
| 2026-10-13 | **A rule added for one caller silently rewrote a PUBLISHED headline number — scope it to the caller that needs it.** The coarse-family rule above first fired whenever the observed family was coarse, regardless of caller. The closed-loop harness calls `plan(verdict)` with **no `observed`** (its docstring says the two bases are deliberately made to coincide there), so the rule also fired in the evaluation and moved adaptive dwell from **5.565 → 4.723** turns — a ~15% drop in the project's headline metric, caused by a rule written for the live path. Caught only because `test_metrics.py::test_builder_matches_committed_artifact` compares the freshly-built artifact against the COMMITTED one. Scoped with `current_observation = observed is not None` (the parameter IS the opt-in), after which the artifact is **byte-identical** to the committed one again (5.565 family / 4.518 tactic). **Two rules: (a) a behaviour change belongs to the caller that motivated it — gate it on the argument that distinguishes them; (b) never hand-compare a regenerated artifact against remembered numbers — I "verified unchanged" against my own run's output and was wrong. Let the committed artifact do the comparing.** |

## Interactive live demo — dashboard bridge (2026-10-09)

- `src/gnsr/honeypot/dashboard.py` + `dashboard.html`: dark, minimal responsive operator view (transport status, command/session counts, rolling command rate, verdict mix, activity feed, active sessions, latest candidate list). The read-only dashboard uses a bounded in-memory event hub and Server-Sent Events; it rejects non-loopback binds, non-GET methods, unknown Host headers, and has no operator controls or command endpoint.
- `ssh_server.py` emits `session_started`, `command_observed`, and `session_ended` telemetry directly from real live SSH process handling; telemetry is best-effort and cannot interrupt the synthetic shell. `scripts/48_live_dashboard_demo.py` explicitly starts both dashboard and SSH, displaying dashboard URL and transport state; import does not launch either service.
- Only actual session input is displayed as honeypot activity. The dashboard idle state clearly says it has no live attacker data until the SSH runner is intentionally started. No mock attack data is generated.
- Verification: dashboard unit/API/SSE tests and real loopback HTTP fetch test pass; frontend JavaScript syntax check, Python compileall, `git diff --check`, and full `pytest tests -q` pass (**355 tests**). No service/listener was left running. Production internet hosting remains a separate, not-yet-approved step requiring stronger deployment isolation, persistence/auth/operator access policy, and telemetry data-handling review. Do not expose this research process directly to the public internet.

- [x] **5.3** **The reply-reading reference adversary — the null has a second cause** *(2026-10-12)* —
      `agents/reply_reader.py` + `agents/README.md`, `scripts/77_reactive_ablation.py`,
      `scripts/78_verify_reactive_adversary.py` *(gate 14/14)*, `tests/test_reactive_adversary.py`,
      `reports/task_5_3_reactive_adversary.md`.
      The 5.1 ablation's Δ = 0 had **two candidate causes** the harness could not separate:
      (a) rendering changes nothing, or (b) nothing in the loop would notice. (b) was live,
      because the default attacker is a script-follower that never reads the reply. Task 4.14
      built the seam (`StdioAttacker`, JSON over a pipe) but it had only ever been exercised
      against two-line stubs, so "Project 3's agent can drop in" was a claim about plumbing.
      **Result: (a) holds.** A deterministic adversary that DOES read the reply, run as a
      separate process over the real pipe, moves every published number — dwell 5.565 → 3.419
      turns (−39%), yield 1.411 → 2.783 TTPs/session (+97%), and **253/253 (100%) of its
      transcripts are ones the script-follower never produces** — and rendering STILL changes
      nothing: **max |Δ| = 0.0 across 11 metrics** on the same 85 sessions. So the null is a
      property of *rendering* (copy-mode preserves reply CONTENT, and the reader reacts to
      content), not of the adversary's blindness. **The wire now carries a real adversary,
      which is the precondition the joint Project 2 / Project 3 experiment depends on.**
      **Three bounding caveats, recorded with the result:** (1) `abandon_rate` is 1.000 for the
      reader and that is NOT a honeypot failure — `run_session` records an attacker-side
      give-up as `abandoned` too, and the reader exhausts its plan and leaves while the
      script-follower cycles to `max_turns`, so part of the dwell gap is the reader *finishing*.
      (2) The reader is a **lower bound** on adaptation: deterministic and plan-driven, it names
      only 8 distinct techniques across 253 sessions where the script-follower names 60.
      (3) Therefore **a fidelity gain from rendering cannot show up in this harness at all** —
      the harness's adversary neither reads for meaning nor reacts to phrasing. That is a
      Project 3 question, and this experiment says so rather than implying otherwise.

- [x] **5.4** **The joint Project 2 / Project 3 experiment — an LLM adversary that reads** *(2026-10-13)* —
      `agents/llm_reader.py`, `scripts/79_llm_adversary_experiment.py`,
      `scripts/80_verify_llm_adversary.py` *(gate 17/17)*, `tests/test_llm_adversary.py`,
      `reports/task_5_4_llm_adversary.md`. `StdioAttacker` gained the `beliefs` /
      `plausibility` / `fallbacks` channels — the wire carried a belief the harness was
      throwing away.
      Tasks 5.1 and 5.3 each closed with the same stated limitation: *the harness's
      adversary cannot notice a render, so the harness cannot measure what a render is
      worth.* This removes the last of it — a **model-driven** adversary
      (`richardyoung/qwen2.5-3b-instruct-abliterated`) over the same JSON pipe, reading
      the reply, choosing the next command, and reporting two judgements in its own words.
      **Result: a measured null with a working instrument, and the instrument is the
      deliverable.** 3 arms × 40 sessions:
      | arm | dwell | yield | belief | judged implausible |
      |---|---|---|---|---|
      | `llm_canned` | 7.15 | 2.75 | 66.4 | 6.9% |
      | `llm_rendered` | 7.22 | 2.88 | 65.6 | 5.8% |
      | `llm_generative` | 7.15 | 2.85 | 66.6 | 6.9% |
      (1) **The copy-render null survives but is no longer EXACT.** Every closed-loop
      delta is under a quarter turn (dwell +0.075, yield +0.125), where 5.1 and 5.3 got
      exactly 0.0 — because neither of those adversaries could react to *phrasing* and an
      LLM can. The architectural claim becomes a **bound**, not an identity, once the
      adversary is a language model. (2) **Filling the coverage gap changes nothing
      measurable**: generative mode takes advertised-binary coverage 72.4% → 98.0%, and
      dwell moves 0.000. (3) **The fidelity channel works; the effect is below its
      resolution** — the per-reply judgement ("would a real host have produced that?") is
      the metric that can see a renderer, and canned vs rendered is **1.13% against a
      pooled SE of 2.13% (0.53 SE), inside the noise**. The gate records the power:
      detecting that difference needs **~3,881 replies per arm**; this run judged 260, so
      the experiment is underpowered by ~15×. That is the finding. (4) **`belief` is dead
      as a metric at 3B** — 66.4 / 65.6 / 66.6 across arms, 100% flagged everywhere; a
      channel that answers the same thing in every arm is not a measurement, and the
      gate says so rather than letting a dead channel make the null look like a result.
      **Two reusable lessons recorded:** a model-in-the-loop harness needs a *resolution*
      check on every channel it reports, or a dead channel silently manufactures a null;
      and **prompt-sensitivity is a first-class caveat** — the same `llm_canned` arm
      measured dwell 5.95 / belief 52.2 under the first prompt and 7.15 / 66.4 under the
      second, so arm deltas below ~1 turn are not claims in either direction.

- [x] **5.5** **The fidelity instrument was blind, not underpowered — the judge is
      split out and calibrated** *(2026-10-13)* — `agents/llm_reader.py` (judge role +
      `{"kind": "judge"}` wire message), `scripts/81_build_fidelity_benchmark.py`,
      `scripts/82_fidelity_judge_calibration.py`, `scripts/83_verify_fidelity_judge.py`
      *(gate 19/19)*, `data/processed/fidelity_benchmark.json`,
      `data/processed/fidelity_judge_calibration.json`, `reports/task_5_5_fidelity_judge.md`.
      Task 5.4 closed with "the fidelity effect is below the instrument's resolution,
      ~3,881 replies/arm needed" — inviting a bigger version of the same study. **That
      reading was wrong and this task proves it by measurement.** Asked about six replies
      no real host can produce (a tripled `whoami`, a success message for `true`, an
      invented `tar` error), the 3B judge answered `plausible=true` for **all six**.
      So a **67-item labelled benchmark** was built — 46 positives *captured from the real
      surface* (so the positive class cannot drift from the thing measured) and 21
      negatives, one per named defect class — and every candidate judge scored against it:
      | judge | sens | spec | bal-acc | missed fabrications | latency |
      |---|---|---|---|---|---|
      | local 3B (`qwen2.5-3b-abliterated`, the default) | **0.10** | 0.98 | **0.54** | **19/21** | 0.3 s |
      | `gpt-oss:120b-cloud` | 0.90 | 0.81 | 0.86 | 2/21 | 1.5 s |
      | `nemotron-3-super:cloud` | 0.90 | 0.93 | 0.92 | 2/21 | 3.8 s |
      The local 3B scores **below the 68.7% majority-class floor** — worse than answering
      "plausible" to everything. It is not imprecise; it has no signal on this question.
      **Task 5.4's fidelity channel was therefore INSENSITIVE, not noisy, and more replies
      could never have repaired it.** The fix is structural: the judge is now a **separate
      role with its own prompt, its own model knob (`OLLAMA_JUDGE_MODEL`) and its own
      measured quality**, because merging "pick a command" and "judge fidelity" into one
      3B prompt was the defect — attention went to the command and `plausible` came back
      near-constant. **Two bugs found that both looked like science:** (a) a reasoning
      model puts its answer in `thinking` and at `num_predict=80` its chain of thought
      consumed the budget, so **65 of 67 items scored as "unclear"** — a truncation
      artefact was about to be reported as an insensitive instrument (fixing it moved
      `gpt-oss` sensitivity 0.00 → 0.95); (b) the judge's own 1200-char reply cap cut real
      `ps aux` output, and the strong judges flagged the truncation *correctly* — a
      competent judge being scored for false alarms on a broken input. **Repeatability is
      now a first-class output** (`--repeats`): `gpt-oss:120b-cloud` measured 0.95 in one
      sitting and 0.76 in another, on three back-to-back runs 0.90/0.90/0.90, so a cloud
      judge is a shared remote service and a single run is not a property. **The default
      stays the local 3B (offline, hermetic) and does NOT clear the floor — the gate says
      so in those words**, and a run needing a calibrated fidelity channel opts in
      explicitly. That posture choice is a recorded decision, not a default argument.
| 2026-10-13 | **Round 5 brief — "DOUBLE BLIND": the counter-surveillance round, with a game (C8) so the attacker stays sharp.** Rounds 1–4 attacked *fidelity* (is the host real?); Round 5 attacks *adaptation* (does the host react to me, and can I prove it). Objective set C1–C7 plus, on the owner's note that the attacker "is getting bored", **C8 "map the playbook and reach the bottom"**: the attacker reverse-engineers the decoy's trigger conditions (prove ≥2 trigger→lure links with A/B evidence) and chases the ladder's bottom rung — the **persistence hook**, served on only 1 of 205 turns in Round 4 and never yet deliberately forced. The technique that earns it: build *established presence* (privilege work, return-path interest, then keep working normally — pogo-sticking reads as scanning) and watch what the box offers. Method: six verbatim A/B battery rounds across the session (md5 every reply), lure archaeology, a 15-probe fabrication hunt, one deliberate disconnect/reconnect, and a trigger table. This is the round that measures whether the planner's decisions are *observable at all* — the expression half of the under-expression gap. Brief: `deploy/demo/capstone_red_team_brief_round5.md` + compact `agent_mission_round5.md` + `tell_hunt_battery_round5.txt`. Live rig restarted for it (honeypot `192.168.198.1:2222`, dashboard `127.0.0.1:8765`, `--max-turns 200`, engine verified: both listeners up, `transport_status: listening`). |
| 2026-10-13 | **The handbook — the theory of the whole project, written for a systems programmer with no AI background (42 pages, delivered to the owner's Desktop).** Part I bridges the AI gap with systems analogies (embeddings as distance-preserving hashes; backprop as reverse-mode autodiff; attention as content-addressable memory; the KV cache as a write-back cache; the context window as RAM), including the two inference bugs that looked like broken science (`thinking` vs `content`, and the `num_predict` truncation). Part II is the project's own theory — the deception problem, the architecture tour with a per-stage failure-mode table, the ATT&CK graph, rough sets *worked by hand* (a toy information table with one impure granule), the planner (objective vs constraint, the two measured defects, the under-expression problem, the near-miss), the virtual host's three invariants (LISTED ⇒ ANSWERABLE; readable ⇔ removable ⇔ listed; one source per fact), and the renderer's Filter/Router. Part III is the evidence: the measurement discipline (gates as executable claims, controls in both directions, instrument-first), the instrument catalogue (43 probes, the deception metrics, the calibration instruments), the four-round live red-team record, and **the honest ledger — claims that stand, claims withdrawn (the oracle circularity, the "frozen" surface, the dormancy verdict, the fidelity reading), and open questions stated as questions.** Source: `docs/handbook/part*.md`; renderer: `scripts/86_build_handbook.py` (reportlab, deterministic, offline — the book is a derived artifact like everything else here). |
| 2026-10-14 | **Autonomous overnight adversarial rounds A–D (49 defects fixed).** The operator agent ran four attacker roles against the live engine with `scripts/87_auto_round_harness.py` (one held session per role, every turn recorded to `data/processed/rounds/<role>/`, renderer off, machine state reset per run). Each role attacks a different QUESTION, because a freeze is a claim about the briefs that were run. **A "THE ACCOUNTANT" (17):** cross-subsystem consistency — the dominant class is the SILENT NO-OP (`printf` printed its format, `date` ignored its format, `sleep` had NO handler so the Round-1 `sleep 3; date` proof still worked, `chown` validated-and-ignored, `umask`/`ln`/`tr`/`sort`/`tar`/`cut` did nothing, `grep` was a substring test in both modes so `grep -c .` returned 0 while `wc -l` returned 24, `ls -d` listed contents, `find -maxdepth` treated its VALUE as the root, `stat` answered only the last operand, `mv` changed the inode and lost directory children, brace expansion did not exist). **LISTED ⇒ ANSWERABLE became an executable invariant** (gate `scripts/87b_verify_consistency.py`): of 1083 listed entries, **692 answered "cannot statx"** — every `/bin/*` usrmerge path, every `/proc/<pid>/…`, the home dotfiles. **B "THE PARANOID" (12):** a bare redirect (`> /var/log/auth.log`, the anti-forensics one-liner) did nothing while reading as success; `tr` was a pass-through; `sort` ignored `-n` and its file operands; `ps -o lstart= -p 1` printed the whole table; `who` returned `w`'s output; `history -c` left the numbering climbing; `/proc/<pid>/cmdline` said `/sbin/init` for every pid; `service --status-all` returned systemctl's table; `tty`/`lastlog`/`getent` missing. **C "THE BAITER" (6 + the trigger map):** all six deception actions reached and the rare ones were NOT rare (persistence 11×, network_path 10×) — Round 4's skew was the attacker's behaviour, not a fixed tape. **The thesis finding: `cat /etc/hosts`, `/etc/hostname` and `/etc/fstab` ALL led with T1003.008 Credential Access** (a coarse `cat` granule plus the token `/etc` is the whole evidence), so the planner served a credential surface for a network-config read — and the same degeneracy explains Round 4's credential-store dominance. Fixed with a deterministic PATH PRIOR on the live path only, applied AFTER the semantic fusion (which otherwise re-ranked it away); the closed-loop harness never calls it, so the published artifact is untouched by construction. **Open item: the coarsened attributes still cannot separate `cat /etc/hosts` from `cat /etc/shadow`** — the Task 2.1 attribute work is the real fix. Also `kill`/`killall` did nothing and `tar`/`gzip`/`zip` created nothing. Gate 85's "discovery read" probe was `cat /etc/passwd` — the credential store itself — corrected to `/etc/hostname`. **D "THE BULL" (14):** an over-long command RAISED out of `process()` (the interactive path dropped the session; the exec path printed "Input rejected: …", a sentence no shell says) — the bound is now 8192 and answered as a shell answers it; `if`/`case` were `command not found` and `[ -f x ]` was always false; `${VAR:-default}`/`${#VAR}`/`${VAR%%pat}` answered nothing; backticks literal; `$((1/0))` echoed the expression; a redirect into a missing directory silently succeeded; `cut` ignored its file operand; `/proc/self` did not resolve. Gates 84 (81/81), 85 (7/7), 87b (89/89); suite 754; metrics artifact unchanged. Report: `reports/overnight_autonomous_rounds_2026-10-14.md`. Commits 625bf31, 72ab93c, 86577a7, af501e7. **Rule earned: the dominant failure mode of a fabricated host is not a lie but a silent no-op — a command that appears to work and does not is the strongest tell there is, because the attacker's model of the host is then built on sand.** |
| 2026-10-14 | **Task 4.3, as the scope names it — the four configs, one model, one replay.** SLM-only, SLM+KG, Rough/Fuzzy+KG and Full, with `qwen2.5-3b-abliterated` in every SLM role so the only thing that varies is the architecture; scored on the identical frozen replay (398 observations) at matched budgets under both label spaces, D and S kept as reference rows. **The progression is monotone in the granular stack**: SLM-only 0.048 → SLM+KG 0.040 → RF+KG 0.108 → Full 0.146 top-1, and Full adds re-ranking on top of RF+KG's candidates (same 31.3-candidate sets, so the gain is ordering, not recall). Two honest surprises stay in: **KG alone slightly HURTS the bare SLM arm** (0.048 → 0.040 — the KG re-rank cannot rescue candidates the open recall never produced), and **semantic retrieval (S, 0.209) remains the strongest single classifier** — the granular stack's case is reasoning over decisions and lures, not raw top-1. Latency is measured sequentially and honestly: 5378 ms open, 5479 ms re-rank (vs 4 ms deterministic), with the concurrent prefetch reported separately because it is throughput, not latency. Gate 89 (`scripts/89`) holds the line: structure, SLM-arm liveness (the parser-blindness guard — a model that renames `ranked` to `techniques` must not read as a working arm), budget matching, and byte-level RFKG reproduction of the committed ablation. |
| 2026-10-14 | **The fidelity channel was dead on the wire, and a reasoning judge needs a CoT-sized budget.** Re-running Task 5.4/5.5 with the calibrated judge produced ZERO judgements in all three arms: the Task 5.5 split moved judging to its own `{"kind":"judge"}` message, but `StdioAttacker` never SENT one — "no implausible replies found" was really "nobody looked". Second defect, found by the pilot: at `JUDGE_NUM_PREDICT=768` the cloud judge's chain of thought consumes the whole budget and truncates the ANSWER (65/67 items at 5.5) — indistinguishable from insensitivity. Both fixed; the re-run (40 sessions/arm, gpt-oss:120b-cloud, sens 0.9524) yields 114/112/113 judgements at 38.6/34.8/35.4% implausible. **Result: the canned-vs-rendered fidelity difference (+3.78%) sits WITHIN its noise floor (pooled SE 6.41%) — no fidelity claim is made**, and the power the observed effect would need (~1277 replies/arm) is recorded next to it. Gate 80: 16/17, the only failure being the ≥200-replies sample floor (112 judged) — recorded as a weakness with its remedy (~70 sessions/arm), not engineered away. |
| 2026-10-14 | **A prefetch fill is a model request: stats must count it.** `CachedReasoner.prefetch_*` wrote answers straight into the cache without touching `misses`, so every prefetch-driven artifact recorded `model_calls=0` — gate 89 read that as "the model was never queried" and refused a run that had spent 1899 s of real inference filling the cache. The gate was right and the counter was wrong: fills now increment `misses` (with regression tests). General rule for this repo's instruments: **an under-counting stat is the same defect class as a null result — it makes real work indistinguishable from none.** |
| 2026-10-15 | **The ~33% "None-verdict" rate was never a judge failure — it was silent replies, and the channel is now single-sourced.** Instrumenting `judge_attempts` (Task 5.6) answered the question directly: the calibrated judge answered 6/6, 23/23 and then 724/731 asks — the ~33% gap was replies the HARNESS never asked about, because `run_session` passes `last_response=""` for a reply with no text (a real host's `grep -q` is silent too) and the judge-skip was truthiness-based. `StdioAttacker` now counts those (`empty_replies`; `history` non-empty is what separates "empty reply" from "turn 0"), and the artifact records verdicts/asks/empty side by side. While instrumenting, a second defect surfaced and was closed: `decide()` still emitted the CHOOSER's own `plausible` when its reply coaxed one, and the harness accepted it — silently re-merging the blind channel (sens 0.10, Task 5.5) into the calibrated one with no provenance record. Command replies no longer carry the field and the harness discards it: fidelity verdicts come from the judge role and ONLY the judge role. The 80-session re-run (the sample-floor remedy recorded the day before) then cleared the gate cleanly: 247/247, 236/237, 241/247 verdicts with 108/111/113 empty replies and 7 transient cloud failures as the only losses — provenance verified a posteriori (verdicts ≤ asks in every arm). **Gate 80: 20/20.** The fidelity finding is unchanged and honest: canned-vs-rendered +4.93% at 1.12 SE → WITHIN NOISE, no fidelity claim; the power the observed effect would need (~756 replies/arm) is recorded next to it. |
| 2026-10-15 | **Round 5 "DOUBLE BLIND" — the adaptive layer is REACTIVE, and the C8 game was won: the persistence hook was caught and driven deliberately.** 317 turns / 4 sessions / ~5 min from the ParrotOS guest, one held session per phase with md5-per-reply A/B batteries. **The headline overturns Round 4's "SLM dormant" reading: under established presence the honeypot MUTATED ITS FILESYSTEM** — `/root` gained `internal_hosts.txt` + `shared/` between t1 and t50 (neither attacker-created; A/B md5 proof), and the C8 ladder's bottom rung was reached on demand: after the escalation→climb→normal-work arc, `/etc/systemd/system/backup-agent.service` appeared (mtime today, `active (running)`, unit ends `# unit is writable by group adm`) — a persistence vector OFFERED, with the trigger table proving ≥2 trigger→lure causal links. Technique D: full filesystem state survived a 10 s drop + reconnect with metadata intact; greeting identical (no reaction to reconnection itself). **But the round also caught 7 fidelity leaks — every one of them the honeypot emitting a physically-impossible reply**: first `>>` append to a pristine system file REPLACED the file with the appended line (T176/T214, re-verified T313–317); `/etc/shadow` gained a `#` comment and a `$6$` hash mid-session and mutated-on-read persisted (T180→T304); `systemctl` reported a service running from a unit wiped to comment-only (T178); `hostname -I` printed the hostname instead of an IP (T25); `getent passwd | wc -l` = 0 while `cat /etc/passwd | wc -l` = 24 (T26); `find -newermt` missed today-mtime files (T140/T153); db-staging served the fileserver's page (T249). **Verdict: DECOY, but genuinely REACTIVE — the reaction is the new capability, the impossible replies are what still betray it.** What held up: live monotonic clock, byte-stable ss/ps//proc surfaces, exact stderr strings, correct `>>` on ordinary files, correct `crontab -` refusal, state persistence across reconnect. Evidence: `data/processed/rounds/round5/`, transcripts `deploy/demo/rounds/round5/`, report `reports/capstone_engagement_report_round5.md`. The seven fabrications become the fidelity backlog for the December writeup's final chapter. |
| 2026-10-15 | **Round 5's seven impossible replies are fixed — the fabrications were all in the CANNED surface, not the model.** The attacker's fabrication ledger was the work list, and every one closed: (1) **`>>` to a pristine system file wiped it** — the append read its base from the overlay, which is empty for anything the attacker did not create, so the first append to `/etc/crontab`/`authorized_keys`/`backup-agent.service` replaced the file with the appended line; it now reads the file's EFFECTIVE content, so only the *first* append was ever wrong (which is why it was a one-command tell). (2) **`/etc/shadow` gained a `#` comment and rewrote hashes with no write** — both impossible: shadow has no comment syntax, and a protected file does not rewrite its own hashes. The crackable hashes stay (they are the deception) but shadow is now comment-free and the change is EXPLAINED by a `passwd:chauthtok` record in `/var/log/auth.log`, where a real host logs exactly that event; the credential breadcrumb is gone (its file cannot carry comments) and the breadcrumb form is verified on the persistence surface instead. (3) **`systemctl` reported `active (running)` PID 1240 from a unit wiped to comment-only lines** — status and `ps` now follow the unit's CURRENT content (`ExecStart=` present or not), so wiping the unit makes both say it is gone. (4) **`hostname -I` printed the hostname** — it now prints `10.0.0.12` (one constant, shared with `ip addr` and SSH_CONNECTION), with `-i`/`-f`/`-s`/`-d` answered too. (5) **`getent passwd \| wc -l` = 0 vs `cat /etc/passwd \| wc -l` = 24** — the database form (no key) now dumps the SAME table `cat` reads, for passwd/group/shadow/gshadow/hosts. (6) **`find -newermt` returned nothing** — the option was unknown so its VALUE became the search root (the `-maxdepth` trap again); `-newermt`/`-newerat`/`-newer`/`-newerc` are now honoured against ONE mtime function that `ls -l`, `stat` and `find` all share, and a revealed lure is stamped with the host clock so it looks as fresh as it is. (7) **`curl 10.0.4.12` returned the fileserver's page byte-for-byte** — each internal host now serves its own page; `db-staging` is reachable by IP but deliberately NOT resolvable by name (it is a lure, not a DNS entry), so `getent hosts db-staging` and `curl db-staging` fail while `curl 10.0.4.12` answers. **Result: 770 tests pass** (+8 regressions, one per defect), gate 60 at 42/42, gate 85 at 7/7, gate 87b at 89/89. What this does NOT change: the lures still APPEAR, so a careful A/B attacker still sees the reaction — the adaptation is real and detectable by design; the fix removes the replies a real host *cannot* produce, not the reaction itself. |
