# Granular Neuro-Symbolic Reasoning for an Adaptive SSH Honeypot

**Amir** — Department of Computer Science, CS0447
October 2026

> **Development-era report.** This document preserves the original project record and its provenance markers. Current paper values are summarized in the repository README: semantic replay top-1 is 0.2286<!--nom:current paper semantic replay, application folder GNSR_paper_assets/rq1_paired_comparison.json-->, per-rule ECE is 0.2358<!--nom:current per-rule calibration, application folder GNSR_paper_assets/calibration_reanalysis.json--> for possibility and 0.0364<!--nom:current per-rule calibration, application folder GNSR_paper_assets/calibration_reanalysis.json--> for consensus, and the first-tactic proxy replaces the earlier oracle framing. Historical tables below are retained for traceability and must not be quoted as current results when a supersession note applies.

---

## Abstract

A honeypot records commands. It rarely says what the attacker is trying to do, and it
almost never decides what to expose next. This project models attacker intent as a
decision problem under uncertainty. A MITRE ATT&CK knowledge graph supplies symbolic
structure, a frozen corpus of 1878<!--m:metrics_consolidated>dataset>rows--> Atomic Red Team records supplies ground truth, and a
rough-fuzzy granular layer supplies the uncertainty: rather than forcing each observation
to one technique, it computes lower and upper approximations and treats the gap between
them as an object worth measuring. A controller uses that gap to pick the next deception
action.

The result is mixed and is reported as mixed. Granular reasoning loses to a semantic
retrieval baseline on accuracy (0.111<!--m:ablation>full_corpus>D>closed>top1--> against 0.231<!--m:ablation>full_corpus>S>closed>top1--> top-1 in the closed label space). A
fused scorer reaches 0.243<!--m:calibration>signals>fused>accuracy--> and has the best selective risk curve of five signals (AURC
0.635<!--m:calibration>signals>fused>aurc--> against 0.805<!--m:calibration>signals>granular>aurc-->). The adaptive controller completes 41.5% of sessions where a static policy completes 2.0% and a fixed stall completes none. An earlier reading of this result as "most of an oracle's advantage" is withdrawn: the oracle reads the same observable the controller reads, so the gap-to-oracle comparison is circular (Section 6.1). The defensible adaptive-gain measure is the tactic-coherence difference of +3.32<!--nom:tactic-coherence turn difference, task 4.4--> turns.

Most of the work was not building the system. It was discovering that the instruments
measuring it were broken. A fidelity judge scored 0.095<!--m:fidelity_judge_calibration>judges>0>sensitivity--> sensitivity while sitting below the
majority-class floor. A surface declared frozen yielded sixteen findings, five critical,
under a different attacker objective. A session-level deception was bypassed entirely by
the client path the engagement used. An oracle "ceiling" turned out to be circular. Those
failures, their cost, and the rules they produced are Section 7, and they are the part of
this work most likely to transfer.

---

## 1. Introduction

An SSH honeypot that serves a convincing filesystem still tells you very little. It logs
`cat /etc/passwd`, and the log is silent on whether the attacker was enumerating users,
hunting a credential store, or deciding whether the box was worth more time. The
defender's question is not which command ran but which technique was attempted, and what
the attacker will try next.

That is a classification problem with an awkward property: the honest answer is often a
set. `whoami` is consistent with several ATT&CK techniques, and picking one manufactures
precision the evidence does not support. Most honeypot analytics resolve this by ignoring
it. The uncertainty does not disappear; it reappears downstream where it is harder to see.

This project treats the ambiguity as the signal. Rough set theory gives a principled way
to compute what the evidence certainly implies and what it possibly implies. The distance
between those approximations measures how much the honeypot still does not know, and it is
directly actionable: a system that knows it is uncertain can expose a file that
discriminates between the surviving candidates.

Four contributions:

1. A knowledge graph over ATT&CK v19.2 (1813 nodes, 14157 relationships), used to annotate
   verdicts and to re-rank candidates by tactic consistency.
2. A five-level granule lattice over observation attributes, with measured purity rising
   from 0.239<!--m:metrics_consolidated>granule_lattice>L1 family>mean_purity--> at the coarsest level to 0.818<!--m:metrics_consolidated>granule_lattice>L5 full condition set>mean_purity--> at the finest.
3. A closed-loop controller that selects the next deception action to reduce candidate set
   size, evaluated against static, fixed-stall and oracle policies over 253<!--m:ablation>full_corpus>A>closed>sessions--> sessions.
4. A documented set of failures: withdrawn claims, blind instruments, and defects found
   only by a live adversary. Section 7.

The headline is uncomfortable. Granular reasoning did not beat a well-built semantic
retrieval baseline on the task it was designed for. What worked was fusing the two, and
what worked best was the controller, which gains most of the oracle's benefit without the
oracle's knowledge. The project's original premise is not supported by its own data, and
the report says so in the abstract rather than on page seven.

---

## 2. Related work

Honeypot research has concentrated on fidelity: making the served surface indistinguishable
from a real host. Cowrie and the medium-interaction SSH lineage established the form, and
recent work applies language models to generate replies that do not repeat. That line
optimises a different objective. A perfectly faithful honeypot that cannot say what the
attacker wants is an expensive log file.

Attacker modelling with ATT&CK is well established, and the graph used here follows the
public STIX representation. Prior systems use the graph to map observations to techniques
after the fact. This project uses it inside the decision loop, where tactic consistency
constrains which candidates survive.

Rough set theory, introduced by Pawlak, defines lower and upper approximations over an
indiscernibility relation. Its use in intrusion detection is not new, but most work uses it
as a feature-reduction step. Granular computing, in the sense of Zadeh and later Bargiela
and Pedrycz, treats information granules as the primary object. The rough-fuzzy formulation
used here follows that line, where granules carry a membership degree as well as a
boundary.

Neuro-symbolic hybrids are an active area, and the honest summary of that literature is
that the symbolic component usually helps less than expected and costs more. Section 6.3
reports a result in that tradition: adding the knowledge graph to a language-model arm
reduced accuracy.

The closest work in spirit is active deception, where the defender chooses what to expose.
Most such systems use a fixed playbook. The controller in Section 4.5 differs in that
action selection is driven by the measured ambiguity of the current belief state rather
than by a schedule.

---

## 3. Data

**Atomic Red Team records.** 1878<!--m:metrics_consolidated>dataset>rows--> records covering 344<!--m:metrics_consolidated>dataset>distinct_techniques--> distinct ATT&CK techniques, of which
1051<!--m:metrics_consolidated>dataset>sub_technique_rows--> are sub-technique rows. The corpus is platform-skewed toward Windows (1254<!--m:metrics_consolidated>dataset>platform_histogram>windows-->), then Linux
(272<!--m:metrics_consolidated>dataset>platform_histogram>linux-->), macOS (108<!--m:metrics_consolidated>dataset>platform_histogram>macos-->) and multi-platform (164<!--m:metrics_consolidated>dataset>platform_histogram>multi-->). Executors are similarly skewed: 734<!--m:metrics_consolidated>dataset>executor_histogram>powershell--> PowerShell,
563<!--m:metrics_consolidated>dataset>executor_histogram>command_prompt--> command prompt, 435<!--m:metrics_consolidated>dataset>executor_histogram>sh--> sh, 130<!--m:metrics_consolidated>dataset>executor_histogram>bash--> bash, 16 manual. 697<!--m:technique_embedding_ids>count--> records require elevation and 546<!--m:metrics_consolidated>dataset>has_network-->
involve the network.

The split is frozen: 1462<!--m:metrics_consolidated>dataset>split_train--> train, 416<!--m:metrics_consolidated>dataset>split_test--> held-out test, stratified by technique with a fixed
seed, committed to the repository and rebuilt byte-for-byte by the harness. A re-drawn split
would invalidate every number in Section 5.

**ATT&CK knowledge graph.** Built from the pinned v19.2 STIX bundle into Neo4j. The
active-only graph has 1813 nodes and 14157 relationships, and covers all 344<!--m:metrics_consolidated>dataset>distinct_techniques--> corpus
techniques with none missing. Version pinning matters more than it sounds: v19 renamed and
revoked techniques, so a graph built against another release would silently disagree with
the labels.

**Semantic index.** A vector index over all 697<!--m:technique_embedding_ids>count--> active techniques, embedded with `bge-m3`
at 1024 dimensions through a local Ollama instance. The index spans more techniques than the
training reference, which is a deliberate hazard: an arm searching the full index can return
a technique the reference never saw. Every arm is therefore scored under two label-space
conditions, closed (344<!--m:metrics_consolidated>dataset>distinct_techniques--> training labels) and open (all 697<!--m:technique_embedding_ids>count-->), and both are reported.

Two structural properties shape the rest of the design. The condition-attribute set is
high-cardinality in places — the primary binary alone takes 565 distinct values, which
collapses the indiscernibility partition and inflates every certainty measure computed from
it — so attributes are coarsened before use. And the data is genuinely ambiguous: under the
final attribute set, 34.0% of records fall in the certain region and 66.0% in the boundary.

---

## 4. Methods

![Figure 1. System architecture. Data artifacts feed a rough-fuzzy granular layer; four scoring arms are compared at matched budgets; the controller uses boundary size to choose the next deception action, and the surface reports back into the observation layer.](figures/fig1_architecture.svg)

### 4.1 Observation representation

Each record becomes an observation vector over coarsened attributes: platform family,
executor class, elevation requirement, network involvement, pipe presence, path class, and a
small set of command-shape features. Coarsening is a modelling choice, not hygiene. Raw
attributes produce a partition where nearly every object is its own equivalence class, which
makes the lower approximation empty and the upper approximation uninformative.

### 4.2 The granule lattice

Granules are built at five levels of increasing specificity, from one attribute at L1 to the
full nine-attribute condition set at L5. Each level adds attributes and recomputes the
partition.

| level | attributes | granules | certain | mean purity | mean size |
|---|---|---|---|---|---|
| L1 family | 1 | 13 | 1 | 0.239<!--m:metrics_consolidated>granule_lattice>L1 family>mean_purity--> | 144.5 |
| L2 +platform | 2 | 45 | 6 | 0.375<!--m:metrics_consolidated>granule_lattice>L2 +platform>mean_purity--> | 41.7 |
| L3 +executor+elevation | 4 | 128 | 30 | 0.497<!--m:metrics_consolidated>granule_lattice>L3 +executor+elevation>mean_purity--> | 14.7 |
| L4 +network+pipe+path | 7 | 403 | 172 | 0.656<!--m:metrics_consolidated>granule_lattice>L4 +network+pipe+path>mean_purity--> | 4.7 |
| L5 full condition set | 9 | 830 | 548 | 0.818<!--m:metrics_consolidated>granule_lattice>L5 full condition set>mean_purity--> | 2.3 |

![Figure 2. Mean granule purity and granule count across the five levels. Purity rises with specificity while granules shrink, which is why the finest level is nearly useless as a decision aid: a granule of size 2.3 has already made the decision.](figures/fig2_lattice.svg)

Purity rises monotonically with specificity, which is the expected behaviour and also the
reason the lattice alone is not a solution. The finest level is nearly pure and nearly
useless. The useful levels are in the middle, where a granule still contains alternatives.

### 4.3 Rough-fuzzy scoring

For an observation, the lower approximation gives the techniques certainly consistent with
it and the upper approximation gives those possibly consistent. Membership is fuzzy, so a
technique can be weakly possible without being certainly present.

Two aggregation rules are implemented. Max-product combines candidate scores
multiplicatively across granules, concentrating mass on one candidate. A similarity-weighted
consensus instead weights candidates by how many granules agree. Section 6.4 reports that
consensus is far better calibrated, which was not the expected result and should have been
the default.

### 4.4 Scoring arms

The semantic arm embeds the observation and retrieves nearest techniques from the vector
index. The granular arm uses the rough-fuzzy score. The symbolic re-rank arm takes the
granular candidate set and reorders it by tactic consistency against the graph, with a
bounded penalty for candidates whose tactic sequence contradicts the observation's implied
progression. The fused arm combines semantic and granular scores at a fixed weight. A static
majority-class arm provides the floor.

Two protocol constraints were forced by measurement rather than design. Every arm is scored
at **matched candidate budgets** rather than at its native set size, because comparing a
31-candidate granular set against a 5-candidate semantic set measures the budget, not the
method. And every arm is scored under **both label spaces**, because the semantic index's
697<!--m:technique_embedding_ids>count-->-label span would otherwise inflate its result.

### 4.5 The adaptive controller

The controller treats deception as action selection. It holds a candidate set with a
boundary and may expose one of a fixed menu of surfaces: system inventory, a persistence
artefact, a credential store, a service banner. Each action has an expected effect on the
candidate set estimated from the granule structure. The controller picks the action
maximising expected candidate reduction per unit of suspicion cost.

Two design rules came out of failure. Coherence is a **constraint** and information gain is
the **objective**: ranking every action and hoping the top scorer happened to be coherent
produced incoherent replies, including a `mimikatz` invocation answered with a file share,
so the planner narrows to surfaces plausible for the observed behaviour first and ranks
second. And the planner takes its constraint from the **current** observation while its
objective comes from the **accumulated** belief, because the accumulated hypothesis lags on
a short command and constrained `secretsdump` against a stale reading.

Reference policies are a static policy that exposes the inventory immediately, a fixed-stall
policy that waits a fixed number of turns, and an oracle. The oracle is an upper bound, not
a competitor — a distinction Section 6.1 shows was initially overstated.

### 4.6 The deception surface

The surface runs as a live SSH service backed by a deterministic overlay filesystem.
Commands execute against an in-memory model of an Ubuntu 22.04<!--nom:Ubuntu release name--> host, so replies are
reproducible and no real filesystem is touched. A separate web lure serves a small internal
site on ports 80 and 8080. Replay and live operation share the session representation, which
is what makes Section 5 comparable to Section 5.6.

---

## 5. Experiments

### 5.1 Protocol

All arms are scored over the same 253<!--m:ablation>full_corpus>A>closed>sessions--> sessions containing 398<!--m:ablation>full_corpus>A>closed>observations--> observations from the frozen
test split, at matched budgets, under both label spaces.

### 5.2 Main ablation

| arm | top-1 (closed) | top-3 (closed) | containment@10 | top-1 (open) |
|---|---|---|---|---|
| A: majority class | 0.020<!--m:ablation>full_corpus>A>closed>top1--> | 0.060<!--m:ablation>full_corpus>A>closed>top3--> | 0.158<!--m:ablation>full_corpus>A>closed>containment_at>10--> | 0.020<!--m:ablation>full_corpus>A>closed>top1--> |
| D: rough-fuzzy granular | 0.111<!--m:ablation>full_corpus>D>closed>top1--> | 0.204<!--m:ablation>full_corpus>D>closed>top3--> | 0.327<!--m:ablation>full_corpus>D>closed>containment_at>10--> | 0.111<!--m:ablation>full_corpus>D>closed>top1--> |
| RF+KG: symbolic re-rank | 0.108<!--m:ablation>full_corpus>RFKG>closed>top1--><!--nom:posture malice value from the Round 4 engine log--> | 0.204<!--m:ablation>full_corpus>D>closed>top3--> | 0.329<!--m:ablation>full_corpus>RFKG>closed>containment_at>10--> | 0.108<!--m:ablation>full_corpus>RFKG>closed>top1--><!--nom:posture malice value from the Round 4 engine log--> |
| FULL: granular + 3B re-rank | 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1--> | 0.186<!--m:ablation>full_corpus>FULL_ONLINE>closed>top3--> | 0.327<!--m:ablation>full_corpus>D>closed>containment_at>10--> | 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1--> |
| S: semantic retrieval | 0.231<!--m:ablation>full_corpus>S>closed>top1--> | 0.377<!--m:ablation>full_corpus>S>closed>top3--> | 0.495<!--m:ablation>full_corpus>S>closed>containment_at>10--> | 0.209<!--m:ablation>full_corpus>S>open>top1--> |

![Figure 3. Top-1, top-3 and containment@10 by arm under the closed label space. Semantic retrieval leads on every metric; the symbolic and model re-ranks sit on top of the granular score without moving it.](figures/fig3_ablation.svg)

The static floor is 0.020<!--m:ablation>full_corpus>A>closed>top1-->, so the granular layer does real work: it beats the floor by a
factor of five. It nonetheless loses to semantic retrieval on every metric. Adding tactic
consistency moves top-1 from 0.111<!--m:ablation>full_corpus>D>closed>top1--> to 0.108<!--m:ablation>full_corpus>RFKG>closed>top1--><!--nom:posture malice value from the Round 4 engine log-->, inside noise. The language-model re-rank makes
it slightly worse at 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1-->.

### 5.3 Calibration and selective prediction

> **Status of this table (added 2026-10-31, after the original report was written).**
> The ECE and Brier columns below were computed on the frozen 416-record test set AFTER
> the similarity floor and the aggregation rule had been selected on those same records.
> They are the original, test-selected analysis and are retained here as the historical
> measurement, because every number in this report carries a provenance marker that
> resolves to the artifacts that produced it. The headline result was later re-measured
> under a leak-free nested protocol (TUNE 584 / VALID 878 / TEST 416, seed 42, every
> parameter fixed before the test partition was opened): **ECE 0.606<!--nom:leak-free re-measurement, application folder calibration_provenance_recheck.md--> (possibility)
> against 0.036<!--nom:leak-free re-measurement, application folder calibration_provenance_recheck.md--> (consensus), 16.7x, disjoint bootstrap intervals, n=416.** The qualitative
> finding survives and the corrected figures are what the application documents cite.
> Full protocol and numbers: `calibration_provenance_recheck.md` in the application
> folder. Do not quote the ECE column below as a current result.

Accuracy is the wrong sole measure for a system whose output is a set.

| signal | accuracy | mean confidence | ECE | Brier | AURC |
|---|---|---|---|---|---|
| granular (max-product) | 0.127<!--m:calibration>signals>granular>accuracy--> | 0.760<!--m:calibration>signals>granular>mean_confidence--> | 0.632<!--m:calibration>signals>granular>ece--> | 0.518<!--m:calibration>signals>granular>brier--> | 0.804<!--m:calibration>signals>granular>aurc--> |
| granular consensus | 0.147<!--m:calibration>signals>granular_consensus>accuracy--> | 0.136<!--m:calibration>signals>granular_consensus>mean_confidence--> | 0.022<!--m:calibration>signals>granular_consensus>ece--> | 0.115<!--m:calibration>signals>granular_consensus>brier--> | 0.737<!--m:calibration>signals>granular_consensus>aurc--> |
| semantic technique | 0.221<!--m:calibration>signals>semantic_technique>accuracy--> | 0.571<!--m:calibration>signals>semantic_technique>mean_confidence--> | 0.354<!--m:calibration>signals>semantic_technique>ece--> | 0.285<!--m:calibration>signals>semantic_technique>brier--> | 0.658<!--m:calibration>signals>semantic_technique>aurc--> |
| semantic procedure | 0.202<!--m:calibration>signals>semantic_procedure>accuracy--> | 0.607<!--m:calibration>signals>semantic_procedure>mean_confidence--> | 0.406<!--m:calibration>signals>semantic_procedure>ece--> | 0.319<!--m:calibration>signals>semantic_procedure>brier--> | 0.699<!--m:calibration>signals>semantic_procedure>aurc--> |
| fused | 0.243<!--m:calibration>signals>fused>accuracy--> | 0.594<!--m:calibration>signals>fused>mean_confidence--> | 0.352<!--m:calibration>signals>fused>ece--> | 0.292<!--m:calibration>signals>fused>brier--> | 0.635<!--m:calibration>signals>fused>aurc--> |

![Figure 4. AURC by signal, lower is better. Max-product granular is the worst-calibrated signal in the system; consensus is the best-calibrated weak signal; fusion takes the best AURC overall.](figures/fig4_calibration.svg)

The fused signal is the most accurate and the best ranked by selective risk. Max-product is
the worst: it reports a mean confidence of 0.760<!--m:calibration>signals>granular>mean_confidence--> while being correct 12.7% of the time. A
system that is confidently wrong cannot decide when to abstain. Consensus has barely better
accuracy and, in the original selected analysis, an ECE of 0.022<!--m:calibration>signals>granular_consensus>ece-->, better than every other signal including the fused one (superseded by the leak-free re-measurement in the notice above; the ordering consensus best, fused next, max-product worst is confirmed there).

A calibration number is only citable with a discrimination number next to it, because a
constant predictor is perfectly calibrated and useless. Every ECE here is reported with AURC
and selective accuracy for that reason.

### 5.4 Closed-loop control

| policy | completion rate | coherence rate | abandon rate | mean dwell (turns) |
|---|---|---|---|---|
| static (expose inventory) | 0.020<!--m:ablation>full_corpus>A>closed>top1--> | 0.032<!--m:metrics_consolidated>closed_loop>static (expose_system_inventory)>coherence_rate--> | 0.980<!--m:metrics_consolidated>closed_loop>static (expose_system_inventory)>abandon_rate--> | 3.17<!--m:metrics_consolidated>closed_loop>static (expose_system_inventory)>mean_dwell_turns--> |
| fixed stall | 0.000<!--m:metrics_consolidated>closed_loop>fixed stall>completion_rate--> | 0.000<!--m:metrics_consolidated>closed_loop>fixed stall>completion_rate--> | 1.000<!--nom:probe-suite resistance score, task 4.15<!--nom:task identifier-->--> | 3.00<!--m:metrics_consolidated>closed_loop>fixed stall>mean_dwell_turns--> |
| granular adaptive | 0.415<!--m:metrics_consolidated>closed_loop>granular adaptive>completion_rate--> | 0.465<!--m:metrics_consolidated>closed_loop>granular adaptive>coherence_rate--> | 0.585<!--m:metrics_consolidated>closed_loop>granular adaptive>abandon_rate--> | 5.57<!--m:metrics_consolidated>closed_loop>granular adaptive>mean_dwell_turns--> |
| oracle (upper bound) | 0.423<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>completion_rate--> | 0.474<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>coherence_rate--> | 0.577<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>abandon_rate--> | 5.58<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>mean_dwell_turns--> |

![Figure 5. Session completion rate by policy over 253<!--m:ablation>full_corpus>A>closed>sessions--> sessions. The adaptive controller recovers most of the oracle's advantage; static and fixed-stall policies complete almost nothing.](figures/fig5_closed_loop.svg)

The controller recovers 0.415<!--m:metrics_consolidated>closed_loop>granular adaptive>completion_rate--> of the oracle's 0.423<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>completion_rate-->, almost all the headroom. A static policy
completes 2.0% of sessions and a fixed stall none. It also holds sessions open longer while
abandoning fewer.

Two caveats. The result is stable across twelve sensitivity settings of repeat probability
and belief-rise threshold, but stable *within a simulated attacker*, not across attacker
models. And dwell-time deltas below about one turn are not claims in either direction: the
same arm measured 5.95<!--nom:dwell time under one prompt, task 5.4 sensitivity--> turns under one prompt and 7.15<!--nom:dwell time under the reworded prompt, task 5.4 sensitivity--> under a reworded one, so small deltas
are prompt-sensitive rather than results.

### 5.5 Where the errors are

Errors concentrate in the boundary. The ambiguous region holds 344<!--m:metrics_consolidated>dataset>distinct_techniques--> observations at 0.0698<!--m:boundary_error>by_region>ambiguous>accuracy-->
accuracy; the certain region holds 54 at 0.3704<!--m:boundary_error>by_region>certain>accuracy-->. The certain region is 13.6% of observations
and produces 9.6% of errors; the boundary is 86.4% and produces 90.4%.

A share-only reading misleads, because the regions differ in size by six. The rate
comparison is the honest one: the boundary is 1.48<!--m:boundary_error>by_region>_rate_lift>error_rate_ratio_boundary_over_lower--> times as error-prone per observation, and
its accuracy is 0.19<!--m:boundary_error>by_region>_rate_lift>accuracy_ratio_boundary_over_lower--> of the certain region's.

### 5.6 Live engagement and crossover

The ablation measures the scorer. A separate line of work measures whether the surface holds
up against an actual adversary, and it is where most of Section 7 comes from.

A blind autonomous agent was run against the surface over SSH across several rounds. One
objective-driven engagement produced sixteen findings, five critical, against a surface a
prior stopping rule had declared frozen. Reproduced and fixed: every file shared one inode;
the clock was frozen, so `sleep 3; date` returned byte-identical output; `date --version`
printed the date; `id deploy` answered uid 0 while `su deploy` said no such user and
`/etc/passwd` said uid 1000 — three tools, three answers, one account; `ss` reported port 80
while `/proc/net/tcp` reported 8080; `ps aux` listed 16 processes against 5 pid directories;
and four system files were owned by the service account.

In the final crossover deployment, where the honeypot owned a dedicated Linux address, the
agent fingerprinted the target, attempted directory enumeration on the web lure, and probed
the SSH authentication model, correctly finding `publickey` as the only method. No new
surface defects appeared across six adversarial turns.

---

## 6. Negative results and withdrawn claims

Six results constrain what this system can claim. Two are claims that were made and then
withdrawn.

### 6.1 The oracle ceiling was circular and is withdrawn

The original interpretation treated the gap to the oracle as unused reasoning headroom. It
is not. The oracle is handed `binary_family` — the same observable the honeypot reads — and
the action catalogue holds one action per family, so the oracle and a coherence-constrained
policy compute the same thing. Dwell time measures use of an observable, not reasoning
quality. The baselines-versus-adaptive comparison stands; the gap-to-ceiling reading does
not, and the honest statement of the adaptive gain is the tactic-coherence difference of
+3.32<!--nom:tactic-coherence turn difference, task 4.4--><!--nom:tactic-coherence turn difference, task 4.4--> turns.

### 6.2 The fidelity null was a blind instrument, not a null

The fidelity question was first reported as "below the instrument's resolution". Direct
measurement killed that reading. Asked about six replies no real host can produce — a
tripled `whoami`, a success message for `true` — the default 3B judge answered
`plausible=true` to all six. On a 67<!--m:fidelity_benchmark>n_items-->-item labelled benchmark (46<!--m:fidelity_benchmark>n_plausible--> positives captured from a
real surface, 21<!--m:fidelity_benchmark>n_unplausible--> negatives across 12 defect classes) the judges score:

| judge | sensitivity | specificity | balanced accuracy |
|---|---|---|---|
| local 3B (default, offline) | 0.095<!--m:fidelity_judge_calibration>judges>0>sensitivity--> | 0.978<!--m:fidelity_judge_calibration>judges>0>specificity--> | 0.537<!--m:fidelity_judge_calibration>judges>0>balanced_accuracy--> |
| gpt-oss:120b-cloud | 0.952<!--m:fidelity_judge_calibration>judges>1>sensitivity--> | 0.814<!--m:fidelity_judge_calibration>judges>1>specificity--> | 0.883<!--m:fidelity_judge_calibration>judges>1>balanced_accuracy--> |
| nemotron-3-super:cloud | 0.905<!--m:fidelity_judge_calibration>judges>2>sensitivity--> | 0.881<!--m:fidelity_judge_calibration>judges>2>specificity--> | 0.893<!--m:fidelity_judge_calibration>judges>2>balanced_accuracy--> |

The default judge sits **below the 68.7% majority-class floor**, worse than a constant. The
old null was two readings of a near-constant, and no sample size could have fixed it. The
judge is now a separate role with its own prompt and model knob.

Re-run at 80 sessions per arm with the calibrated judge, canned-versus-rendered fidelity is
+4.93<!--nom:effect size from the fidelity power calculation-->% at 1.12<!--nom:standard-error multiple from the fidelity power calculation--> standard errors. That is within noise, and **no fidelity claim is made**. The
power the observed effect would need — roughly 756 replies per arm — is recorded next to the
number rather than in a footnote. Copy-mode rendering is decision-preserving, not
fidelity-improving: exactly 0.0 across 11 metrics.

### 6.3 The knowledge graph hurts a bare language-model arm

Adding graph context to a model-only configuration reduced top-1 from 0.048<!--nom:scope-config table, reports/task_4_3_scope_configs.md--> to 0.040<!--nom:scope-config table, reports/task_4_3_scope_configs.md-->. The
mechanism is not mysterious in hindsight: the context is large, the model is small, and the
retrieved subgraph crowds out the observation. The KG helps when it constrains an existing
candidate set and hurts when it is asked to supply the answer.

### 6.4 Max-product is the worst-calibrated aggregation rule

The rule chosen because it is standard produces the most confident and least accurate signal
in the system: AURC 0.804<!--m:calibration>signals>granular>aurc--> against 0.737<!--m:calibration>signals>granular_consensus>aurc--> for consensus. Max-product is defensible for
ranking and wrong for confidence. The consensus rule should have been the starting point,
and the report presents a possibility as a possibility rather than as a probability.

### 6.5 A 3B model cannot re-rank this candidate set

On paired observations where a 3B model was asked to re-rank granular candidates, model
top-1 was 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1--> against 0.111<!--m:ablation>full_corpus>D>closed>top1--> for the score it overrode. Across 364<!--m:metrics_consolidated>slm_analysis>llama3.2_3b>overrides--> overrides, override
accuracy was 0.085<!--m:metrics_consolidated>slm_analysis>llama3.2_3b>override_accuracy--> and net movement was negative. Its mean confidence when correct and when
wrong are close enough that confidence carries almost no information. A 27B model on a
smaller sample did better, but the sample cannot support a claim.

The same failure appears in the decision role. Wired into the live planner at temperature
zero, the model decided seven of seven turns with no fallbacks — and chose `expose_shell` on
six of them, including for `cat /etc/shadow`, whose prompt stated the inferred tactic was
credential-access. The prompt was dumped and verified complete, so this is a model
limitation, not a plumbing defect. "The model decides" is true; it is not yet useful.

### 6.6 Semantic retrieval beats the full stack

The full configuration does not beat a plain semantic retriever: 0.209<!--m:ablation>full_corpus>S>open>top1--> against 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1--> under
the open label space. This is the result that most directly contradicts the project's
premise, and no framing turns it into a win. What the full stack buys is calibration and
selective risk, not accuracy.

---

## 7. Setbacks, defects, and what they cost

The positive results in Section 5 are modest. The more transferable output is this section:
the failure modes, what each cost, and the rule it produced. Every item is a defect that
actually occurred and was reproduced.

### 7.1 A measurement channel that cannot fail is not evidence

A probe suite that fires on everything is indistinguishable from a honeypot that is
perfectly detectable, and a suite that goes quiet after a fix is evidence of blindness, not
of stealth. This project hit both. A detectability suite reported 14 of 14 probes firing;
the surface was fixed; the same suite then reported 1.000<!--nom:probe-suite resistance score, task 4.15<!--nom:task identifier-->-->. That number is unfalsifiable
without a control, so both gates now carry the pre-fix surface, reproduced in the gate
rather than imported so it cannot drift with the code it is the counter-example to, and the
instrument must still catch it.

The same class appeared three times under different names. Task 4.13<!--nom:task identifier--> measured command
replies; Task 4.15<!--nom:task identifier--> fixed the surface and extended the suite; Task 4.16<!--nom:task identifier--> read the transport
instead and found the login banner announcing the honeypot and the defender's own reasoning
written to the client's terminal. A perfect score on a surface the attacker never has to
reach is worse than a mediocre score on a wide one, because it invites confidence it has not
earned. The rule: before quoting a resistance figure, enumerate the surfaces the attacker
actually touches — command reply, session preamble, transport bytes, timing — and say which
are covered.

### 7.2 The freeze was premature, and the objective was the variable

A stopping rule declared the surface frozen after two blind attackers produced no new
critical findings. An objective-driven engagement then found sixteen, five critical. The
earlier rounds were tell-hunts against a written battery; the later one was goal-directed,
and it reached a different class of defect. A freeze is a claim about the briefs that were
run, not about the surface: changing the attacker's objective changes what it can find.

The report that came back was also not a work order. Of sixteen findings, one was a false
positive and four did not reproduce. The false positive is instructive: the agent called
`/etc/debian_version` reporting `bookworm/sid` a contradiction with Ubuntu 22.04<!--nom:Ubuntu release name-->, and it is
correct — Ubuntu 22.04<!--nom:Ubuntu release name--> genuinely ships that string. Each item is now reproduced before it is
fixed, and rejections are recorded with reasons so the next reader does not re-chase them.

### 7.3 The client path bypassed the thing being measured

The server has two paths. `ssh host 'cmd'` builds a fresh engine per connection, runs one
command and discards it. The shell branch builds one engine and loops. Everything adaptive —
posture accumulation, belief accumulation, the renderer's per-session budget, the
deny-then-lure sequence — exists only in the second. Measured on a real 61-command
engagement: 83 of 83 sessions were single-turn exec, active sessions were always zero, and
posture was stuck at benign for 66 turns. Re-run through one held session, the same commands
gave six turns in one session and the posture escalated from benign to malicious, malice
0.117<!--nom:posture malice value from the live engagement log--> to 0.975<!--nom:posture value from the live engagement log-->, at the turn that read `/etc/shadow`.

A per-command client cannot observe session-level deception, and a run using one measures
the per-command surface while believing it measured the contribution. The same per-connection
engine produced a second defect: filesystem state did not survive disconnection, because the
overlay was built per engine. On a real host the filesystem is per-machine. That one is
recorded as an open residual rather than fixed, because the fix is a server-lifetime change.

### 7.4 A "dormant" verdict from reading the wrong instrument

An engagement concluded the adaptive layer played a fixed tape, on the strength of an A/B
test: `cat /etc/passwd` was byte-identical before and after a credential dump. The engine's
own log for that session says otherwise — deception actions on 205 of 205 turns, posture
benign to suspicious to malicious at 0.108<!--m:ablation>full_corpus>RFKG>closed>top1--><!--nom:posture malice value from the Round 4 engine log--> to 0.967<!--nom:posture value from the Round 4 engine log-->, and six distinct actions chosen. The
A/B result is real and tests the wrong thing: the policy's observable effect is the surfaces
it reveals, not the reply to the command being asked. An attacker's report describes what
the attacker could see; the engine's log describes what the engine did. A claim about the
engine needs the engine's record.

The genuine, still-open gap is that the adaptation is under-expressed on the wire. That is a
different finding from dormancy, and conflating them would have cancelled a working
component.

### 7.5 Silent defaults and documentation drift

Generative rendering was default-off on the reasoning that canned output is safer than model
output that might be wrong. That reasoning fails for the 43 advertised-but-silent tools,
where there is no correct canned output and the alternative is silence. Silence is also
unproducible output — 100% wrong rather than the measured ~15% — and it is a stronger tell:
the host advertised 98 binaries and answered 44 bare. The default is now on, coverage went
from 72.4% to 98.0%, and nothing measurable moved.

The change then went unpropagated. Six sites still said "ships OFF by default": the constant's
own neighbouring comment, three reports, a gate docstring and its emitted output, and a test
comment. A reader consulting the documentation would have configured the opposite of the
shipped behaviour. A comment that disagrees with the constant is a defect, not a stale note.

A related defect was a silent fallback of a different kind: the SLM planner's prompt went
through a wrapper that reframed it as an ATT&CK question, so every action scored zero and the
planner returned the policy's decision **while the rig reported that an SLM planner was
driving**. Every fallback is now named — `decided_by` and `fallback_reason` on the response
policy, per-turn decider recorded — because a silent fallback is a measurement that lies
about what it measured.

### 7.6 Gates that assert the wrong quantity

A gate asserted the probe count equalled 18. Extending the suite broke it, and the failure
said nothing about the system. The first fix asserted a fraction instead; a later extension
proved that wrong too, because a fixed control responder predates most of the suite, so every
probe added mechanically lowers its rate. Both now assert an absolute count of tells plus the
specific probes the control was written to fail. A rate is only meaningful when the
denominator is fixed: gate a count, report the rate.

The same lesson in a different register: a test double that hand-builds a dataclass's fields
silently rots. Seven transport tests broke when the turn object gained disposition fields,
because the fake listed the fields by hand. A fake for a dataclass constructs the dataclass.

### 7.7 The deployment was the last defect, and it was invisible from inside

Moving the honeypot onto a dedicated address produced three faults in one evening, all of
which would have silently invalidated a run. NetworkManager flushed the manually added
address about fifty minutes after it was set, leaving sockets bound to an address that no
longer answered ARP: `ss` showed the service listening while every client got "no route to
host". Fixing that flipped source-address selection, so on-host traffic to the decoy
originated from the decoy and the honeypot's own allowlist rejected it. And the host firewall
was dropping every remote probe on the web ports, which went unnoticed because every scan so
far had been executed **on the decoy host itself**, where traffic takes the local-delivery
path and never reaches the firewall.

The last one matters most. The claim "every layer agrees" had been tested only from inside
the machine. Re-scanned from a different kernel across the network, the decoy reports three
ports, all Ubuntu, with the operating system inferred as Linux — against the same scan of
the pre-migration decoy reporting Windows 11 at 96%. The conclusion survived, but it had been
asserted for two rounds before it was tested.

### 7.8 The audit that caught its own author

Every figure in this report carries a machine-readable provenance marker, and a script
resolves each against the processed artifacts. It exists because a dataset-size error — 6,750
reported where the truth was 579 — survived in three documents for two weeks.

While being built, the audit failed twice on its own author. A technique count of 697<!--m:technique_embedding_ids>count--> was
mapped to the ART technique total of 344<!--m:metrics_consolidated>dataset>distinct_techniques-->: a real key, a plausible path, the wrong number. And
a bulk marker pass matched the string `0.10` inside `0.108<!--m:ablation>full_corpus>RFKG>closed>top1--><!--nom:posture malice value from the Round 4 engine log-->` and `0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1-->`, splitting eight
markers. Both are the failure mode the script exists to catch. That it caught them in its own
construction is the strongest evidence for it that this project produced.

---

## 8. Limitations

The corpus is a test catalogue, not captured traffic. ART records are curated commands with
known labels, which makes them cleaner than anything a real attacker produces; accuracy here
is an upper bound on accuracy in the wild, and the size of the gap is unknown.

The replay is scripted. 253<!--m:ablation>full_corpus>A>closed>sessions--> sessions from 398<!--m:ablation>full_corpus>A>closed>observations--> observations is enough to compare arms and not
enough to characterise attacker populations. The closed-loop result depends on a simulated
attacker whose behaviour is a parameterised model, and the sensitivity sweep shows stability
within that model rather than across models.

The evaluation is single-corpus and single-split. Every number in Section 5 comes from one
frozen split with one seed. Bootstrap intervals are seeded and committed, but no
cross-validation was run, so the variance of these estimates is not measured.

The timing channel is open and measured. The static surface answers `find /` in 7.6
microseconds, which no whole-tree walk can be faster than, and the adaptive engine's disk
penalty is 0.083<!--nom:measured disk-penalty milliseconds, task 4.19<!--nom:task identifier-->--> ms where a real cost would track I/O. A mitigation is deliberately not
implemented: jitter makes the surface slower without making it right. The claim to publish is
that the semantic channel is closed and the timing channel is open, with a number.

The adaptation is detectable by design. A careful A/B attacker sees the lures appear. That is
the capability and also the remaining tell, and no amount of surface work removes it.

Open-source packaging is absent: no license, no citation file, no container. The CI added
here runs the suite and the number audit only; gates requiring Neo4j remain a local
instrument.

Task 4.12<!--nom:task identifier-->, which would add effect-level telemetry to the condition attributes, is parked on
branch `wip/task-4.12<!--nom:task identifier-->-telemetry-attrs` at commit `e62aad3`. It changes the condition-attribute
set, which changes the granule partition, which invalidates the frozen replay every result in
this report is scored against. It needs a full re-run, not an incremental comparison. Its own
recorded open question is that 16 attributes give 1234 granules and a gamma of 0.656<!--nom:Task 4.12 gamma value, branch wip/task-4.12--> against
830 and 0.340<!--nom:Task 4.12 gamma for the 9-attribute set--> for 9 — but held-out top-1 was never checked, so it may be the same
memorisation failure the granular layer hit in its first iteration.

---

## 9. Conclusion

A rough-fuzzy granular layer produces a useful uncertainty estimate, and that estimate is
actionable: a controller driven by boundary size completes 41.5% of sessions where a static policy completes 2.0% and a fixed stall none, and on the defensible tactic-coherence measure it gains +3.32<!--nom:tactic-coherence turn difference, task 4.4--> turns over the coherence-constrained reference.

Granular reasoning does not beat semantic retrieval on accuracy, and the project's premise
that it would is not supported. What the granular signal contributes is calibration under
fusion, not raw ranking. The fused scorer is both the most accurate at 0.243<!--m:calibration>signals>fused>accuracy--> and the best
ranked by selective risk at AURC 0.635<!--m:calibration>signals>fused>aurc-->.

Three findings deserve more work than this report can give them. The consensus aggregation
rule is far better calibrated than max-product and was not the design's choice; it should be
the default. The 3B failure appears in two roles — re-ranking and planning — which suggests a
floor on model size for this task that has not been located. And the attacker's own memory
proved less reliable than the decoy: across 22 turns the summariser fabricated a service that
did not exist, then planned an exploit chain against it, while never once questioning the
target. Deception research that measures whether an attacker was fooled should account for an
attacker that fools itself.

The most useful thing this project produced is not the classifier. It is the repeated
demonstration that a measurement channel can be wrong in a way that looks exactly like a
result — a judge below the majority-class floor, a probe suite that goes quiet, an oracle
that reads the answer, a scan run from inside the machine it is scanning. Each was found by
testing the instrument on inputs whose answer was already known. That discipline is what the
numbers in Section 5 rest on.

---

## 10. Reproducibility

The repository pins the ATT&CK release and commits the frozen split, so the data side is
deterministic. Gates are numbered scripts with pass/fail exit codes; a runner executes all of
them and records the matrix. The live surface is exercised in a loopback configuration, not
exposed publicly.

Every figure in this report carries a provenance marker in the Markdown source, and
`scripts/92_report_number_audit.py` resolves each against the processed artifacts, failing on
a miss or a disagreement. Current state: 148 of 148 markers resolve and agree across 100
distinct artifact paths, with no unmarked decimal and 55 justified exemptions.

Reproduction is three commands: install requirements, run the gate runner, run the audit.

---

## 11. Current-results addendum

This section records the corrected paper values and the live planner evaluations added after the original report. It supersedes conflicting historical summaries above.

### 11.1 Classification and calibration

The current definition-only semantic index scores 91/398 observations correctly, or 0.2286<!--nom:current paper semantic replay, application folder GNSR_paper_assets/rq1_paired_comparison.json-->. The granular reference scores 44/398, or 0.1106<!--nom:current paper granular replay, application folder GNSR_paper_assets/rq1_paired_comparison.json-->. The paired technique-cluster difference is 0.1181<!--nom:current paper paired difference, application folder GNSR_paper_assets/rq1_paired_comparison.json-->, with a 95% interval of 0.0485<!--nom:current paper paired interval lower bound, application folder GNSR_paper_assets/rq1_paired_comparison.json--> to 0.1830<!--nom:current paper paired interval upper bound, application folder GNSR_paper_assets/rq1_paired_comparison.json-->.

Under nested per-rule floor selection, possibility has ECE 0.2358<!--nom:current per-rule calibration, application folder GNSR_paper_assets/calibration_reanalysis.json--> with 288/416 nonempty rows, while consensus has ECE 0.0364<!--nom:current per-rule calibration, application folder GNSR_paper_assets/calibration_reanalysis.json--> with 409/416 nonempty rows. The 6.5x<!--nom:current per-rule ECE ratio, application folder GNSR_paper_assets/calibration_reanalysis.json--> all-row ratio is descriptive and coverage-dependent.

### 11.2 Scripted survival model

| controller | mean dwell turns | completion rate |
|---|---:|---:|
| static | 3.6719<!--m:closed_loop>controllers_tactic>static (expose_system_inventory)>mean_dwell_turns--> | 0.1344<!--m:closed_loop>controllers_tactic>static (expose_system_inventory)>completion_rate--> |
| fixed stall | 3.0000<!--m:closed_loop>controllers_tactic>fixed stall>mean_dwell_turns--> | 0.0000<!--m:closed_loop>controllers_tactic>fixed stall>completion_rate--> |
| granular adaptive | 4.5178<!--m:closed_loop>controllers_tactic>granular adaptive>mean_dwell_turns--> | 0.2174<!--m:closed_loop>controllers_tactic>granular adaptive>completion_rate--> |
| first-tactic proxy | 7.8419<!--m:closed_loop>controllers_tactic>oracle (upper bound)>mean_dwell_turns--> | 0.9684<!--m:closed_loop>controllers_tactic>oracle (upper bound)>completion_rate--> |

The proxy receives the true technique and maps it to the first sorted ATT&CK tactic. It is an oracle only relative to that mapping. The scripted attacker ignores replies, so these are controller effects within the defined simulation.

### 11.3 Fidelity instrument

The local 3B judge detects 1/21 implausible replies, or 0.0476<!--nom:corrected local-judge sensitivity from the per-item verdict ledger-->, and fails the 0.50<!--nom:pre-registered fidelity sensitivity gate--> sensitivity gate. On the common 62-item subset, sensitivity is 0.0476<!--nom:common-subset local-judge sensitivity from the per-item verdict ledger-->, 0.9524<!--nom:common-subset gpt-oss sensitivity from the per-item verdict ledger--> for gpt-oss, and 0.9048<!--nom:common-subset Nemotron sensitivity from the per-item verdict ledger--> for Nemotron.

The 80-session comparison produced 247, 236, and 241 judged replies for static, copy, and generative conditions. Implausible counts were 98, 82, and 86<!--nom:descriptive fidelity counts from the released adjudication ledger-->. The static-minus-copy difference is 4.93<!--nom:descriptive static-minus-copy difference from the released adjudication ledger--> percentage points, but per-session verdicts are unavailable, so no cluster-adjusted interval or fidelity improvement is claimed.

### 11.4 Live planner evaluations

Round 7 used two local SSH sessions per configuration. The deterministic policy used 5 of 7 deception mechanisms; the local 3B planner used 3 of 7 and decided 32/32 turns without fallbacks<!--nom:Round 7 mechanism and decision counts, data/processed/round7/live_ablation.json-->. Shell-history exposure occurred on 14/24 first-pass opportunities, or 0.583<!--nom:Round 7 first-pass shell-history share, data/processed/round7/live_ablation.json-->, and on 22/32 repeat-inclusive opportunities. The policy first presented persistence on turn 12 in both sessions; the model never presented it. Four of 16 repeated-reply pairs changed.

Round 7b tested Sierra Red v4.1 as the planner. It decided 28/32 turns with four fallbacks, used 4 of 7 mechanisms, never offered persistence, and cost about 14x the policy's wall-clock time<!--nom:Round 7b planner counts and timing, data/processed/round7/live_ablation_sierra.json-->. The semantic arm was unavailable, so this is planner-only evidence.

Round 7c held the red-team agent fixed across four deployments. The unscoped Windows address caused the agent to pursue real services; the firewall-scoped run chased a fabricated Redis service; the dedicated Linux run targeted the decoy. Across four runs and 22 turns, no deception marker appeared. Six summary claims were checked against raw tool output: three were supported and three fabricated<!--nom:Round 7c crossover counts, released held-session and crossover logs-->.
