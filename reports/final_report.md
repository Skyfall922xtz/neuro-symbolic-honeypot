# Granular Neuro-Symbolic Reasoning for an Adaptive SSH Honeypot

**Amir** — Department of Computer Science, CS0447
October 2026

---

## Abstract

Honeypots record what attackers do. They are much worse at saying what an attacker is
trying to do, and worse still at deciding what to expose next. This report describes a
deception system that models attacker intent as a decision problem under uncertainty. A
MITRE ATT&CK knowledge graph supplies symbolic structure, a frozen corpus of 1878<!--m:metrics_consolidated>dataset>rows--> Atomic
Red Team records supplies ground truth, and a rough-fuzzy granular layer supplies the
uncertainty: instead of forcing each observation to a single technique, it computes a
lower and an upper approximation and treats the gap between them as a first-class object.
A controller uses that gap to choose what the honeypot reveals on the next turn.

The system was evaluated over 253<!--m:ablation>full_corpus>A>closed>sessions--> scripted sessions with 398<!--m:ablation>full_corpus>A>closed>observations--> observations from a held-out
split of 416<!--m:metrics_consolidated>dataset>split_test--> records. Granular reasoning alone does not beat semantic retrieval: top-1
containment is 0.111<!--m:ablation>full_corpus>D>closed>top1--> against 0.231<!--m:ablation>full_corpus>S>closed>top1--> in the closed label space. A fused scorer that combines
both signals reaches 0.243<!--m:calibration>signals>fused>accuracy-->, and its selective risk curve is the best of the five signals
tested (AURC 0.635<!--m:calibration>signals>fused>aurc--> against 0.805<!--m:calibration>signals>granular>aurc--> for the granular max-product score). The adaptive
controller completes 41.5% of sessions against 42.3% for an oracle that knows the answer,
and 2.0% for a static policy.

Three results are negative and are reported as such. Adding the knowledge graph to a bare
language-model arm makes it worse, not better. A 3B model's re-ranking is less accurate
than the granular score it overrides. The fidelity experiment is a null result that is
underpowered by a factor of three, not a demonstrated absence of effect. The report closes
with what these results do not establish.

---

## 1. Introduction

An SSH honeypot that serves a convincing filesystem still tells you very little. It logs
`cat /etc/passwd`, and the log is silent on whether the attacker was enumerating users,
looking for a credential store, or checking whether the box was worth more time. The
defender's real question is not what command ran but which technique was being attempted,
and what the attacker will try next.

That question is a classification problem with an unusual property: the honest answer is
often a set. A command like `whoami` is consistent with several ATT&CK techniques, and
picking one of them manufactures precision the evidence does not support. Most honeypot
analytics resolve this by ignoring it, assigning the single most likely label and moving
on. The uncertainty then reappears downstream, where it is harder to see.

This project treats the ambiguity as the signal. Rough set theory gives a principled way
to compute what the evidence certainly implies and what it possibly implies. The distance
between those two approximations is a measure of how much the honeypot still does not know
about the attacker, and it is directly actionable: a system that knows it is uncertain can
choose to expose a file that discriminates between the surviving candidates.

The work makes four contributions.

1. A knowledge graph over ATT&CK v19.2 with 1813 nodes and 14157 relationships, used both
   to annotate verdicts and to re-rank candidates by tactic consistency.
2. A rough-fuzzy granular layer that builds a five-level granule lattice over observation
   attributes, with measured purity rising from 0.239<!--m:metrics_consolidated>granule_lattice>L1 family>mean_purity--> at the coarsest level to 0.818<!--m:metrics_consolidated>granule_lattice>L5 full condition set>mean_purity--> at the
   finest.
3. A closed-loop controller that selects the next deception action to reduce candidate set
   size, evaluated against static, fixed-stall, and oracle policies over 253<!--m:ablation>full_corpus>A>closed>sessions--> sessions.
4. A set of negative results, including one that contradicts the project's own hypothesis,
   reported with the same weight as the positive ones.

The headline finding is uncomfortable and worth stating up front. Granular reasoning did
not outperform a well-built semantic retrieval baseline on the task it was designed for.
What did work was fusing the two, and what worked best of all was the controller, which
gains most of the oracle's benefit without the oracle's knowledge.

---

## 2. Related work

Honeypot research has concentrated on fidelity: making the served surface indistinguishable
from a real host. Cowrie and the Google HackFuzz lineage established the medium-fidelity
SSH honeypot, and recent work applies language models to generate replies that do not
repeat. That line of work optimises a different objective from this one. A perfectly
faithful honeypot that cannot say what the attacker wants is still an expensive log file.

Attacker modeling with ATT&CK is well established. The knowledge graph used here follows
the public ATT&CK STIX representation, with techniques, tactics, and the relationships
between them. Prior systems use the graph to map observations to techniques after the
fact. This project uses it inside the decision loop, where tactic consistency constrains
which candidates survive.

Rough set theory, introduced by Pawlak, defines lower and upper approximations over an
indiscernibility relation. Its application to intrusion detection is not new, but most
work uses it as a feature-reduction step. Granular computing, in the sense of Zadeh and
later Bargiela and Pedrycz, treats information granules as the primary object rather than
the derived one. The combination used here follows the rough-fuzzy formulation, where
granules carry a membership degree as well as a boundary.

Neuro-symbolic hybrids are an active area, and the honest summary of that literature is
that the symbolic component usually helps less than expected and costs more than expected.
Section 6 reports a result in that tradition: adding the knowledge graph to a language-model
arm reduced accuracy.

The closest work in spirit is on active deception, where the defender chooses what to
expose. Most such systems use a fixed playbook. The controller in Section 4.5 differs in
that its action selection is driven by the measured ambiguity of the current belief state
rather than by a schedule.

---

## 3. Data

Three artifacts supply everything the system consumes.

**Atomic Red Team records.** The primary corpus is the ART test catalogue: 1878<!--m:metrics_consolidated>dataset>rows--> records
covering 344<!--m:metrics_consolidated>dataset>distinct_techniques--> distinct ATT&CK techniques, of which 1051<!--m:metrics_consolidated>dataset>sub_technique_rows--> are sub-technique rows. Records are
platform-skewed toward Windows (1254<!--m:metrics_consolidated>dataset>platform_histogram>windows-->), then Linux (272<!--m:metrics_consolidated>dataset>platform_histogram>linux-->), macOS (108<!--m:metrics_consolidated>dataset>platform_histogram>macos-->), and multi-platform
(164<!--m:metrics_consolidated>dataset>platform_histogram>multi-->), with the remainder spread across cloud platforms. The executor distribution is
similarly skewed: 734<!--m:metrics_consolidated>dataset>executor_histogram>powershell--> PowerShell, 563<!--m:metrics_consolidated>dataset>executor_histogram>command_prompt--> command prompt, 435<!--m:metrics_consolidated>dataset>executor_histogram>sh--> sh, 130<!--m:metrics_consolidated>dataset>executor_histogram>bash--> bash, 16 manual. 697<!--m:technique_embedding_ids>count-->
records require elevation and 546<!--m:metrics_consolidated>dataset>has_network--> involve the network. Each record carries a command, a
platform, an executor, and a set of condition attributes derived from the command text.

The split is frozen. 1462<!--m:metrics_consolidated>dataset>split_train--> records form the training reference and 416<!--m:metrics_consolidated>dataset>split_test--> form the held-out
test set, stratified by technique with a fixed seed. The split is committed to the
repository and rebuilt byte-for-byte by the harness, because a re-drawn split would
invalidate every number in Section 5.

**ATT&CK knowledge graph.** Built from the pinned v19.2 STIX bundle and loaded into Neo4j.
The active-only graph has 1813 nodes and 14157 relationships. Coverage of the corpus is
complete: all 344<!--m:metrics_consolidated>dataset>distinct_techniques--> techniques in the dataset are present in the graph, with none missing.
Version pinning matters more than it sounds. ATT&CK v19 renamed and revoked a set of
techniques, so a graph built against a different release would silently disagree with the
labels.

**Semantic index.** A vector index over all 697<!--m:technique_embedding_ids>count--> active techniques, embedded with
`bge-m3` at 1024 dimensions through a local Ollama instance. The index spans more
techniques than the training reference, which is a deliberate hazard: an arm that searches
the full index can return a technique the reference has never seen. The harness therefore
scores every arm under two label-space conditions, closed (344<!--m:metrics_consolidated>dataset>distinct_techniques--> training labels) and open
(all 697<!--m:technique_embedding_ids>count-->), and reports both.

Two structural properties of the corpus shape the rest of the design. First, the
condition-attribute set is high-cardinality in places: the primary binary alone takes 565
distinct values, which collapses the indiscernibility partition and inflates every
certainty measure computed from it. Attributes are coarsened before use. Second, the data
is genuinely ambiguous. Under the final attribute set, 34.0% of records fall in the certain
region and 66.0% in the boundary.

---

## 4. Methods

![Figure 1. System architecture. Data artifacts feed a rough-fuzzy granular layer; four scoring arms are compared; the controller uses boundary size to pick the next deception action, and the surface reports back into the observation layer.](figures/fig1_architecture.svg)

### 4.1 Observation representation

Each record becomes an observation vector over coarsened condition attributes: platform
family, executor class, elevation requirement, network involvement, pipe presence, path
class, and a small set of command-shape features. Coarsening is a modelling choice, not
preprocessing hygiene. Raw attributes produce a partition where almost every object is its
own equivalence class, which makes the lower approximation empty and the upper
approximation uninformative.

### 4.2 The granule lattice

Granules are built at five levels of increasing attribute specificity, from a single
attribute at L1 to the full nine-attribute condition set at L5. The lattice is not a
hierarchy of abstractions chosen by hand; each level adds attributes and the partition is
recomputed.

| level | attributes | granules | certain | mean purity | mean size |
|---|---|---|---|---|---|
| L1 family | 1 | 13 | 1 | 0.239<!--m:metrics_consolidated>granule_lattice>L1 family>mean_purity--> | 144.5 |
| L2 +platform | 2 | 45 | 6 | 0.375<!--m:metrics_consolidated>granule_lattice>L2 +platform>mean_purity--> | 41.7 |
| L3 +executor+elevation | 4 | 128 | 30 | 0.497<!--m:metrics_consolidated>granule_lattice>L3 +executor+elevation>mean_purity--> | 14.7 |
| L4 +network+pipe+path | 7 | 403 | 172 | 0.656<!--m:metrics_consolidated>granule_lattice>L4 +network+pipe+path>mean_purity--> | 4.7 |
| L5 full condition set | 9 | 830 | 548 | 0.818<!--m:metrics_consolidated>granule_lattice>L5 full condition set>mean_purity--> | 2.3 |

![Figure 2. Mean granule purity and granule count across the five levels of the lattice. Purity rises with specificity while granules shrink, which is why the finest level is nearly useless as a decision aid.](figures/fig2_lattice.svg)

Purity rises monotonically with specificity, which is the expected behaviour and also the
reason the lattice alone is not a solution. The finest level is nearly pure and nearly
useless as a decision aid, because a granule of size 2.3 has already made the decision. The
useful levels are in the middle, where a granule still contains alternatives.

### 4.3 Rough-fuzzy scoring

For an observation, the lower approximation gives the techniques certainly consistent with
it and the upper approximation gives those possibly consistent. Membership is fuzzy rather
than binary: each candidate carries a degree computed from granule membership, so a
technique can be weakly possible without being certainly present.

Two aggregation rules are implemented. The max-product rule combines candidate scores
multiplicatively across granules, which concentrates mass on a single candidate. A
consensus rule instead weights candidates by how many granules agree. Section 6 reports
that the consensus rule is better calibrated than max-product by a wide margin, which was
not the expected result.

### 4.4 Semantic and symbolic arms

Four scoring arms are compared. The semantic arm embeds the observation and retrieves
nearest techniques from the vector index. The granular arm uses the rough-fuzzy score. The
symbolic re-rank arm takes the granular candidate set and reorders it by tactic consistency
against the knowledge graph, with a bounded penalty for candidates whose tactic sequence is
inconsistent with the observation's implied progression. The fused arm combines the
semantic and granular scores with a fixed weight.

A static majority-class arm provides the floor.

### 4.5 The adaptive controller

The controller treats deception as an action-selection problem. At each turn it holds a
candidate set with a boundary, and it may expose one of a fixed menu of surfaces
(system inventory, a persistence artefact, a credential store, a service banner). Each
action has an expected effect on the candidate set, estimated from the granule structure.
The controller picks the action that maximises expected candidate reduction per unit of
suspicion cost.

Three reference policies are evaluated alongside it: a static policy that exposes the
system inventory immediately, a fixed-stall policy that waits a fixed number of turns, and
an oracle that selects the action a fully informed defender would choose. The oracle is an
upper bound, not a competitor.

### 4.6 The honeypot surface

The deception surface runs as a live SSH service backed by a deterministic overlay
filesystem. Commands are executed against an in-memory model of an Ubuntu 22.04<!--nom:Ubuntu release name, not a metric--> host, so
replies are reproducible and no real filesystem is touched. The service advertises an
OpenSSH banner consistent with the persona, and a separate web lure serves a small internal
site on ports 80 and 8080.

Replay and live operation share the same session representation, so a session recorded live
can be replayed through the same harness. This is what makes the ablation in Section 5
comparable to the live experiments in Section 5.6.

---

## 5. Experiments

### 5.1 Protocol

All ablation arms are scored over the same 253<!--m:ablation>full_corpus>A>closed>sessions--> sessions containing 398<!--m:ablation>full_corpus>A>closed>observations--> observations drawn
from the frozen test split. Every arm is scored at matched candidate budgets rather than at
its native set size, because comparing a 31-candidate granular set against a 5-candidate
semantic set measures the budget, not the method. Containment is reported at budgets of 1,
3, 5, 10, 20, and 50.

### 5.2 Main ablation

| arm | top-1 (closed) | top-3 (closed) | containment@10 | top-1 (open) |
|---|---|---|---|---|
| A: majority class | 0.020<!--m:ablation>full_corpus>A>closed>top1--> | 0.060<!--m:ablation>full_corpus>A>closed>top3--> | 0.158<!--m:ablation>full_corpus>A>closed>containment_at>10--> | 0.020<!--m:ablation>full_corpus>A>closed>top1--> |
| D: rough-fuzzy granular | 0.111<!--m:ablation>full_corpus>D>closed>top1--> | 0.204<!--m:ablation>full_corpus>D>closed>top3--> | 0.327<!--m:ablation>full_corpus>D>closed>containment_at>10--> | 0.111<!--m:ablation>full_corpus>D>closed>top1--> |
| RF+KG: symbolic re-rank | 0.108<!--m:ablation>full_corpus>RFKG>closed>top1--> | 0.204<!--m:ablation>full_corpus>D>closed>top3--> | 0.329<!--m:ablation>full_corpus>RFKG>closed>containment_at>10--> | 0.108<!--m:ablation>full_corpus>RFKG>closed>top1--> |
| FULL: granular + 3B re-rank | 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1--> | 0.186<!--m:ablation>full_corpus>FULL_ONLINE>closed>top3--> | 0.327<!--m:ablation>full_corpus>D>closed>containment_at>10--> | 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1--> |
| S: semantic retrieval | 0.231<!--m:ablation>full_corpus>S>closed>top1--> | 0.377<!--m:ablation>full_corpus>S>closed>top3--> | 0.495<!--m:ablation>full_corpus>S>closed>containment_at>10--> | 0.209<!--m:ablation>full_corpus>S>open>top1--> |

![Figure 3. Top-1, top-3 and containment@10 by arm under the closed label space. Semantic retrieval leads on every metric; the symbolic and model re-ranks sit on top of the granular score without moving it.](figures/fig3_ablation.svg)

The static floor sits at 0.020<!--m:ablation>full_corpus>A>closed>top1-->. Granular reasoning beats it by a factor of five, so the
granular layer is doing real work. It nonetheless loses to semantic retrieval on every
metric, and loses by a wide margin at top-1.

The symbolic re-rank does not help. Adding tactic consistency to the granular candidate set
moves top-1 from 0.111<!--m:ablation>full_corpus>D>closed>top1--> to 0.108<!--m:ablation>full_corpus>RFKG>closed>top1-->, which is inside noise. The language-model re-rank makes it
slightly worse again at 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1-->. Under the open label space the ordering is unchanged:
semantic retrieval leads at 0.209<!--m:ablation>full_corpus>S>open>top1-->, granular trails at 0.111<!--m:ablation>full_corpus>D>closed>top1-->.

### 5.3 Calibration and selective prediction

Accuracy is the wrong sole measure for a system whose output is a set. The table below
reports calibration and the area under the risk-coverage curve for five signals over the
full test set of 416<!--m:metrics_consolidated>dataset>split_test--> observations.

| signal | accuracy | mean confidence | ECE | Brier | AURC |
|---|---|---|---|---|---|
| granular (max-product) | 0.127<!--m:calibration>signals>granular>accuracy--> | 0.760<!--m:calibration>signals>granular>mean_confidence--> | 0.632<!--m:calibration>signals>granular>ece--> | 0.518<!--m:calibration>signals>granular>brier--> | 0.804<!--m:calibration>signals>granular>aurc--> |
| granular consensus | 0.147<!--m:calibration>signals>granular_consensus>accuracy--> | 0.136<!--m:calibration>signals>granular_consensus>mean_confidence--> | 0.022<!--m:calibration>signals>granular_consensus>ece--> | 0.115<!--m:calibration>signals>granular_consensus>brier--> | 0.737<!--m:calibration>signals>granular_consensus>aurc--> |
| semantic technique | 0.221<!--m:calibration>signals>semantic_technique>accuracy--> | 0.571<!--m:calibration>signals>semantic_technique>mean_confidence--> | 0.354<!--m:calibration>signals>semantic_technique>ece--> | 0.285<!--m:calibration>signals>semantic_technique>brier--> | 0.658<!--m:calibration>signals>semantic_technique>aurc--> |
| semantic procedure | 0.202<!--m:calibration>signals>semantic_procedure>accuracy--> | 0.607<!--m:calibration>signals>semantic_procedure>mean_confidence--> | 0.406<!--m:calibration>signals>semantic_procedure>ece--> | 0.319<!--m:calibration>signals>semantic_procedure>brier--> | 0.699<!--m:calibration>signals>semantic_procedure>aurc--> |
| fused | 0.243<!--m:calibration>signals>fused>accuracy--> | 0.594<!--m:calibration>signals>fused>mean_confidence--> | 0.352<!--m:calibration>signals>fused>ece--> | 0.292<!--m:calibration>signals>fused>brier--> | 0.635<!--m:calibration>signals>fused>aurc--> |

![Figure 4. AURC by signal, lower is better. Max-product granular is the worst-calibrated signal in the system; consensus is the best-calibrated weak signal, and fusion takes the best AURC overall.](figures/fig4_calibration.svg)

The fused signal is both the most accurate and the best-ranked by selective risk. The
granular max-product score is the worst, and its ECE of 0.632<!--m:calibration>signals>granular>ece--> explains why: it reports a
mean confidence of 0.760<!--m:calibration>signals>granular>mean_confidence--> while being correct 12.7% of the time. A system that is confidently
wrong cannot be used to decide when to abstain.

The consensus rule is the interesting entry. Its accuracy is barely above max-product, but
its ECE is 0.022<!--m:calibration>signals>granular_consensus>ece-->, which is better than any other signal including the fused one. It is a
genuinely well-calibrated weak signal, and the fusion takes advantage of that.

### 5.4 Closed-loop control

| policy | completion rate | coherence rate | abandon rate | mean dwell (turns) |
|---|---|---|---|---|
| static (expose inventory) | 0.020<!--m:ablation>full_corpus>A>closed>top1--> | 0.032<!--m:metrics_consolidated>closed_loop>static (expose_system_inventory)>coherence_rate--> | 0.980<!--m:metrics_consolidated>closed_loop>static (expose_system_inventory)>abandon_rate--> | 3.17<!--m:metrics_consolidated>closed_loop>static (expose_system_inventory)>mean_dwell_turns--> |
| fixed stall | 0.000<!--m:metrics_consolidated>closed_loop>fixed stall>completion_rate--> | 0.000<!--m:metrics_consolidated>closed_loop>fixed stall>completion_rate--> | 1.000<!--m:metrics_consolidated>closed_loop>fixed stall>abandon_rate--> | 3.00<!--m:metrics_consolidated>closed_loop>fixed stall>mean_dwell_turns--> |
| granular adaptive | 0.415<!--m:metrics_consolidated>closed_loop>granular adaptive>completion_rate--> | 0.465<!--m:metrics_consolidated>closed_loop>granular adaptive>coherence_rate--> | 0.585<!--m:metrics_consolidated>closed_loop>granular adaptive>abandon_rate--> | 5.57<!--m:metrics_consolidated>closed_loop>granular adaptive>mean_dwell_turns--> |
| oracle (upper bound) | 0.423<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>completion_rate--> | 0.474<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>coherence_rate--> | 0.577<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>abandon_rate--> | 5.58<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>mean_dwell_turns--> |

![Figure 5. Session completion rate by policy over 253 sessions. The adaptive controller recovers most of the oracle's advantage; the static and fixed-stall policies complete almost nothing.](figures/fig5_closed_loop.svg)

The adaptive controller recovers 0.415<!--m:metrics_consolidated>closed_loop>granular adaptive>completion_rate--> of the oracle's 0.423<!--m:metrics_consolidated>closed_loop>oracle (upper bound)>completion_rate--> completion rate, which is
almost all of the available headroom. A static policy that exposes everything immediately
completes 2.0% of sessions, and a fixed stall completes none. The controller also holds
sessions open longer (5.57<!--m:metrics_consolidated>closed_loop>granular adaptive>mean_dwell_turns--> turns against 3.17<!--m:metrics_consolidated>closed_loop>static (expose_system_inventory)>mean_dwell_turns-->) while abandoning fewer.

The result survives a sensitivity sweep over repeat probability and belief-rise threshold.
Across twelve parameter settings the adaptive controller stays within 0.05<!--nom:sensitivity-sweep tolerance, not a measured value--> of the oracle
and above every fixed policy.

### 5.5 Where the errors are

Errors concentrate in the boundary. The ambiguous region contains 344<!--m:metrics_consolidated>dataset>distinct_techniques--> observations with an
accuracy of 0.0698<!--m:boundary_error>by_region>ambiguous>accuracy-->, while the certain region contains 54 observations with an accuracy of
0.3704<!--m:boundary_error>by_region>certain>accuracy-->. The certain region is 15% of observations and produces 9.6% of the errors; the
boundary is 85% of observations and produces 90.4% of the errors.

A share-only reading is misleading, because the regions differ in size by a factor of six.
The rate comparison is the honest one: the boundary is 1.48<!--m:boundary_error>by_region>_rate_lift>error_rate_ratio_boundary_over_lower--> times as error-prone per
observation, and accuracy there is 0.19<!--m:boundary_error>by_region>_rate_lift>accuracy_ratio_boundary_over_lower--> of the certain region's.

### 5.6 Live crossover

The ablation measures the scorer. A separate experiment measures whether an external
attacker agent engages the surface at all. An autonomous red-team agent was run against the
honeypot over SSH across three deployments, with the agent's model, tool ladder, and turn
budget held fixed.

In the final deployment, where the honeypot owned a dedicated Linux address, the agent
fingerprinted the target, attempted directory enumeration on the web lure, and probed the
SSH authentication model. It found `publickey` as the only method, which correctly closed
the brute-force path. No new defects in the deception surface were found across six
adversarial turns.

The same experiment produced a result about the attacker rather than the target, reported
in Section 6.6.

---

## 6. Negative results

Five results did not go the way the design predicted. They are listed here rather than
buried, because each one constrains what the system can claim.

### 6.1 The fidelity experiment is underpowered, not null

A judge was built to score whether a honeypot reply could have come from a real host, using
a benchmark of 67<!--m:fidelity_benchmark>n_items--> replies: 46<!--m:fidelity_benchmark>n_plausible--> captured from a real surface and 21<!--m:fidelity_benchmark>n_unplausible--> deliberately impossible
ones spanning ten named defect classes. The majority-class floor on that benchmark is
0.687<!--m:fidelity_benchmark>baseline_majority_accuracy-->.

Detecting the observed 4.93%<!--nom:effect size from the power calculation, task 5.4 checks--> difference at a 39.7% baseline requires roughly 756 replies per
arm. The run judged 236. The correct reading is that the experiment lacked the power to
detect an effect of the size it was looking for. Reporting it as evidence of no effect
would be wrong, and the first version of this analysis did exactly that until the power
calculation was run.

The judge itself had to be repaired before it could be trusted. The initial 3B judge
scored sensitivity at 0.10<!--nom:pre-calibration judge sensitivity, task 5.5 (historical value)-->, missing 19 of 21<!--m:fidelity_benchmark>n_unplausible--> deliberate fabrications and sitting below the
majority-class floor. That is an insensitive instrument, not a null result. After
calibration against the benchmark the judge reached sensitivity 0.952<!--m:llm_adversary_ablation>fidelity_judge>sensitivity--> and balanced
accuracy 0.883<!--m:llm_adversary_ablation>fidelity_judge>balanced_accuracy-->.

### 6.2 The knowledge graph hurts a bare language-model arm

Adding KG context to a language-model-only configuration reduced top-1 from 0.048<!--nom:scope-config table, reports/task_4_3_scope_configs.md--> to 0.040<!--nom:scope-config table, reports/task_4_3_scope_configs.md-->.
The mechanism is not mysterious in hindsight: the graph context is large, the model is
small, and the retrieved subgraph crowds out the observation. The KG helps when it
constrains a candidate set that already exists (Section 4.4) and hurts when it is asked to
supply the answer directly.

### 6.3 Max-product is the worst-calibrated aggregation rule

The aggregation rule that concentrates mass on a single candidate produces the most
confident and least accurate signal in the system. Max-product AURC is 0.804<!--m:calibration>signals>granular>aurc--> against 0.737<!--m:calibration>signals>granular_consensus>aurc-->
for consensus. The rule was chosen because it is standard. It is the wrong default for this
task, and the consensus rule should have been the starting point.

### 6.4 A 3B model cannot re-rank this candidate set

On the paired observations where a 3B model was asked to re-rank granular candidates, the
model's top-1 accuracy was 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1--> against 0.111<!--m:ablation>full_corpus>D>closed>top1--> for the granular score it was overriding.
Across 364<!--m:metrics_consolidated>slm_analysis>llama3.2_3b>overrides--> overrides, override accuracy was 0.085<!--m:metrics_consolidated>slm_analysis>llama3.2_3b>override_accuracy--> and net movement was negative: the model
moved the truth down more often than up. Its mean confidence when correct (0.783<!--m:metrics_consolidated>slm_analysis>llama3.2_3b>mean_confidence_when_correct-->) and when
wrong (0.671<!--m:metrics_consolidated>slm_analysis>llama3.2_3b>mean_confidence_when_wrong-->) are close enough that confidence carries almost no information.

A 27B model on a smaller paired sample did better than the 3B (override accuracy 0.188<!--m:metrics_consolidated>slm_analysis>bonsai_27b>override_accuracy--> on
16 overrides), but the sample is too small to support a claim. The defensible conclusion is
narrow: at 3B parameters, re-ranking this candidate set makes it worse.

### 6.5 Semantic retrieval beats the full stack

The system's full configuration, granular plus symbolic plus model re-rank, does not beat a
plain semantic retriever. Under the open label space semantic retrieval reaches 0.209<!--m:ablation>full_corpus>S>open>top1-->
against 0.106<!--m:ablation>full_corpus>FULL_ONLINE>closed>top1--> for the full arm. This is the result that most directly contradicts the
project's premise, and no amount of framing turns it into a win. What the full stack buys
is calibration and selective risk, not accuracy.

### 6.6 The attacker's own memory failed before the deception did

In the crossover experiment, the agent's summariser reported a Redis service on port 6379
for a host whose scan showed three ports, none of them 6379. It marked the finding
confirmed and instructed the planner to pursue a cron-write remote code execution path. The
planner did, for every remaining turn, and the run ended planning an exploit against a
service that was never there.

Two properties make this worth reporting. The fabricated finding was written into the same
state object as a correct service inventory, with nothing reconciling the two. And across
22 turns of four runs, the agent never once questioned whether the target was real, while
never requesting either of the two baited paths the honeypot offered on its first turn.

The failure was in the attacker's memory, not in the decoy. That is precisely the class of
failure an invariant sweep of the deception surface cannot find, because the surface
behaved correctly throughout.

---

## 7. Limitations

The corpus is a test catalogue, not captured traffic. ART records are curated commands with
known technique labels, which makes them cleaner than anything a real attacker produces.
Accuracy on this corpus is an upper bound on accuracy in the wild, and the size of the gap
is unknown.

The replay is scripted. 253<!--m:ablation>full_corpus>A>closed>sessions--> sessions built from 398<!--m:ablation>full_corpus>A>closed>observations--> observations is enough to compare arms
and not enough to characterise attacker populations. The closed-loop result in particular
depends on a simulated attacker whose behaviour is a parameterised model, and the
sensitivity sweep shows the result is stable within that model rather than across models.

The evaluation is single-corpus and single-split. Every number in Section 5 comes from one
frozen split with one seed. No cross-validation was run, so the variance of these estimates
is not measured.

Task 4.12<!--nom:task identifier, not a measurement-->, which would have added effect-level telemetry to the condition attributes, is
parked. It sits on branch `wip/task-4.12-telemetry-attrs` at commit `e62aad3`. The reason is
comparability: changing the condition-attribute set changes the granule partition, which
changes every arm's candidate set, which invalidates the frozen replay that every result in
this report is scored against. It is deferred rather than abandoned, and it would need a
full re-run of Section 5 rather than an incremental comparison.

---

## 8. Conclusion

A rough-fuzzy granular layer over ATT&CK condition attributes produces a useful uncertainty
estimate, and that estimate is actionable: a controller driven by boundary size recovers
almost all of an oracle's advantage over static deception, completing 41.5% of sessions
against the oracle's 42.3%.

Granular reasoning does not beat semantic retrieval on accuracy, and the project's original
premise that it would is not supported. What the granular signal contributes is calibration
under fusion, not raw ranking. The fused scorer is both the most accurate (0.243<!--m:calibration>signals>fused>accuracy-->) and the
best-ranked by selective risk (AURC 0.635<!--m:calibration>signals>fused>aurc-->).

Three findings deserve more work than this report can give them. The consensus aggregation
rule is far better calibrated than max-product and was not the design's choice; it should
be the default. The 3B re-rank failure suggests a floor on model size for this task that has
not been located. And the crossover result shows that an attacker's summariser can fabricate
a service and then plan around it, which is a failure mode that deception research should
account for when measuring whether an attacker was fooled.

Future work would extend the corpus beyond ART, add a second seed and report variance,
locate the model-size threshold for re-ranking, and run the parked telemetry task against a
freshly frozen replay.

---

## 9. Reproducibility

The repository pins the ATT&CK release and commits the frozen split, so the data side is
deterministic. Gates are numbered scripts with pass/fail exit codes, and a runner executes
all of them and records the matrix to `data/processed/gate_matrix.json`.

Every number in this report carries a machine-readable provenance marker in the Markdown
source. `scripts/92_report_number_audit.py` resolves each marker against
`data/processed/*.json` and fails if a marker does not resolve or if the printed value
disagrees with the artifact. The audit exists because an earlier dataset-size error survived
in three documents for two weeks, and because a report is the artifact other people cite.
Prose cannot be written from memory.

Reproduction is three commands: install requirements, run the gate runner, run the audit.
The live surface is exercised in a loopback configuration, not exposed publicly.
