## Chapter 8 — The knowledge graph: ATT&CK as a database

### What is in it and why it is a graph

The knowledge graph is the pinned ATT&CK release (v19.2), parsed from STIX JSON with the
standard library and loaded into Neo4j (Docker; `gnsr-neo4j` container). Only **active**
objects are loaded, because revoked and deprecated objects leave orphan nodes whose edges are
already active-active. The result:

| quantity | value |
|---|---|
| nodes | 1,813 |
| relationships | 14,157 |
| active techniques | 697 (222 top-level + 475 sub-techniques) |
| tactics | 15 · active mitigations 44 |
| edges | technique→tactic 872 · mitigates 1,448 · software→technique 11,362 · subtechnique-of 475 |

A graph rather than a key-value store for three reasons:

1. **Compositional questions.** "Which techniques do procedures of the software this attacker
   just ran belong to" is a three-hop traversal. On flat tables it is three joins; in Cypher
   it is one readable query, and the query set is small and named (`queries.py`, seven of
   them).
2. **The taxonomy is the semantics.** Techniques link to their parent tactics and
   sub-techniques, which is exactly the structure the deception catalogue needs: an action is
   *coherent* with an observation when it serves the same tactic.
3. **Renames and revocations are first-class.** ATT&CK v19 renamed and revoked techniques
   (`T1562` → `T1685/6/7`); a graph load that pins the release encodes the renames as
   `revoked-by` edges rather than silently deleting history.

Seven named Cypher queries cover the access pattern: candidate techniques for a tactic,
mitigations for a technique, software that uses a technique, and so on. There is nothing
exotic here — the KG is a well-indexed read-mostly database, and its design constraint is
answered queries must be *slow-cheap*: the graph is built once, offline, and the runtime path
only reads.

### The retrieval index that sits beside the graph

Beside the graph lives the semantic index (Chapter 1): 697 technique embeddings for the
bge-m3 model. The graph and the index answer different questions. The graph answers
"*given* this technique, what is it related to"; the index answers "*what technique does this
command look like.*" The honeypot needs both, and they are fused with weights derived from a
measured ablation: the semantic arm's top-1 is roughly twice the granular arm's alone
(23.1% vs 11.1% on held-out data), so the fusion weights them 2:1 in favour of semantics
(after an early 50/50 split let the granular arm's wrong-but-confident top win).

The one measured negative result in this layer deserves its sentence: an index built over
ATT&CK's 18,452 *procedure* narratives made retrieval worse, not better. Definitions
describe what a technique is; procedures describe what happened once. Retrieval is served
from definitions; the procedure corpus is retained as a text resource for other uses.

## Chapter 9 — Rough sets: the granular heart

This is the theoretical core of the project — the part that justifies the word *granular* —
and it is also the part a systems programmer can read as pure data-structure theory.

### The information table and indiscernibility

A **rough set** reasoner starts from an *information table*: rows are objects (here: labelled
attacker commands from the Atomic dataset), columns are **condition attributes** (the nine
coarse features) plus a **decision attribute** (the technique label). Two rows are
**indiscernible** if they agree on every condition attribute. Indiscernibility is an
equivalence relation — like bucketing by a hash of the condition-attribute vector — and its
equivalence classes are the **granules**: the finest distinction the attributes can make.

The number of distinct granules depends entirely on attribute cardinality, and this is where
the project learned its first hard lesson. The raw dataset's `primary_binary` has **565
distinct values**; bucketing on it produces mostly singleton granules — each row alone in its
equivalence class. A singleton is pure by construction (its label is its own), so a table
bucketed that way looks like a *perfect* classifier that has memorised everything. The fix
was **coarsening**: `primary_binary` (565 values) became `binary_family` (**13 families**),
and singleton granules fell from **18.7% of records to ~0.05%** — a partition that can still
be wrong in interesting ways.

### Lower approximation, upper approximation, boundary

With granules defined, every *set of interest* A (e.g. "rows labelled T1003.008") can be
sandwiched:

- **Lower approximation** — the granules *entirely inside* A. Objects here are *definitely*
  in A, given the attributes.
- **Upper approximation** — the granules that *intersect* A. Objects here are *possibly* in A.
- **Boundary region** — upper minus lower. Objects here are **ambiguous**, and the boundary
  is not an embarrassment; it is the answer. "Given these nine attributes, the evidence
  cannot separate T1003.008 from T1201" is exactly what the boundary means, and it is the
  honest verdict for a short, ambiguous command.

This is a **three-valued logic** forced out of the data: yes / no / *undecidable at this
granularity*. A point classifier must collapse the boundary into a guess. The rough-set
classifier reports it, and Chapter 10 shows that the width of that boundary — not the point
estimate — is what the planner reasons about.

Measured on the actual behaviour table: the granules form a multi-granularity lattice from
13 coarse granules up to **815 fine granules**, with mean purity rising 0.240 → 0.812 as you
refine; **286 granules are ambiguous, and 252 of them (88%) span multiple ATT&CK tactics.**
The ambiguity is real structure, not noise — an attribute vector genuinely does not
determine a technique, and when it doesn't, it usually doesn't even determine the tactic. A
variable-precision sweep (VPRS, beta) lets the boundary be traded for certainty explicitly:
6,750 boundary records → 579 as beta tightens, leaving 33% of records *certain* and 67%
ambiguous at the default precision. That "67% ambiguous" number is the project's most
important scientific fact about its own inputs, and every later design decision respects it.

### Dependency, reducts, and the negative result

- **Dependency degree** γ(C,D) measures how much of the decision the conditions determine:
  the fraction of rows whose label is implied by their condition-values (via the lower
  approximations of the decision classes). On the 60-record smoke test, **γ = 0.45** — the
  attributes genuinely carry signal, and genuinely leave most of the decision open. On the
  full table: 830 granules with γ(∅-structure) = 213/626 ≈ 0.34.
- **Reducts** are minimal attribute subsets that preserve the dependency. The classical
  reduct turned out to be the **full attribute set** — no redundancy could be removed
  without losing consistency; even a ≥99%-loss-tolerant ε-reduct remained the full set. This
  was reported as a *negative result* ("reduction is not viable"), and it is more useful than
  a fake success would have been: the nine attributes are not redundant features to be
  pruned by a clever algorithm; they are a minimal sensory system, and the way to improve
  classification is to **add** channels (the parked telemetry-attribute work), not to
  reweight the ones present.

### Fuzzy sets, and the possibility-vs-probability trap

Rough sets give crisp categories with a boundary; **fuzzy sets** add degree: how strongly an
object belongs, on [0,1]. The project's fusion (Task 3.3) computes a **membership vector**
over techniques: exact indiscernibility is replaced by *weighted attribute agreement* (each
attribute weighted by its measured drop-one significance), and membership combines as a
fuzzy-rough **possibility** (a max-product composition). Singletons are excluded from the
evidence pool — pure by definition, they would act as memorised lookups.

Then comes the trap that cost a full study (Task 4.7) and is the most transferable finding
in this handbook. Two ways to aggregate the same memberships exist:

| aggregation | meaning | measured ECE | measured top-1 |
|---|---|---|---|
| **max-product possibility** | "how sure is it *possible*" — an optimistic bound | **0.632** (overconfident by 0.63) | 0.127 |
| **similarity-weighted consensus** | an evidence-weighted average — closer to a probability | **0.022** | 0.147 |

ECE (expected calibration error — how far stated confidence sits from observed accuracy)
was 0.632 for the possibility: stating confidence 0.76 when accuracy is 12.7%. That is not
a bug in the arithmetic; **a possibility is by construction an optimistic upper bound on
belief (Π(A) ≥ P(A)) — reporting it as a confidence is a category error.** The consensus
aggregation is 28× better calibrated and slightly better at top-1; bootstrap intervals
(1,000 resamples, seeded) show the calibration difference is decisively disjoint
(0.022 [0.014, 0.060] vs 0.632 [0.601, 0.666]) while the top-1 difference overlaps — so the
report claims the calibration result and *declines* to claim the accuracy improvement.

The live path now carries both quantities: the possibility drives ranking and the planner
(the right tool for "which candidates to serve"), the consensus is reported as the
confidence (the right tool for "what to tell a human").

> **Rule — two aggregations, two jobs.** A quantity that is optimal for ranking can be
> worthless as a stated confidence, and swapping one for the other silently is how a honeypot
> ends up lying to its own operator with a precise number.

### What all of this buys the honeypot

Three properties a trained point classifier cannot give:

1. **An explanation per verdict.** Every membership comes with the granules and the matched
   attributes that produced it — the answer to "why do you think this is credential access?"
   is a row of evidence, not a gradient.
2. **A boundary to plan against.** The planner's information-gain objective is defined over
   the candidate distribution *including* its boundary: reveal the surface that shrinks the
   boundary most.
3. **A calibrated uncertainty.** With the consensus aggregation, "confidence 0.3" means
   something falsifiable, and the gate asserts the belief bins actually separate (the lowest
   bin is 7.2% accurate at 0.086 stated confidence; the highest is 57.9% at 0.328). Without
   that separation, a calibrated-looking number is just base-rate mimicry — and the gate
   says so.
