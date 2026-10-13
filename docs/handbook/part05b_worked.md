## Chapter 9.5 — A rough set, worked by hand

The rough-set chapter is the book's most abstract; here it is concrete. Six toy observations,
three condition attributes, one decision attribute. This is the machinery of the real system
in miniature.

### The information table

| object | has_credential_target (a) | spawns_shell (b) | touches_network (c) | technique (d) |
|---|---|---|---|---|
| o1 | 0 | 0 | 0 | T1033 discovery |
| o2 | 0 | 0 | 1 | T1033 discovery |
| o3 | 0 | 1 | 0 | T1059 execution |
| o4 | 1 | 0 | 0 | T1003 credential access |
| o5 | 1 | 1 | 0 | T1003 credential access |
| o6 | 1 | 1 | 1 | T1003 credential access |

Indiscernibility: bucket rows by the triple (a, b, c). The **granules** are:

| granule | objects | label (d) |
|---|---|---|
| g1 = (0,0,0) | o1 | T1033 — pure |
| g2 = (0,1,0) | o3 | T1059 — pure |
| g3 = (0,0,1) | o2 | T1033 — pure |
| g4 = (1,0,0) | o4 | T1003 — pure |
| g5 = (1,1,0) | o5 | T1003 — pure |
| g6 = (1,1,1) | o6 | T1003 — pure |

Six rows, six singleton granules, every granule pure — the table looks like a *perfect*
classifier and is exactly the failure mode of the real dataset before coarsening: with a
525-valued `primary_binary` attribute, almost every row is alone in its granule, the
classifier "works" on training data, and generalises not at all. **The interesting case is a
granule that is not pure.** Watch:

### One impure granule

Now suppose two more objects arrive and the table grows (the real dataset's way of saying:
attackers vary):

| object | a | b | c | d |
|---|---|---|---|---|
| o7 | 1 | 0 | 0 | T1201 password policy discovery |
| o8 | 1 | 0 | 0 | T1003 credential access |

Now g4 = (1,0,0) contains **o4 (T1003)** and **o7 (T1201)** — the attribute triple
`reads a protected file` cannot separate credential access from password-policy discovery.
This is the real situation: the project measured that **252 of 286 ambiguous granules
(88%) span multiple ATT&CK tactics.**

Now compute the approximations of *A = {rows labelled T1003}*:

- granules inside A entirely: g5, g6 → **lower approximation** {o5, o6} — *definitely* A.
- granules intersecting A: g4, g5, g6 → **upper approximation** {o4, o5, o6, o7, o8} —
  *possibly* A.
- **boundary** = upper minus lower = {o4, o7} — *undecidable at this granularity*.

A point classifier must answer "o4 is T1003" or "o4 is T1201" — a coin flip presented as
knowledge. The rough-set answer is "o4 is in the boundary; here are the two candidates; here
is the width of the boundary." That width is not noise to suppress; it is the planner's raw
material — the information-gain objective is defined over it.

### The dependency degree

γ(C, D) is the fraction of objects whose decision value the conditions determine:

```
γ = |lower approximations of all decision classes| / |universe|
```

Six pure granules out of eight objects: γ = 6/8 = **0.75** for the toy table. On the real
60-record smoke test, γ = **0.45** — meaning the nine attributes determine less than half
the decision, which is the measured, honest statement of why single-command classification
tops out near 12–23% while the *candidate set* is usually right (57.5%). The gap between
"the answer is in the candidate set" and "we can name the top candidate" is exactly the
boundary region, measured.

### The two aggregations, on the same granule

When the real system fuses, it combines memberships two ways over the surviving granules
(Chapter 9's possibility vs consensus). In the toy: g4 holds both a T1003 and a T1201 row.
The possibility of T1003 says "any granule intersecting A counts fully" = 1.0 — an
optimistic upper bound. The consensus says "the evidence is split, so ~0.5 per row,
weighted by agreement" — close to what the data supports. Stating the possibility as a
confidence is how a system ends up reporting certainty it never had; the project measured
that error at **ECE 0.632** and fixed it with the consensus (0.022). The possibility still
drives *ranking*, where optimism is harmless. Two aggregations, two jobs.
