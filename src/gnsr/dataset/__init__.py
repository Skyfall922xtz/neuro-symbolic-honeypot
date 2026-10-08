"""Dataset construction (Task 1.4).

Turns external behaviour corpora into the labelled, discretized table that the
Phase 2 Rough/Fuzzy layer consumes.

    atomic_red_team   parse atomics/T####/*.yaml into technique-labelled records
    behavior_dataset  discretize attributes + freeze a train/test split
"""
