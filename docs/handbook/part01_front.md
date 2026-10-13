# The Box That Watches Back

## A systems programmer's handbook to a granular neuro-symbolic honeypot

**Project #2 — Granular Neuro-Symbolic Reasoning for Adaptive Honeypots**
Prepared for the project owner · October 2026

---

### About this book

You know how a computer works. You have read kernel code, you have debugged a network stack at
3 a.m., you can reason about a scheduler, a cache, or a cipher without re-deriving it. What you
have probably never had to do is *reason about a neural network* — and this project is half built
out of them.

This handbook is the bridge. It has one job: after reading it, you should be able to open any
file in the repository and know what the machine-learning half is doing, why it is built that
way, what it measured, and — most importantly — **what the evidence actually licenses the
project to claim.** No hand-waving, no "the AI magic does the rest."

Three rules were followed in writing it:

1. **Every number comes from the project's own record.** Gates, reports, committed artifacts.
   Where a number was withdrawn or disproved, the book says so, in the same chapter that
   states the good news.
2. **Systems analogies before formalism.** Where an ML concept has a systems-flavoured
   counterpart (a cache, a hash, an index, a database query), the counterpart comes first.
3. **Honesty about failure modes is part of the theory.** A handbook that only describes the
   happy path would be worse than useless for a research project: most of the project's real
   findings are about instruments that lied, metrics that measured the wrong thing, and claims
   that had to be withdrawn.

### How to read it

- **Part I** is the AI prerequisite. If you already know what an embedding is, skim it; the
  systems-flavoured details (KV cache, quantization, the thinking-field bug) are the parts
  that matter later.
- **Part II** is the project's own theory: what a honeypot is for, how the granular
  (rough-set) reasoning works, how the planner decides what lie to tell, and how the
  response surface is built.
- **Part III** is the evidence: how the project measures itself, what four rounds of live
  attackers found, and the exact ledger of claims that stand, claims that were withdrawn,
  and questions that remain open.
- The **glossary and codebase map** at the end are for looking things up mid-reading.

Throughout, boxes like this one carry the reusable lessons the project paid for:

> **Rule — a null result and a broken instrument look identical in the output.**
> Before trusting any measurement, test the measuring instrument on an input whose answer
> you already know. Chapter 12 shows what this cost when it was skipped.

---

## The project in one page

A **honeypot** is a decoy computer built to be attacked. This one answers an SSH login on a
real network interface with a *fabricated* Ubuntu host — a virtual filesystem, a process
table, logs that advance in real time — and while the attacker works, it tries to answer
three questions in real time:

1. **What is this attacker doing?** Every command is mapped to the MITRE ATT&CK taxonomy of
   adversary behaviour — the shared vocabulary the security industry uses to describe
   techniques like "credential dumping" or "lateral movement."
2. **How sure are we, and about what?** Not a forced guess: the classifier reports a
   *boundary* — the set of techniques the evidence cannot yet separate — and a calibrated
   confidence.
3. **What do we do about it?** A planner chooses a **deception action**: which fake surface
   to reveal next, so as to keep the attacker engaged *and* learn more about them. Reveal a
   fake file share to a reconnoitrer; dangle crackable password hashes at a credential
   thief — but only after the session has committed to credential access.

The "neuro-symbolic" half is the point of the architecture:

- the **symbolic** half is a knowledge graph (ATT&CK in Neo4j) and a rough-set reasoner
  over a table of labelled behaviours — inspectable, deterministic, no training;
- the **neural** half is a language model used in exactly two places — a semantic search
  index that recognises *what a command means*, and a renderer that phrases replies — and
  it never decides anything. A deterministic planner sits between them and the attacker.

The measured claim the project defends, in one sentence: **a deterministic planner over a
calibrated, explainable belief about the attacker's tactic holds a scripted attacker's
attention measurably longer than static or stalling decoys (5.57 vs 3.17–3.00 turns), and
drives a fraction of sessions all the way to high-impact deception (27–40% vs 0%), on a
surface whose fingerprinting resistance is 1.000** — with every one of those numbers gated,
and every withdrawn claim listed in Chapter 14.

Anything more clever than that sentence — the oracle ceiling, the "frozen surface," the
fidelity channel — has already been tested and, where it failed, struck from the record.
That discipline is half the contribution.
