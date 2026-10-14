#!/usr/bin/env python3
"""Build the CORRECTED slide script PDF for the project-proposal talk.

The 2026-10-08 script (``granular computing project slide script.pdf``) was written
as a pure proposal: "I will build", "I plan to use". As of 2026-10-15 those
statements are FALSE for most of the project — the ATT&CK graph, the granule layer,
the SLM re-ranker, the four-config ablation and the LLM-adversary fidelity
experiment are built, measured and committed. This script keeps the proposal's
structure and voice but states what is true today, with the measured numbers.

Deterministic, offline (reportlab + Windows core fonts), same as the handbook
builder. Run:

    python scripts/90_build_slide_script.py
"""

from __future__ import annotations

import argparse
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
)

REPO = Path(__file__).resolve().parents[1]
FONT_DIR = Path("C:/Windows/Fonts")

OUT_DEFAULT = REPO / "granular computing project slide script (corrected 2026-10-15).pdf"

INK = colors.HexColor("#1a1f24")
ACCENT = colors.HexColor("#0f5b66")
ACCENT_SOFT = colors.HexColor("#eaf3f4")
RULE = colors.HexColor("#c8d2d6")


def register_fonts() -> None:
    faces = {
        "Sans": "arial.ttf",
        "Sans-Bold": "arialbd.ttf",
        "Sans-Italic": "ariali.ttf",
        "Sans-BoldItalic": "arialbi.ttf",
    }
    for name, fn in faces.items():
        path = FONT_DIR / fn
        if not path.is_file():
            raise SystemExit(f"missing font {fn}; cannot typeset the script")
        pdfmetrics.registerFont(TTFont(name, str(path)))
    pdfmetrics.registerFontFamily("Sans", normal="Sans", bold="Sans-Bold",
                                  italic="Sans-Italic", boldItalic="Sans-BoldItalic")


def styles() -> dict[str, ParagraphStyle]:
    base = dict(fontName="Sans", textColor=INK, leading=14)
    return {
        "title": ParagraphStyle("title", fontName="Sans-Bold", fontSize=20,
                                leading=24, textColor=ACCENT, alignment=TA_CENTER,
                                spaceAfter=4),
        "subtitle": ParagraphStyle("subtitle", fontName="Sans-Italic", fontSize=12,
                                   leading=16, textColor=INK, alignment=TA_CENTER,
                                   spaceAfter=10),
        "slide": ParagraphStyle("slide", fontName="Sans-Bold", fontSize=13.5,
                                leading=17, textColor=ACCENT, spaceBefore=8,
                                spaceAfter=4),
        "quote": ParagraphStyle("quote", fontName="Sans", fontSize=10.5, leading=15,
                                alignment=TA_JUSTIFY, leftIndent=8, rightIndent=6,
                                spaceAfter=6),
        "note": ParagraphStyle("note", fontName="Sans-Italic", fontSize=9.5,
                               leading=13, textColor=colors.HexColor("#3d4a52"),
                               leftIndent=8, spaceAfter=6),
        "buzz": ParagraphStyle("buzz", fontName="Sans", fontSize=9.5, leading=13,
                               textColor=INK, backColor=ACCENT_SOFT,
                               borderPadding=6, leftIndent=4, spaceBefore=2,
                               spaceAfter=8),
        "body": ParagraphStyle("body", fontName="Sans", fontSize=10.5, leading=15,
                               alignment=TA_JUSTIFY, spaceAfter=6),
        "h2": ParagraphStyle("h2", fontName="Sans-Bold", fontSize=12, leading=16,
                             textColor=INK, spaceBefore=10, spaceAfter=4),
    }


def talk(st: dict[str, ParagraphStyle], text: str) -> Paragraph:
    """One spoken paragraph of the talk track."""
    return Paragraph(f"&ldquo;{text}&rdquo;", st["quote"])


def note(st: dict[str, ParagraphStyle], text: str) -> Paragraph:
    return Paragraph(f"<i>[stage note — {text}]</i>", st["note"])


def buzz(st: dict[str, ParagraphStyle], text: str) -> Paragraph:
    return Paragraph(f"<b>Buzzword:</b> {text}", st["buzz"])


# ---------------------------------------------------------------------------
# The corrected script. Every claim here is true as of 2026-10-15; measured
# numbers cite the committed artifacts (data/processed/*.json).
# ---------------------------------------------------------------------------

SLIDES: list[tuple[str, list]] = []


def slide(title: str) -> None:
    SLIDES.append((title, []))


SLIDES.append(("Front matter", [
    ("title", "Granular Neuro-Symbolic Reasoning for Adaptive Honeypots"),
    ("subtitle", "Presentation script, slide by slide — corrected version "
                 "2026-10-15 (supersedes the 2026-10-08 script)"),
    ("body", "<b>What changed and why.</b> The earlier script was written before the "
             "system was built and says so on almost every slide (&ldquo;I will&rdquo;, "
             "&ldquo;I plan to&rdquo;). As of today the ATT&amp;CK knowledge graph, the "
             "granule layer, the local-model re-ranker, the adaptive honeypot, the "
             "four-config ablation and the LLM-adversary fidelity experiment are all "
             "built, measured and committed. The corrections below replace planned "
             "work with measured results, and drop two &ldquo;either/or&rdquo; "
             "technology choices that have since been decided. The research questions, "
             "the formulation and the talk track's shape are unchanged."),
    ("body", "<b>Status honesty line for the audience:</b> the system and its evidence "
             "are near-complete; the final written thesis is scheduled for December. "
             "What this talk presents is the working system plus its measurements."),
]))

slide("Slide 1 — Project Proposal")
SLIDES[-1][1].extend([
    ("talk", "My project is about making honeypots more intelligent when dealing with "
             "attackers. A traditional honeypot mainly records what an attacker does, "
             "but it does not really understand what those actions mean or how certain "
             "that interpretation is."),
    ("talk", "My idea is to combine three things: Rough Sets, which are a Granular "
             "Computing method for handling uncertainty; the MITRE ATT&CK knowledge "
             "graph, which provides structured cybersecurity knowledge; and a small "
             "local language model for interpreting attacker behavior."),
    ("talk", "The basic pipeline is: observe the attacker, group the behavior into "
             "meaningful granules, reason about possible techniques, and then generate "
             "a context-aware deceptive response."),
    ("note", "this is the slide where the proposal becomes a status report — say the "
             "system is built end-to-end and measured, the writeup comes in December"),
    ("talk", "All four stages are now implemented and running: the knowledge graph is "
             "loaded, the granule layer produces lower/upper approximations and "
             "boundary regions, a small local model re-ranks candidate techniques, "
             "and the honeypot answers with deceptive but consistent responses. So "
             "the question I am here to answer is no longer whether it can be built — "
             "it is whether the uncertainty representation measurably helps."),
    ("talk", "The main research question is whether explicitly modeling uncertainty "
             "with Rough Sets can actually improve attacker behavior classification "
             "and honeypot responses."),
])

slide("Slide 2 — Problem & Research Motivation")
SLIDES[-1][1].extend([
    ("talk", "The main problem is that a honeypot observes behavior, but not the "
             "attacker's actual intent."),
    ("talk", "For example, a command like sudo -l clearly gives us some information, "
             "but by itself it may not be enough to confidently determine exactly what "
             "technique the attacker is using."),
    ("talk", "So there is a problem with simply assigning one fixed label to every "
             "observation. We lose the ambiguity."),
    ("talk", "This is where granular reasoning becomes useful. Instead of saying "
             "'this definitely is technique X', we can distinguish between what is "
             "certain, what is possible, and what is still ambiguous."),
    ("talk", "The research gap I am investigating is basically: can we put this "
             "uncertainty representation between raw honeypot observations and the "
             "final security reasoning process? That leads to my research question: "
             "can Rough Set-based information granulation improve both TTP "
             "classification and adaptive deception?"),
    ("note", "if the audience wants evidence the ambiguity is real, not a modelling "
             "artefact: on the behaviour table the dependency degree gamma between "
             "condition and decision attributes measures 0.45 — the boundary region is "
             "genuinely non-empty (Task 2.0 smoke test)"),
    ("buzz", "TTP = Tactics, Techniques and Procedures, which is the terminology "
             "commonly used by MITRE ATT&CK to describe attacker behavior."),
])

slide("Slide 3 — Research Objectives & Scope")
SLIDES[-1][1].extend([
    ("talk", "There are four main objectives, and I will report each against what is "
             "already measured."),
    ("talk", "First, formally represent uncertainty in honeypot observations using "
             "discrete behavioral attributes and indiscernibility classes. This is "
             "implemented: behaviour records become information-table rows and the "
             "indiscernibility classes are the granules."),
    ("talk", "Second, reduce the amount of evidence we need by identifying which "
             "behavioral features are actually important. This is where reducts come "
             "in. A reduct is basically a minimal set of attributes that still "
             "preserves the ability to distinguish between decisions. The reduction "
             "stage is implemented and gated."),
    ("talk", "Third, connect the neural and symbolic parts of the system. The small "
             "language model provides flexible interpretation, while MITRE ATT&CK "
             "provides explicit cybersecurity knowledge. The two are fused: the model "
             "proposes candidate techniques and the graph and granule layers constrain "
             "and re-rank them."),
    ("talk", "Finally, test whether the Rough Set layer actually helps. I don't want "
             "to add Granular Computing just for the sake of adding it. That test is "
             "now a four-configuration ablation, which I will show on the "
             "experimental-design slide."),
    ("talk", "The scope is limited to defensive honeypot reasoning."),
])

slide("Slide 4 — Related Work & Reading")
SLIDES[-1][1].extend([
    ("talk", "The first major foundation is Pawlak's Rough Set theory from 1982. Rough "
             "Sets were designed for reasoning from information where objects may be "
             "indistinguishable based on the attributes we have."),
    ("talk", "The important concepts I use are equivalence classes, lower and upper "
             "approximations, boundary regions, and reducts."),
    ("talk", "The second area is neuro-symbolic reasoning. The basic idea is to "
             "combine neural methods, which are flexible, with symbolic methods, which "
             "provide explicit structure and rules."),
    ("talk", "In my project, the local language model handles interpretation, while "
             "the ATT&CK graph provides structured security knowledge."),
    ("talk", "MITRE ATT&CK provides the actual cybersecurity ontology, while Atomic "
             "Red Team gives us controlled technique-oriented behaviors that we use "
             "for experiments."),
    ("talk", "My hypothesis is that if we represent ambiguity before making the final "
             "decision, the system should become less overconfident. The measurements "
             "so far support the mechanism: the rough layer produces non-trivial "
             "boundary regions, and the full configuration improves over the "
             "language-model-only baseline by roughly ten points of top-1 accuracy."),
    ("buzz", "Neuro-symbolic simply means combining learned neural models with "
             "explicit symbolic knowledge or reasoning."),
])

slide("Slide 5 — Data & Experimental Corpus")
SLIDES[-1][1].extend([
    ("talk", "For the data, I use three main sources — all three are already loaded "
             "and versioned."),
    ("talk", "First is the MITRE ATT&CK STIX 2.1 dataset. STIX is a machine-readable "
             "format for cybersecurity information. I parsed the pinned release, "
             "v19.2, and built the local knowledge graph in Neo4j — about 1,800 nodes "
             "and 14,000 relationships over the active techniques."),
    ("talk", "Second is Atomic Red Team, which provides controlled tests associated "
             "with specific ATT&CK techniques. This gives us behavior examples where "
             "we already know the expected technique. The dataset is frozen: about "
             "1,900 atomic records across 344 techniques, split deterministically into "
             "1,462 development and 416 held-out records."),
    ("talk", "Third is honeypot telemetry from a custom virtual-host honeypot running "
             "in an isolated environment — the adaptive system itself — with a Cowrie "
             "baseline for comparison."),
    ("talk", "For each behavior, the system captures the command, arguments, "
             "privilege level, ordering, files accessed, and session context. These "
             "become the condition attributes used by the Rough Set layer."),
    ("talk", "The evaluation is kept separate from the examples used during "
             "development — the held-out split is frozen, so we can test whether the "
             "system actually generalizes."),
    ("buzz", "STIX = Structured Threat Information Expression, a machine-readable "
             "cybersecurity data format."),
    ("buzz", "Telemetry = collected observations about system or attacker activity."),
])

slide("Slide 6 — Rough Set Formulation")
SLIDES[-1][1].extend([
    ("talk", "This is the core Granular Computing part of the project."),
    ("talk", "I represent the dataset as a universe of behavior records. The condition "
             "attributes are things like command type, privilege, file access and "
             "previous actions, while the decision attribute is the ATT&CK technique "
             "we are trying to infer."),
    ("talk", "An indiscernibility relation groups together records that look identical "
             "with respect to the attributes we selected. So those records form an "
             "equivalence class."),
    ("talk", "The lower approximation contains cases where the evidence is "
             "consistently associated with a target technique. So we can treat these "
             "as confident evidence."),
    ("talk", "The upper approximation contains cases that could belong to that "
             "technique. The difference between the upper and lower approximations is "
             "the boundary region. That's where the uncertainty is."),
    ("talk", "Finally, a reduct is a minimal subset of features that preserves the "
             "important decision information."),
    ("talk", "So instead of forcing an ambiguous behavior into one label, the system "
             "can explicitly keep it as uncertain."),
    ("note", "measured anchor: dependency degree gamma(C,D) = 0.45 on the smoke "
             "table — the boundary region is genuinely occupied, so the uncertainty "
             "being modeled is a property of the data, not of the method"),
])

slide("Slide 7 — Proposed Neuro-Symbolic Architecture")
SLIDES[-1][1].extend([
    ("talk", "This slide shows the complete architecture — implemented and running "
             "end to end."),
    ("talk", "First, the honeypot observes commands and session context."),
    ("talk", "Then feature extraction converts those observations into structured "
             "behavioral attributes."),
    ("talk", "The Rough Set layer groups similar behaviors and determines whether the "
             "evidence is certain, possible, or ambiguous. It can also reduce the "
             "feature set using reducts."),
    ("talk", "After that, the system queries the MITRE ATT&CK knowledge graph, which "
             "gives us relationships between techniques, tactics and other security "
             "concepts."),
    ("talk", "Then the local small language model — a 3-billion-parameter quantized "
             "chat model running on an 8-gigabyte laptop GPU — combines the observed "
             "behavior with that structured context and ranks candidate "
             "interpretations."),
    ("talk", "Finally, the response module generates a deceptive response designed to "
             "stay consistent with the inferred attacker behavior. The full pipeline "
             "answers in about five seconds per command, dominated by the local "
             "model; the deterministic layers cost a few milliseconds."),
    ("talk", "The important idea is that each component has a different role: Rough "
             "Sets handle uncertainty, ATT&CK provides explicit knowledge, the "
             "language model provides flexible interpretation, and the honeypot "
             "provides the defensive environment."),
    ("buzz", "SLM = Small Language Model, meaning a relatively compact local language "
             "model that can run without relying on a large cloud model."),
])

slide("Slide 8 — Implementation Plan & Technology Stack")
SLIDES[-1][1].extend([
    ("talk", "For implementation, I reuse mature components wherever possible instead "
             "of rebuilding everything from scratch. The technology choices are now "
             "fixed."),
    ("talk", "The honeypot is a custom socket-level virtual host written for this "
             "project — a Cowrie deployment is kept alongside it as the comparison "
             "baseline."),
    ("talk", "The symbolic security knowledge is a Neo4j 5 graph database running as a "
             "container, populated from the pinned ATT&CK STIX release."),
    ("talk", "The language model runs locally through Ollama: a quantized "
             "3-billion-parameter instruction model at temperature zero, with every "
             "raw reply memoised so the experiments are reproducible. Text embeddings "
             "use a separate embedding model over the active technique set for the "
             "semantic reference configuration."),
    ("talk", "The whole pipeline is deterministic and gated: every stage has a "
             "verification script, and the test suite runs over seven hundred tests, "
             "so each number I show can be regenerated and checked."),
    ("note", "if asked why not a bigger model: the point is that a 3B model plus "
             "structure beats the same 3B model alone — a stronger model would raise "
             "every configuration together, which is a December follow-up"),
])

slide("Slide 9 — Experimental Design & Evaluation")
SLIDES[-1][1].extend([
    ("talk", "The most important part of the evaluation is the comparison between "
             "different system configurations. This is now run, on the held-out "
             "replay, at matched candidate budgets."),
    ("talk", "Configuration A is the language model alone."),
    ("talk", "Configuration B adds the ATT&CK knowledge graph."),
    ("talk", "Configuration C uses Rough Sets with the knowledge graph."),
    ("talk", "And Configuration D is the full system: Rough Sets, knowledge graph, "
             "language model and adaptive responses."),
    ("talk", "This is called an ablation study. It lets us remove individual "
             "components and measure whether they actually contribute."),
    ("talk", "The measured top-1 classification on held-out observations is: language "
             "model alone about 5 percent; adding the graph alone does not help yet, "
             "about 4 percent; Rough Sets with the graph about 11 percent; and the "
             "full system about 15 percent. So the granular layer contributes the "
             "largest single improvement, and the model's re-ranking on top of it adds "
             "a further few points."),
    ("talk", "Two honest results belong on this slide. First, raw semantic retrieval "
             "over the same technique space is still the strongest single classifier "
             "at about 21 percent — the granular system's case is reasoning and "
             "deception quality, not raw top-1. Second, the granular layer cannot "
             "rescue candidates the open recall never produced, which is why the "
             "intermediate configuration does not beat the bare model."),
    ("talk", "For classification, I measure top-1 and top-3 accuracy, containment at "
             "several candidate budgets, and macro-F1, because the technique classes "
             "are imbalanced — all under both an open and a closed technique "
             "vocabulary."),
    ("talk", "For uncertainty, the lower/upper/boundary structure is measured "
             "directly through the dependency degree and the approximation sets."),
    ("talk", "I also measure computational cost: roughly five seconds per command for "
             "the model-bearing configurations, measured sequentially, against a few "
             "milliseconds for the deterministic layers."),
    ("talk", "Finally, in repeated controlled honeypot sessions with an LLM "
             "adversary, I measure attacker dwell time, intelligence yield, and a "
             "calibrated per-reply fidelity judgement of the honeypot's own "
             "deceptions."),
    ("talk", "The expected qualitative result is fewer overconfident decisions and "
             "more defensible responses. The measured pattern so far is consistent "
             "with that: the full system's ranking improves materially over the "
             "bare-model baseline."),
    ("buzz", "Ablation study = systematically removing components from a system to "
             "determine what each component actually contributes."),
])

slide("Slide 10 — Expected Contribution & Research Plan")
SLIDES[-1][1].extend([
    ("talk", "The project was planned over ten weeks; I am at the point where the "
             "build and measurement phases are essentially complete."),
    ("talk", "The first three weeks delivered the ATT&CK knowledge base and graph. "
             "Weeks four and five delivered the Granular Computing component: "
             "behavioral attributes, equivalence classes, approximations and reducts. "
             "Integrating the rough layer with the graph and the language model, and "
             "running the ablation experiments, followed."),
    ("talk", "What remains is the final written thesis in December, plus an extended "
             "adversarial campaign against the finished system."),
    ("talk", "The main contribution is a granular behavioral representation that sits "
             "between raw attacker activity and final TTP reasoning."),
    ("talk", "More specifically, uncertainty becomes an explicit computational object "
             "instead of something hidden inside a language model."),
    ("talk", "The experiments then answer a very concrete question: does this extra "
             "structure actually improve reasoning enough to justify its cost? The "
             "answer from the ablation is yes for classification and honest about the "
             "limits — which is exactly what the December writeup will develop."),
])

slide("Slide 11 — References")
SLIDES[-1][1].extend([
    ("talk", "These are the main sources that guide the project."),
    ("talk", "The theoretical foundation is Pawlak's original Rough Sets paper."),
    ("talk", "For the neuro-symbolic component, I build on existing research on "
             "neural-symbolic learning and reasoning."),
    ("talk", "MITRE ATT&CK provides the cybersecurity knowledge and ontology, and "
             "Atomic Red Team provides controlled technique-oriented behavior for "
             "testing."),
    ("talk", "Every stage of the implementation is additionally gated by "
             "reproducible verification scripts, and the overnight adversarial rounds "
             "against the honeypot are documented in the project's own reports — the "
             "evidence base for the December thesis."),
])

SLIDES.append(("One important presentation tip", [
    ("body", "For Slide 6, do not try to explain the mathematical notation "
             "line-by-line. The audience mainly needs to understand:"),
    ("quote", "&ldquo;Rough Sets let me separate what the evidence definitely "
              "supports, what it possibly supports, and what remains "
              "ambiguous.&rdquo;"),
    ("body", "That is the key idea they should remember from the entire presentation."),
    ("note", "if asked about numbers, the four-config ablation (slide 9) and the "
             "calibrated fidelity experiment are the two to quote; both are gated and "
             "regenerable"),
]))


def build(out: Path) -> int:
    register_fonts()
    st = styles()
    doc = SimpleDocTemplate(
        str(out), pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm,
        topMargin=18 * mm, bottomMargin=18 * mm,
        title="Granular Neuro-Symbolic Reasoning for Adaptive Honeypots — slide script "
              "(corrected 2026-10-15)",
        author="Amir",
    )
    story = []
    for title, blocks in SLIDES:
        if title != "Front matter":
            story.append(Paragraph(title, st["slide"]))
            story.append(HRFlowable(width="100%", thickness=0.7, color=RULE,
                                    spaceBefore=0, spaceAfter=6))
        for kind, text in blocks:
            if kind == "title":
                story.append(Paragraph(text, st["title"]))
            elif kind == "subtitle":
                story.append(Paragraph(text, st["subtitle"]))
            elif kind == "slide":
                pass  # already emitted as the heading
            elif kind == "talk":
                story.append(talk(st, text))
            elif kind == "note":
                story.append(note(st, text))
            elif kind == "buzz":
                story.append(buzz(st, text))
            else:
                story.append(Paragraph(text, st["body"]))
        story.append(Spacer(1, 6))
    doc.build(story)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(OUT_DEFAULT))
    args = ap.parse_args()
    raise SystemExit(build(Path(args.out)))
