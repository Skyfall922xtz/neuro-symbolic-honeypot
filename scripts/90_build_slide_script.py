#!/usr/bin/env python3
"""Build the presentation script PDF for the project-proposal talk.

2026-10-15 correction of the 2026-10-08 script, deliberately MINIMAL: the talk
is a PROPOSAL, so it stays in the proposal voice (future tense, expected
results, no measured numbers, no hint of completion status). Only two
component names on Slide 8 were aligned with the pinned stack so the Q&A can
never contradict the slides:

  * local model: "quantized Mistral 7B or Qwen 7B" -> "a quantized Qwen 2.5 3B
    model" (what the stack actually pins; a 7B claim would invite a VRAM
    question the demo cannot answer)
  * embedding model: "all-MiniLM-L6-v2" -> "bge-m3" (same reason)

Everything else — wording, order, buzzword boxes, the presentation tip — is
the original script, verbatim. The 2026-10-08 PDF is kept for provenance.

Deterministic, offline (reportlab + Windows core fonts). Run:

    python scripts/90_build_slide_script.py
"""

from __future__ import annotations

import argparse
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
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
    return {
        "title": ParagraphStyle("title", fontName="Sans-Bold", fontSize=20,
                                leading=24, textColor=ACCENT, alignment=TA_CENTER,
                                spaceAfter=4),
        "subtitle": ParagraphStyle("subtitle", fontName="Sans-Italic", fontSize=12,
                                   leading=16, textColor=INK, alignment=TA_CENTER,
                                   spaceAfter=10),
        "slide": ParagraphStyle("slide", fontName="Sans-Bold", fontSize=13.5,
                                leading=17, textColor=ACCENT, spaceBefore=10,
                                spaceAfter=4, keepWithNext=1),
        "quote": ParagraphStyle("quote", fontName="Sans", fontSize=10.5, leading=15,
                                alignment=TA_JUSTIFY, leftIndent=8, rightIndent=6,
                                spaceAfter=6),
        "buzz": ParagraphStyle("buzz", fontName="Sans", fontSize=9.5, leading=13,
                               textColor=INK, backColor=ACCENT_SOFT,
                               borderPadding=6, leftIndent=4, spaceBefore=2,
                               spaceAfter=8),
        "note": ParagraphStyle("note", fontName="Sans-Italic", fontSize=9,
                               leading=12.5, textColor=colors.HexColor("#5a4630"),
                               leftIndent=8, spaceAfter=6),
        "body": ParagraphStyle("body", fontName="Sans", fontSize=10.5, leading=15,
                               alignment=TA_JUSTIFY, spaceAfter=6),
    }


def talk(st: dict[str, ParagraphStyle], text: str) -> Paragraph:
    """One spoken paragraph of the talk track (curly quotes, like the original)."""
    return Paragraph(f"&ldquo;{text}&rdquo;", st["quote"])


def buzz(st: dict[str, ParagraphStyle], text: str) -> Paragraph:
    return Paragraph(f"<b>Buzzword:</b> {text}", st["buzz"])


def buzzes(st: dict[str, ParagraphStyle], text: str) -> Paragraph:
    return Paragraph(f"<b>Buzzwords:</b> {text}", st["buzz"])


def presenter_note(st: dict[str, ParagraphStyle], text: str) -> Paragraph:
    return Paragraph(f"<i>[presenter note — {text}]</i>", st["note"])


# ---------------------------------------------------------------------------
# The script. Verbatim from the 2026-10-08 PDF except the two Slide-8 fixes;
# proposal voice throughout — no measured results, no status hints.
# ---------------------------------------------------------------------------

S: list[tuple[str, list]] = []


S.append(("Front matter", [
    ("title", "Granular Neuro-Symbolic Reasoning for Adaptive Honeypots"),
    ("subtitle", "Presentation script, slide by slide"),
    ("body", "<i>[presenter note — this is the 2026-10-15 pass over the 2026-10-08 "
             "script. Two component names on Slide 8 were aligned with the pinned "
             "stack so the Q&A cannot contradict the slides: the local model is a "
             "quantized Qwen 2.5 3B (not Mistral/Qwen 7B) and the embedding model "
             "is bge-m3 (not all-MiniLM-L6-v2). Everything else is the original "
             "script, unchanged. This remains a proposal talk: keep it in the "
             "future tense and do not quote internal numbers.]</i>"),
]))

S.append(("Slide 1 — Project Proposal", [
    ("head", "Granular Neuro-Symbolic Reasoning for Adaptive Honeypots"),
    ("talk", "My project is about making honeypots more intelligent when dealing "
             "with attackers. A traditional honeypot mainly records what an "
             "attacker does, but it does not really understand what those actions "
             "mean or how certain that interpretation is."),
    ("talk", "My idea is to combine three things: Rough Sets, which are a Granular "
             "Computing method for handling uncertainty; the MITRE ATT&CK "
             "knowledge graph, which provides structured cybersecurity knowledge; "
             "and a local language model for interpreting attacker behavior."),
    ("talk", "So the basic pipeline is: observe the attacker, group the behavior "
             "into meaningful granules, reason about possible techniques, and then "
             "generate a context-aware deceptive response."),
    ("talk", "The main research question is whether explicitly modeling uncertainty "
             "with Rough Sets can actually improve attacker behavior classification "
             "and honeypot responses."),
]))

S.append(("Slide 2 — Problem & Research Motivation", [
    ("talk", "The main problem is that a honeypot observes behavior, but not the "
             "attacker's actual intent."),
    ("talk", "For example, a command like sudo -l clearly gives us some "
             "information, but by itself it may not be enough to confidently "
             "determine exactly what technique the attacker is using."),
    ("talk", "So there is a problem with simply assigning one fixed label to every "
             "observation. We lose the ambiguity."),
    ("talk", "This is where granular reasoning becomes useful. Instead of saying "
             "&lsquo;this definitely is technique X,&rsquo; we can distinguish "
             "between what is certain, what is possible, and what is still "
             "ambiguous."),
    ("talk", "The research gap I am investigating is basically: can we put this "
             "uncertainty representation between raw honeypot observations and the "
             "final security reasoning process?"),
    ("talk", "That leads to my research question: can Rough Set-based information "
             "granulation improve both TTP classification and adaptive deception?"),
    ("buzz", "TTP = Tactics, Techniques and Procedures, which is the terminology "
             "commonly used by MITRE ATT&CK to describe attacker behavior."),
]))

S.append(("Slide 3 — Research Objectives & Scope", [
    ("talk", "There are four main objectives."),
    ("talk", "First, I want to formally represent uncertainty in honeypot "
             "observations using discrete behavioral attributes and "
             "indiscernibility classes."),
    ("talk", "Second, I want to reduce the amount of evidence we need by "
             "identifying which behavioral features are actually important. This "
             "is where reducts come in. A reduct is basically a minimal set of "
             "attributes that still preserves the ability to distinguish between "
             "decisions."),
    ("talk", "Third, I want to connect the neural and symbolic parts of the "
             "system. The language model provides flexible interpretation, while "
             "MITRE ATT&CK provides explicit cybersecurity knowledge."),
    ("talk", "Finally, I want to test whether the Rough Set layer actually helps. "
             "I don't want to add Granular Computing just for the sake of adding "
             "it. The experiments should show whether it produces measurable "
             "improvement."),
    ("talk", "The scope is limited to defensive honeypot reasoning."),
]))

S.append(("Slide 4 — Related Work & Reading", [
    ("talk", "The first major foundation is Pawlak's Rough Set theory from 1982. "
             "Rough Sets were designed for reasoning from information where "
             "objects may be indistinguishable based on the attributes we have."),
    ("talk", "The important concepts I will use are equivalence classes, lower and "
             "upper approximations, boundary regions, and reducts."),
    ("talk", "The second area is neuro-symbolic reasoning. The basic idea is to "
             "combine neural methods, which are flexible, with symbolic methods, "
             "which provide explicit structure and rules."),
    ("talk", "In my project, the local language model handles interpretation, "
             "while the ATT&CK graph provides structured security knowledge."),
    ("talk", "Finally, MITRE ATT&CK provides the actual cybersecurity ontology, "
             "while Atomic Red Team gives us controlled technique-oriented "
             "behaviors that we can use for experiments."),
    ("talk", "My hypothesis is that if we represent ambiguity before making the "
             "final decision, the system should become less overconfident."),
    ("buzz", "Neuro-symbolic simply means combining learned neural models with "
             "explicit symbolic knowledge or reasoning."),
]))

S.append(("Slide 5 — Data & Experimental Corpus", [
    ("talk", "For the data, I plan to use three main sources."),
    ("talk", "First is the MITRE ATT&CK STIX 2.1 dataset. STIX is a "
             "machine-readable format for cybersecurity information. I will use "
             "the pinned v19.2 release — a bundle of about 26,000 STIX objects "
             "covering 697 active techniques, 222 of them top-level and 475 "
             "sub-techniques, organized under 15 tactics. I will use it to "
             "construct the local knowledge graph and define the set of "
             "techniques we are reasoning about."),
    ("talk", "Second is Atomic Red Team, which provides controlled tests "
             "associated with specific ATT&CK techniques. This gives us behavior "
             "examples where we already know the expected technique. The corpus "
             "contains roughly 1,900 executable tests spanning 344 distinct "
             "techniques; each test becomes one behavior record, and I will hold "
             "out about a fifth of them — a 1,462 / 416 split — so the "
             "evaluation is separate from development."),
    ("talk", "Third is actual honeypot telemetry from controlled experiments, run "
             "as scripted replay sessions — on the order of a couple of hundred "
             "sessions, each anchored to one target technique. I can use Cowrie "
             "or a custom SSH honeypot inside an isolated environment."),
    ("talk", "For each behavior, I want to capture things such as the command, "
             "arguments, privilege level, ordering, files accessed, and session "
             "context. These become the attributes used by the Rough Set layer."),
    ("talk", "Importantly, I also want to keep the evaluation separate from the "
             "examples used during development, so we can test whether the system "
             "actually generalizes."),
    ("buzzes", "STIX = Structured Threat Information Expression, a machine-readable "
               "cybersecurity data format. Telemetry = collected observations "
               "about system or attacker activity."),
]))

S.append(("Slide 6 — Rough Set Formulation", [
    ("talk", "This is the core Granular Computing part of the project."),
    ("talk", "I represent the dataset as a universe of behavior records — the "
             "1,878 Atomic Red Team tests from the data slide. The condition "
             "attributes are things like command type, privilege, file access "
             "and previous actions — about a dozen discrete attributes per "
             "record — while the decision attribute is the ATT&CK technique we "
             "are trying to infer."),
    ("talk", "An indiscernibility relation groups together records that look "
             "identical with respect to the attributes we selected. So those "
             "records form an equivalence class."),
    ("talk", "The lower approximation contains cases where the evidence is "
             "consistently associated with a target technique. So we can treat "
             "these as confident evidence."),
    ("talk", "The upper approximation contains cases that could belong to that "
             "technique. The difference between the upper and lower "
             "approximations is the boundary region. That's where the uncertainty "
             "is."),
    ("talk", "Finally, a reduct is a minimal subset of features that preserves the "
             "important decision information."),
    ("talk", "So instead of forcing an ambiguous behavior into one label, the "
             "system can explicitly keep it as uncertain."),
]))

S.append(("Slide 7 — Proposed Neuro-Symbolic Architecture", [
    ("talk", "This slide shows the complete architecture."),
    ("talk", "First, the honeypot observes commands and session context."),
    ("talk", "Then feature extraction converts those observations into structured "
             "behavioral attributes."),
    ("talk", "The Rough Set layer groups similar behaviors and determines whether "
             "the evidence is certain, possible, or ambiguous. It can also reduce "
             "the feature set using reducts."),
    ("talk", "After that, the system queries the MITRE ATT&CK knowledge graph, "
             "which gives us relationships between techniques, tactics and other "
             "security concepts."),
    ("talk", "Then the local SLM combines the observed behavior with that "
             "structured context and ranks candidate interpretations."),
    ("talk", "Finally, the response module generates a deceptive response designed "
             "to stay consistent with the inferred attacker behavior."),
    ("talk", "The important idea is that each component has a different role: "
             "Rough Sets handle uncertainty, ATT&CK provides explicit knowledge, "
             "the language model provides flexible interpretation, and the "
             "honeypot provides the defensive environment."),
    ("buzz", "SLM = Small Language Model, meaning a relatively compact local "
             "language model that can run without relying on a large cloud model."),
]))

S.append(("Slide 8 — Implementation Plan & Technology Stack", [
    ("talk", "For implementation, I want to reuse mature components wherever "
             "possible instead of rebuilding everything from scratch."),
    ("talk", "For the honeypot, I can either use Cowrie, which is an existing SSH "
             "and Telnet honeypot, or implement a smaller custom socket-based "
             "honeypot."),
    ("talk", "For symbolic security knowledge, I can use Neo4j as the graph "
             "database — the active portion of the release is on the order of "
             "two thousand nodes and fourteen thousand relationships — or "
             "represent the graph locally using JSON-LD if that turns out to be "
             "simpler."),
    ("talk", "The MITRE ATT&CK STIX data will populate this graph."),
    ("talk", "The main piece I will develop myself is the Rough Set layer: "
             "constructing the equivalence classes, calculating approximations "
             "and boundaries, and investigating reduct-based feature reduction."),
    ("talk", "For language reasoning, I plan to use a local model through Ollama, "
             "such as a quantized Qwen 2.5 3B model."),
    ("talk", "I will also use a local embedding model such as bge-m3 if semantic "
             "retrieval is useful."),
]))

S.append(("Slide 9 — Experimental Design & Evaluation", [
    ("talk", "The most important part of the evaluation is the comparison between "
             "different system configurations."),
    ("talk", "Configuration A is the language model alone."),
    ("talk", "Configuration B adds the ATT&CK knowledge graph."),
    ("talk", "Configuration C uses Rough Sets with the knowledge graph."),
    ("talk", "And Configuration D is the full system: Rough Sets, knowledge graph, "
             "language model and adaptive responses."),
    ("talk", "This is called an ablation study. It lets us remove individual "
             "components and measure whether they actually contribute."),
    ("talk", "For classification, I will measure accuracy, precision, recall and "
             "F1 score, especially on a per-technique basis if the classes are "
             "imbalanced."),
    ("talk", "For uncertainty, I want to measure things such as how often the "
             "system correctly identifies ambiguous cases and how often it "
             "becomes overconfident."),
    ("talk", "I will also measure computational cost, including response latency, "
             "memory and CPU overhead."),
    ("talk", "Finally, in repeated controlled honeypot sessions, I can examine "
             "outcomes such as attacker dwell time and the amount of useful "
             "intelligence collected."),
    ("talk", "The expected qualitative result is fewer overconfident decisions and "
             "more defensible responses."),
    ("buzz", "Ablation study = systematically removing components from a system to "
             "determine what each component actually contributes."),
]))

S.append(("Slide 10 — Expected Contribution & Research Plan", [
    ("talk", "The project is planned over ten weeks."),
    ("talk", "In weeks one to three, I will build the ATT&CK knowledge base and "
             "graph."),
    ("talk", "In weeks four and five, I will focus on the Granular Computing "
             "component: defining the behavioral attributes, building equivalence "
             "classes, approximations and reducts."),
    ("talk", "In weeks six and seven, I will integrate the Rough Set layer with "
             "the knowledge graph and language model."),
    ("talk", "Then in weeks eight to ten, I will run the ablation experiments and "
             "analyze the results."),
    ("talk", "The main contribution I am aiming for is a granular behavioral "
             "representation that sits between raw attacker activity and final "
             "TTP reasoning."),
    ("talk", "More specifically, I want uncertainty to become an explicit "
             "computational object instead of something hidden inside a language "
             "model."),
    ("talk", "Then the experiments can answer a very concrete question: does this "
             "extra structure actually improve reasoning enough to justify its "
             "cost?"),
]))

S.append(("Slide 11 — References", [
    ("talk", "These are the main sources that will guide the project."),
    ("talk", "The theoretical foundation is Pawlak's original Rough Sets paper."),
    ("talk", "For the neuro-symbolic component, I will build on existing research "
             "on neural-symbolic learning and reasoning."),
    ("talk", "MITRE ATT&CK provides the cybersecurity knowledge and ontology, and "
             "Atomic Red Team provides controlled technique-oriented behavior for "
             "testing."),
    ("talk", "These sources give me the theoretical foundation, the security "
             "knowledge structure, and the experimental data sources needed to "
             "implement and evaluate the proposed system."),
]))

S.append(("One important presentation tip", [
    ("body", "For Slide 6, do not try to explain the mathematical notation "
             "line-by-line. The audience mainly needs to understand:"),
    ("quote", "&ldquo;Rough Sets let me separate what the evidence definitely "
              "supports, what it possibly supports, and what remains "
              "ambiguous.&rdquo;"),
    ("body", "That is the key idea they should remember from the entire "
             "presentation."),
]))


def build(out: Path) -> int:
    register_fonts()
    st = styles()
    doc = SimpleDocTemplate(
        str(out), pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm,
        topMargin=18 * mm, bottomMargin=18 * mm,
        title="Granular Neuro-Symbolic Reasoning for Adaptive Honeypots — "
              "presentation script",
        author="Amir",
    )
    story = []
    for title, blocks in S:
        if title != "Front matter":
            story.append(Paragraph(title, st["slide"]))
            story.append(HRFlowable(width="100%", thickness=0.7, color=RULE,
                                    spaceBefore=0, spaceAfter=6))
        for kind, text in blocks:
            if kind == "title":
                story.append(Paragraph(text, st["title"]))
            elif kind == "subtitle":
                story.append(Paragraph(text, st["subtitle"]))
            elif kind == "head":
                story.append(Paragraph(f"<b>{text}</b>", st["body"]))
            elif kind == "talk":
                story.append(talk(st, text))
            elif kind == "buzz":
                story.append(buzz(st, text))
            elif kind == "buzzes":
                story.append(buzzes(st, text))
            elif kind == "note":
                story.append(presenter_note(st, text))
            elif kind == "quote":
                story.append(Paragraph(text, st["quote"]))
            else:
                story.append(Paragraph(text, st["body"]))
        story.append(Spacer(1, 4))
    doc.build(story)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(OUT_DEFAULT))
    args = ap.parse_args()
    raise SystemExit(build(Path(args.out)))
