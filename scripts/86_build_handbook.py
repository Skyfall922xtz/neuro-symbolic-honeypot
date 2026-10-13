#!/usr/bin/env python3
"""Build the handbook PDF from docs/handbook/part*.md.

Deterministic Markdown -> reportlab book renderer: cover, TOC (clickable, with PDF
bookmarks), chapter/section headings, styled tables, code blocks, rule callouts.
No network, no external services. Run:

    python scripts/86_build_handbook.py \
        --out "C:/Users/asus/Desktop/GNSR_Honeypot_Handbook.pdf"
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    HRFlowable,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

REPO = Path(__file__).resolve().parents[1]
PARTS_DIR = REPO / "docs" / "handbook"
FONT_DIR = Path("C:/Windows/Fonts")

# ---------------------------------------------------------------- fonts
def register_fonts() -> None:
    faces = {
        "Book": ("times.ttf", "body"),
        "Book-Bold": ("timesbd.ttf", "body bold"),
        "Book-Italic": ("timesi.ttf", "body italic"),
        "Book-BoldItalic": ("timesbi.ttf", "body bold italic"),
        "Code": ("cour.ttf", "code"),
        "Code-Bold": ("courbd.ttf", "code bold"),
        "Sans": ("arial.ttf", "sans"),
        "Sans-Bold": ("arialbd.ttf", "sans bold"),
    }
    for name, (fn, _) in faces.items():
        path = FONT_DIR / fn
        if not path.is_file():
            raise SystemExit(f"missing font {fn}; cannot typeset the book")
        pdfmetrics.registerFont(TTFont(name, str(path)))
    pdfmetrics.registerFontFamily("Book", normal="Book", bold="Book-Bold",
                                  italic="Book-Italic", boldItalic="Book-BoldItalic")
    pdfmetrics.registerFontFamily("Sans", normal="Sans", bold="Sans-Bold",
                                  italic="Sans", boldItalic="Sans-Bold")

# ---------------------------------------------------------------- palette
INK = colors.HexColor("#1a1f24")
ACCENT = colors.HexColor("#0f5b66")      # deep teal
ACCENT_SOFT = colors.HexColor("#eaf3f4")
CODE_BG = colors.HexColor("#f4f6f7")
RULE = colors.HexColor("#c8d2d6")
ZEBRA = colors.HexColor("#f7f9fa")
HEAD_BG = colors.HexColor("#0f5b66")

SANITIZE = {"\u21d2": "=>", "\u21d4": "<=>"}

def clean(text: str) -> str:
    for a, b in SANITIZE.items():
        text = text.replace(a, b)
    return text

def xml_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

# ---------------------------------------------------------------- styles
def build_styles() -> dict[str, ParagraphStyle]:
    body = ParagraphStyle("Body", fontName="Book", fontSize=10.8, leading=16.2,
                          textColor=INK, alignment=TA_JUSTIFY, spaceAfter=8)
    return {
        "body": body,
        "bullet": ParagraphStyle("Bullet", parent=body, leftIndent=14, bulletIndent=4,
                                 spaceAfter=4.5, alignment=TA_JUSTIFY),
        "lead": ParagraphStyle("Lead", parent=body, fontSize=11.6, leading=17.4,
                               textColor=colors.HexColor("#33424a")),
        "chapter": ParagraphStyle("ChapterHeading", fontName="Book-Bold", fontSize=20,
                                  leading=24, textColor=ACCENT, spaceBefore=0,
                                  spaceAfter=4),
        "part": ParagraphStyle("PartHeading", fontName="Sans-Bold", fontSize=13,
                               leading=17, textColor=colors.white, alignment=TA_CENTER,
                               spaceBefore=0, spaceAfter=0),
        "section": ParagraphStyle("SectionHeading", fontName="Book-Bold", fontSize=14,
                                  leading=17.5, textColor=INK, spaceBefore=14,
                                  spaceAfter=5),
        "sub": ParagraphStyle("SubHeading", fontName="Book-BoldItalic", fontSize=11.4,
                              leading=15, textColor=colors.HexColor("#33424a"),
                              spaceBefore=10, spaceAfter=4),
        "cell": ParagraphStyle("Cell", fontName="Book", fontSize=8.6, leading=11.2,
                               textColor=INK),
        "cellhead": ParagraphStyle("CellHead", fontName="Book-Bold", fontSize=8.6,
                                   leading=11.2, textColor=colors.white),
        "code": ParagraphStyle("Code", fontName="Code", fontSize=8.4, leading=11,
                               textColor=INK),
        "quote": ParagraphStyle("Quote", fontName="Book-Italic", fontSize=10.5,
                                leading=15.2, textColor=colors.HexColor("#243238"),
                                alignment=TA_JUSTIFY),
        "quotetag": ParagraphStyle("QuoteTag", fontName="Book-Bold", fontSize=9.4,
                                   leading=12.2, textColor=ACCENT),
        "tochead": ParagraphStyle("TocHeading", fontName="Book-Bold", fontSize=20,
                                  leading=24, textColor=ACCENT, spaceBefore=0,
                                  spaceAfter=4),
        "toc": [],
    }

# ---------------------------------------------------------------- inline markup
def _code_font(inner: str) -> str:
    return ('<font face="Code" size="8.6" color="#0f3d44">'
            + xml_escape(inner) + "</font>")

def inline_markup(text: str) -> str:
    """Escape, then apply **bold** (possibly wrapping `code`), *italic*, `code`."""
    text = clean(text)
    out: list[str] = []
    tokens = re.split(r"(\*\*[^*]+?\*\*|`[^`]+`)", text)
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**") and len(tok) > 4:
            inner = tok[2:-2]
            pieces = re.split(r"(`[^`]+`)", inner)
            rendered = []
            for p in pieces:
                if p.startswith("`") and p.endswith("`") and len(p) > 2:
                    rendered.append(_code_font(p[1:-1]))
                else:
                    rendered.append(xml_escape(p))
            out.append("<b>" + "".join(rendered) + "</b>")
        elif tok.startswith("`") and tok.endswith("`") and len(tok) > 2:
            out.append(_code_font(tok[1:-1]))
        else:
            esc = xml_escape(tok)
            esc = re.sub(r"(^|[\s(])\*([^*\n]+)\*(?=[\s).,;:!?]|$)",
                         r"\1<i>\2</i>", esc)
            out.append(esc)
    return "".join(out)

def inline(text: str, styles: dict) -> Paragraph:
    return Paragraph(inline_markup(text), styles["body"])

# ---------------------------------------------------------------- table builder
def col_widths(rows: list[list[Paragraph]], avail: float) -> list[float]:
    weights = []
    for c in range(len(rows[0])):
        longest = max(len(re.sub(r"<[^>]+>", "", cell.text)) for cell in
                      (row[c] for row in rows))
        weights.append(min(max(longest, 7), 44))
    total = sum(weights)
    return [avail * w / total for w in weights]

def make_table(grid: list[list[str]], styles: dict, doc_width: float) -> Table:
    header, *body_rows = grid
    rows = [[Paragraph(inline_markup(h), styles["cellhead"]) for h in header]]
    for r in body_rows:
        rows.append([Paragraph(inline_markup(c), styles["cell"]) for c in r])
    tbl = Table(rows, colWidths=col_widths(rows, doc_width), repeatRows=1,
                hAlign="LEFT")
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ZEBRA]),
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
    ]))
    return tbl

def make_callout(lines: list[str], styles: dict, doc_width: float) -> Table:
    inner = []
    tag_line = lines[0]
    tag = re.match(r"\*\*(.+?)\*\*\s*[—-]?\s*(.*)", tag_line)
    if tag:
        inner.append(Paragraph(xml_escape(clean(tag.group(1))), styles["quotetag"]))
        rest = tag.group(2).strip()
        if rest:
            inner.append(Paragraph(inline_markup(rest), styles["quote"]))
        lines = lines[1:]
    else:
        inner.append(Paragraph("Rule", styles["quotetag"]))
    for line in lines:
        inner.append(Paragraph(inline_markup(line), styles["quote"]))
    tbl = Table([[inner]], colWidths=[doc_width], hAlign="LEFT")
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), ACCENT_SOFT),
        ("LINEBEFORE", (0, 0), (0, -1), 2.6, ACCENT),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    return tbl

def make_code_block(lines: list[str], styles: dict, doc_width: float) -> Table:
    text = "\n".join(clean(l) for l in lines)
    pre = Preformatted(xml_escape(text), styles["code"])
    tbl = Table([[pre]], colWidths=[doc_width], hAlign="LEFT")
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), CODE_BG),
        ("BOX", (0, 0), (-1, -1), 0.5, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return tbl

# ---------------------------------------------------------------- markdown parser
def parse(md: str, styles: dict, doc_width: float):
    lines = md.split("\n")
    flow: list = []
    i = 0
    n = len(lines)
    para: list[str] = []
    bullets: list[str] = []
    table_rows: list[list[str]] = []
    quote: list[str] = []

    def flush_para():
        if para:
            text = " ".join(para)
            if text.strip():
                flow.append(inline(text, styles))
            para.clear()

    def flush_bullets():
        if bullets:
            items = []
            for b in bullets:
                p = Paragraph(inline_markup(b), styles["bullet"], bulletText="\u2022")
                items.append(p)
            flow.extend(items)
            flow.append(Spacer(1, 3))
            bullets.clear()

    def flush_table():
        if table_rows:
            flow.append(Spacer(1, 2))
            flow.append(make_table(table_rows, styles, doc_width))
            flow.append(Spacer(1, 8))
            table_rows.clear()

    def flush_quote():
        if quote:
            flow.append(Spacer(1, 4))
            flow.append(make_callout(quote, styles, doc_width))
            flow.append(Spacer(1, 9))
            quote.clear()

    def flush_all():
        flush_para(); flush_bullets(); flush_table(); flush_quote()

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if stripped.startswith("```"):
            flush_all()
            i += 1
            code = []
            while i < n and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1
            flow.append(Spacer(1, 3))
            flow.append(make_code_block(code, styles, doc_width))
            flow.append(Spacer(1, 8))
            continue

        if not stripped:
            flush_all()
            i += 1
            continue

        if stripped == "---":
            flush_all()
            flow.append(Spacer(1, 6))
            i += 1
            continue

        if stripped.startswith("# ") and not stripped.startswith("## "):
            flush_all()
            text = stripped[2:].strip()
            flow.append(PageBreak())
            if text.lower().startswith("part "):
                # Full-page part divider with a banner band.
                roman, _, rest = text.partition(" ")
                rest = rest.lstrip("—- ").strip()
                flow.append(Spacer(1, 82 * mm))
                if rest:
                    flow.append(Paragraph(xml_escape(clean(roman.upper())),
                                          ParagraphStyle("PartRoman",
                                                         fontName="Sans-Bold",
                                                         fontSize=11, leading=14,
                                                         textColor=ACCENT,
                                                         alignment=TA_CENTER,
                                                         spaceAfter=12)))
                banner = Table([[Paragraph(xml_escape(clean(rest or roman)),
                                           styles["part"])]],
                               colWidths=[doc_width], hAlign="CENTER")
                banner.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), ACCENT),
                    ("TOPPADDING", (0, 0), (-1, -1), 16),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 16),
                    ("LEFTPADDING", (0, 0), (-1, -1), 12),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ]))
                flow.append(banner)
                flow.append(Spacer(1, 10 * mm))
            else:
                flow.append(Paragraph(xml_escape(clean(text)), styles["chapter"]))
                flow.append(HRFlowable(width="100%", thickness=1.1, color=ACCENT,
                                       spaceBefore=2, spaceAfter=14))
            i += 1
            continue

        if stripped.startswith("## "):
            flush_all()
            text = stripped[3:].strip()
            flow.append(Paragraph(inline_markup(text), styles["section"]))
            i += 1
            continue

        if stripped.startswith("### "):
            flush_all()
            text = stripped[4:].strip()
            flow.append(Paragraph(inline_markup(text), styles["sub"]))
            i += 1
            continue

        if stripped.startswith(">"):
            flush_para(); flush_bullets(); flush_table()
            quote.append(stripped.lstrip("> ").rstrip())
            i += 1
            continue

        if stripped.startswith("|"):
            flush_para(); flush_bullets(); flush_quote()
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
                table_rows.append(cells)
            i += 1
            continue

        if re.match(r"^[-*] ", stripped):
            flush_para()
            bullets.append(stripped[2:].strip())
            i += 1
            continue

        if re.match(r"^\d+\. ", stripped):
            flush_para()
            bullets.append(stripped.split(". ", 1)[1].strip())
            i += 1
            continue

        flush_bullets(); flush_table(); flush_quote()
        para.append(stripped)
        i += 1

    flush_all()
    return flow

# ---------------------------------------------------------------- document
class BookDoc(BaseDocTemplate):
    def __init__(self, filename, **kw):
        super().__init__(filename, **kw)
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height,
                      id="body")
        self.addPageTemplates([
            PageTemplate(id="cover", frames=[frame], onPage=draw_cover_page),
            PageTemplate(id="body", frames=[frame], onPage=draw_body_page),
        ])
        self._chapter = ""

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph):
            style = flowable.style.name
            if style == "ChapterHeading":
                text = re.sub(r"<[^>]+>", "", flowable.getPlainText())
                key = f"ch{abs(hash(text)) % 10**8}"
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(text, key, level=0, closed=False)
                self.notify("TOCEntry", (0, text, self.page))
                self._chapter = text
            elif style == "SectionHeading":
                text = re.sub(r"<[^>]+>", "", flowable.getPlainText())
                key = f"se{abs(hash(text)) % 10**8}"
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(text, key, level=1, closed=True)
                self.notify("TOCEntry", (1, text, self.page))

TITLE = "The Box That Watches Back"
SUBTITLE = "A systems programmer's handbook to a granular neuro-symbolic honeypot"

def draw_cover_page(canv, doc):
    canv.saveState()
    w, h = A4
    canv.setFillColor(ACCENT)
    canv.rect(0, h - 14 * mm, w, 14 * mm, stroke=0, fill=1)
    canv.setFillColor(INK)
    canv.setFont("Sans-Bold", 27)
    canv.drawCentredString(w / 2, h - 78 * mm, TITLE)
    canv.setFillColor(colors.HexColor("#33424a"))
    canv.setFont("Book-Italic", 13.5)
    canv.drawCentredString(w / 2, h - 92 * mm, SUBTITLE)
    canv.setStrokeColor(RULE)
    canv.setLineWidth(0.8)
    canv.line(60 * mm, h - 104 * mm, w - 60 * mm, h - 104 * mm)
    canv.setFont("Book", 10.5)
    canv.setFillColor(INK)
    canv.drawCentredString(w / 2, h - 118 * mm,
                           "Project #2 — Granular Neuro-Symbolic Reasoning")
    canv.drawCentredString(w / 2, h - 126 * mm, "for Adaptive Honeypots")
    canv.drawCentredString(w / 2, h - 140 * mm, "Prepared for the project owner")
    canv.drawCentredString(w / 2, h - 148 * mm, "October 2026")
    canv.setFont("Book-Italic", 9.5)
    canv.setFillColor(colors.HexColor("#5a6a72"))
    for k, line in enumerate([
        "What the machine-learning half of this project actually is · the granular (rough-set) reasoning core",
        "the information-gain planner · the fabricated host · and the measured evidence:",
        "what the four live red-team rounds found, what was withdrawn, and what remains open.",
    ]):
        canv.drawCentredString(w / 2, h - (170 + 7 * k) * mm, line)
    canv.setFillColor(ACCENT)
    canv.rect(0, 0, w, 8 * mm, stroke=0, fill=1)
    canv.restoreState()

def draw_body_page(canv, doc):
    canv.saveState()
    w, _ = A4
    canv.setFont("Sans", 7.6)
    canv.setFillColor(colors.HexColor("#6a7a82"))
    canv.drawString(doc.leftMargin, A4[1] - 12 * mm, "THE BOX THAT WATCHES BACK")
    canv.drawRightString(w - doc.rightMargin, A4[1] - 12 * mm,
                         "GRANULAR NEURO-SYMBOLIC HONEYPOT")
    canv.setStrokeColor(RULE)
    canv.setLineWidth(0.5)
    canv.line(doc.leftMargin, A4[1] - 14 * mm, w - doc.rightMargin, A4[1] - 14 * mm)
    canv.setFont("Book", 9)
    canv.setFillColor(colors.HexColor("#4a5a62"))
    canv.drawCentredString(w / 2, 10 * mm, str(canv.getPageNumber() - 1))
    canv.restoreState()

def build_cover(styles: dict):
    # The cover page itself is painted entirely by draw_cover_page(); here we only
    # switch the document to the body template for every page that follows.
    from reportlab.platypus import NextPageTemplate
    return [NextPageTemplate("body"), Spacer(1, 1), PageBreak()]

def build_toc(styles: dict):
    toc = TableOfContents()
    toc.levelStyles = [
        ParagraphStyle("TOC0", fontName="Book-Bold", fontSize=11.5, leading=17,
                       textColor=INK, leftIndent=6),
        ParagraphStyle("TOC1", fontName="Book", fontSize=9.8, leading=14,
                       textColor=colors.HexColor("#33424a"), leftIndent=22),
    ]
    toc.dotsMinLevel = 0
    # The cover's trailing PageBreak already leaves us on a fresh page; every
    # ChapterHeading in the body supplies its own PageBreak, so neither end of
    # the TOC needs one.
    return [Paragraph("Contents", styles["tochead"]),
            HRFlowable(width="100%", thickness=1.1, color=ACCENT,
                       spaceBefore=2, spaceAfter=14),
            toc]

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path.home() / "Desktop" / "GNSR_Honeypot_Handbook.pdf"))
    args = ap.parse_args()
    register_fonts()
    styles = build_styles()

    parts = sorted(PARTS_DIR.glob("part*.md"))
    if not parts:
        raise SystemExit(f"no handbook parts found in {PARTS_DIR}")
    md = "\n\n".join(p.read_text(encoding="utf-8") for p in parts)
    story = build_cover(styles) + build_toc(styles)
    story += parse(md, styles, A4[0] - 2 * 22 * mm)

    doc = BookDoc(args.out, pagesize=A4,
                  leftMargin=22 * mm, rightMargin=22 * mm,
                  topMargin=20 * mm, bottomMargin=18 * mm,
                  title=TITLE, author="Project #2",
                  subject=SUBTITLE)
    doc.multiBuild(story)
    print(f"wrote {args.out} ({Path(args.out).stat().st_size/1024:.0f} KB)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
