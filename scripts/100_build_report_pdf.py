#!/usr/bin/env python
"""Task 4.26 — render the final report to HTML and PDF.

The Markdown source keeps the provenance markers (``<!--m:path-->``) that
``scripts/92_report_number_audit.py`` validates. They are stripped here, so the PDF
carries clean prose while the source stays auditable.

Rendering constraints, discovered the hard way on this machine:

* ``msedge --print-to-pdf`` is blocked by policy and produces no file, even for a
  trivial page. ``--screenshot`` worked once and then stopped.
* WeasyPrint needs GTK/Pango, which is not installed (``libgobject-2.0-0`` missing).
* xhtml2pdf is pure Python and works, but only accepts raster images, so the SVG
  figures are converted with svglib + rlPyCairo at 200 dpi.

Arrowheads in the architecture figure are drawn as explicit polygons because svglib
silently drops ``<marker>`` definitions, which turns a directed diagram into an
undirected one.

Output: reports/final_report.html, reports/final_report.pdf, reports/figures/*.png
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import markdown
from xhtml2pdf import pisa

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
FIGS = REPORTS / "figures"
SRC = REPORTS / "final_report.md"
HTML = REPORTS / "final_report.html"
PDF = REPORTS / "final_report.pdf"

FIG_RE = re.compile(r"!\[(?P<cap>[^\]]*)\]\((?P<src>[^)]+\.svg)\)")

CSS = """
@page { size: a4 portrait; margin: 1.25cm 1.3cm 1.15cm 1.3cm; }
body { font-family: "Times New Roman"; font-size: 9.25pt; line-height: 1.27;
       color: #1a1a1a; text-align: justify; }
h1 { font-size: 13.6pt; text-align: center; margin: 0 0 2pt 0; line-height: 1.15; }
h2 { font-size: 10.4pt; margin: 7pt 0 2pt 0; }
h3 { font-size: 9.4pt; margin: 5pt 0 1.5pt 0; font-style: italic; }
p  { margin: 0 0 3pt 0; }
hr { display: none; }
ul, ol { margin: 0 0 3pt 0; }
li { margin: 0 0 0.5pt 0; }
table { width: 100%; margin: 0 0 4pt 0; font-size: 7.9pt; }
th { text-align: left; font-size: 7.9pt; }
td, th { padding: 1.2pt 2.2pt; }
pre { font-family: "Courier New"; font-size: 7.2pt; line-height: 1.18;
      background: #f7f7f7; padding: 3pt; margin: 0 0 4pt 0; }
code { font-family: "Courier New"; font-size: 7.9pt; }
figure { margin: 4pt 0 5pt 0; text-align: center; }
figcaption { font-size: 7.8pt; line-height: 1.22; text-align: justify; color: #333; }
blockquote { margin: 0 0 4pt 0; padding: 2pt 6pt; background: #fafafa; font-style: italic; }
blockquote p { margin: 0; }
"""


def rasterise(svg: Path, png: Path, dpi: int = 200) -> None:
    """SVG -> PNG through svglib. No browser, no GTK."""
    from reportlab.graphics import renderPM
    from svglib.svglib import svg2rlg

    drawing = svg2rlg(str(svg))
    if drawing is None:
        raise SystemExit(f"svglib could not parse {svg.name}")
    renderPM.drawToFile(drawing, str(png), fmt="PNG", dpi=dpi)
    print(f"  {svg.name} -> {png.name} ({png.stat().st_size // 1024} KB)")


def inline_figures(md: str) -> str:
    def repl(m: re.Match) -> str:
        cap = m.group("cap")
        svg = FIGS / Path(m.group("src")).name
        if not svg.exists():
            raise SystemExit(f"missing figure: {svg}")
        png = svg.with_suffix(".png")
        rasterise(svg, png)
        # absolute path: xhtml2pdf does not resolve img src against `path=` reliably
        return (f'<figure><img src="{png.as_posix()}" width="100%"/>'
                f"<figcaption>{markdown.markdown(cap)}</figcaption></figure>")

    return FIG_RE.sub(repl, md)


def main() -> int:
    raw = SRC.read_text(encoding="utf-8")
    clean = re.sub(r"<!--.*?-->", "", raw, flags=re.S)
    clean = re.sub(r"[ \t]+\n", "\n", clean)

    print("rasterising figures:")
    clean = inline_figures(clean)

    body = markdown.markdown(clean, extensions=["tables", "fenced_code", "sane_lists"])
    html = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        "<title>Granular Neuro-Symbolic Reasoning for an Adaptive SSH Honeypot</title>"
        f"<style>{CSS}</style></head><body>{body}</body></html>"
    )
    HTML.write_text(html, encoding="utf-8")
    print(f"wrote {HTML.relative_to(ROOT)} ({len(html)//1024} KB)")

    with PDF.open("wb") as fh:
        status = pisa.CreatePDF(html, dest=fh, path=str(REPORTS), encoding="utf-8")
    if status.err:
        print(f"xhtml2pdf reported {status.err} error(s)", file=sys.stderr)
        return 1

    data = PDF.read_bytes()
    pages = len(re.findall(rb"/Type\s*/Page[^s]", data))
    print(f"wrote {PDF.relative_to(ROOT)} ({len(data)//1024} KB, {pages} pages)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
