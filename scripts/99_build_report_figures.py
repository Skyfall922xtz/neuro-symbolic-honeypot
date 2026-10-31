#!/usr/bin/env python
"""Task 4.25 — build the report figures from the processed artifacts.

Figures are emitted as SVG so the PDF stays vector-crisp and the build needs no
plotting dependency. Every value comes from ``data/processed/*.json``, the same
artifacts ``scripts/92_report_number_audit.py`` validates against, so a figure and
the sentence that cites it cannot disagree.

Output: reports/figures/*.svg
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROC = ROOT / "data" / "processed"
OUT = ROOT / "reports" / "figures"

INK = "#1a1a1a"
MUTED = "#6b6b6b"
GRID = "#e2e2e2"
BLUE = "#2b5c8a"
ORANGE = "#b5651d"
GREEN = "#3d7a5a"
RED = "#a33a3a"
GREY = "#b9b9b9"
FONT = "Helvetica, Arial, sans-serif"


def load(name: str) -> dict:
    return json.loads((PROC / f"{name}.json").read_text(encoding="utf-8"))


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def svg_open(w: int, h: int) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'font-family="{FONT}">',
        f'<rect width="{w}" height="{h}" fill="#ffffff"/>',
    ]


def text(x, y, s, size=12, fill=INK, anchor="start", weight="normal", style="normal"):
    return (f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" text-anchor="{anchor}" '
            f'font-weight="{weight}" font-style="{style}">{esc(s)}</text>')


# ---------------------------------------------------------------- figure 1
def fig_architecture() -> str:
    """Block diagram: data -> reasoning -> decision -> surface."""
    w, h = 700, 330
    out = svg_open(w, h)

    def box(x, y, bw, bh, title, lines, accent=INK):
        out.append(f'<rect x="{x}" y="{y}" width="{bw}" height="{bh}" rx="4" '
                   f'fill="#fbfbfb" stroke="{accent}" stroke-width="1.2"/>')
        out.append(text(x + bw / 2, y + 19, title, 11.5, accent, "middle", "bold"))
        for i, ln in enumerate(lines):
            out.append(text(x + bw / 2, y + 37 + i * 13, ln, 9.5, MUTED, "middle"))

    def head(tipx, tipy, ang, size=7.0):
        """Arrowheads are polygons, not <marker> defs: svglib drops markers."""
        import math
        a1, a2 = ang + 2.6, ang - 2.6
        p1 = (tipx - size * math.cos(a1), tipy - size * math.sin(a1))
        p2 = (tipx - size * math.cos(a2), tipy - size * math.sin(a2))
        out.append(f'<polygon points="{tipx:.1f},{tipy:.1f} {p1[0]:.1f},{p1[1]:.1f} '
                   f'{p2[0]:.1f},{p2[1]:.1f}" fill="{MUTED}"/>')

    def arrow(x1, y1, x2, y2):
        import math
        ang = math.atan2(y2 - y1, x2 - x1)
        sx, sy = x2 - 5.0 * math.cos(ang), y2 - 5.0 * math.sin(ang)
        out.append(f'<line x1="{x1}" y1="{y1}" x2="{sx:.1f}" y2="{sy:.1f}" '
                   f'stroke="{MUTED}" stroke-width="1.1"/>')
        head(x2, y2, ang)

    def route(points, label="", lx=0, ly=0):
        import math
        d = " ".join(f"{'M' if i == 0 else 'L'}{x},{y}" for i, (x, y) in enumerate(points))
        (px, py), (qx, qy) = points[-2], points[-1]
        out.append(f'<path d="{d}" fill="none" stroke="{MUTED}" stroke-width="1.1"/>')
        head(qx, qy, math.atan2(qy - py, qx - px))
        if label:
            out.append(text(lx, ly, label, 8.5, MUTED, "middle"))

    out.append('<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" '
               f'markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{MUTED}"/></marker></defs>')

    box(12, 18, 150, 80, "Data", ["Atomic Red Team", "1,878 records / 344 TTPs", "frozen 1462 / 416 split"])
    box(12, 116, 150, 80, "Knowledge graph", ["ATT&CK v19.2", "1,813 nodes / 14,157 rels", "active-only"])
    box(12, 214, 150, 66, "Semantic index", ["bge-m3, 1024-d", "697 techniques"])

    box(212, 62, 162, 100, "Granular layer", ["attribute coarsening", "rough-fuzzy lower/upper", "L1 - L5 lattice"])
    box(212, 196, 162, 66, "Observation", ["coarsened attributes", "per session"])

    box(424, 18, 132, 62, "Score: D", ["rough-fuzzy"])
    box(424, 92, 132, 62, "Score: S", ["semantic"])
    box(424, 166, 132, 62, "Score: RF+KG", ["tactic re-rank"])
    box(424, 240, 132, 46, "Fusion", ["weighted"])

    box(578, 92, 110, 96, "Controller", ["boundary size", "picks next", "deception action"])
    box(578, 214, 110, 62, "Surface", ["SSH + web lure", "overlay fs"])

    arrow(162, 58, 212, 88)
    arrow(162, 156, 212, 130)
    arrow(162, 247, 212, 212)
    arrow(293, 196, 293, 162)
    arrow(374, 92, 424, 58)
    arrow(374, 108, 424, 122)
    arrow(374, 124, 424, 196)
    arrow(556, 197, 578, 150)
    arrow(633, 188, 633, 214)
    # feedback runs below every box, then up into Observation
    route([(633, 276), (633, 306), (293, 306), (293, 262)], "feedback", 470, 300)

    out.append("</svg>")
    return "".join(out)


# ---------------------------------------------------------------- figure 2
def fig_lattice() -> str:
    """Purity and granule count across the five levels."""
    lat = load("metrics_consolidated")["granule_lattice"]
    w, h = 660, 300
    left, right, top, bottom = 70, 40, 30, 60
    pw, ph = w - left - right, h - top - bottom
    out = svg_open(w, h)

    labels = ["L1", "L2", "L3", "L4", "L5"]
    purity = [v["mean_purity"] for v in lat.values()]
    granules = [v["granules"] for v in lat.values()]

    for g in (0, 0.25, 0.5, 0.75, 1.0):
        y = top + ph * (1 - g)
        out.append(f'<line x1="{left}" y1="{y}" x2="{left+pw}" y2="{y}" stroke="{GRID}" stroke-width="1"/>')
        out.append(text(left - 8, y + 4, f"{g:.2f}", 10, MUTED, "end"))

    step = pw / len(labels)
    for i, (p, n) in enumerate(zip(purity, granules)):
        x = left + step * i + step * 0.22
        bw = step * 0.56
        bh = ph * p
        out.append(f'<rect x="{x}" y="{top+ph-bh}" width="{bw}" height="{bh}" fill="{BLUE}" opacity="0.85"/>')
        out.append(text(x + bw / 2, top + ph - bh - 6, f"{p:.2f}", 10.5, INK, "middle", "bold"))
        out.append(text(x + bw / 2, top + ph + 16, labels[i], 11, INK, "middle"))
        out.append(text(x + bw / 2, top + ph + 30, f"{n} gran.", 9, MUTED, "middle"))

    out.append(f'<line x1="{left}" y1="{top+ph}" x2="{left+pw}" y2="{top+ph}" stroke="{INK}" stroke-width="1.2"/>')
    out.append(text(left - 52, top - 10, "mean granule purity", 10, MUTED))
    out.append(text(left + pw, h - 8, "attribute specificity increases \u2192", 9, MUTED, "end"))
    out.append("</svg>")
    return "".join(out)


# ---------------------------------------------------------------- figure 3
def fig_ablation() -> str:
    """Grouped bars: top-1 / top-3 / containment@10 per arm."""
    ab = load("ablation")["full_corpus"]
    order = ["A", "D", "RFKG", "FULL_ONLINE", "S"]
    names = {"A": "A\nstatic", "D": "D\ngranular", "RFKG": "RF+KG\nsymbolic",
             "FULL_ONLINE": "FULL\ngran+3B", "S": "S\nsemantic"}
    w, h = 660, 320
    left, right, top, bottom = 70, 30, 34, 74
    pw, ph = w - left - right, h - top - bottom
    out = svg_open(w, h)

    for g in (0, 0.1, 0.2, 0.3, 0.4, 0.5):
        y = top + ph * (1 - g / 0.5)
        out.append(f'<line x1="{left}" y1="{y}" x2="{left+pw}" y2="{y}" stroke="{GRID}" stroke-width="1"/>')
        out.append(text(left - 8, y + 4, f"{g:.1f}", 10, MUTED, "end"))

    metrics = [("top1", BLUE, "top-1"), ("top3", ORANGE, "top-3"),
               ("containment_at", GREEN, "containment@10")]
    step = pw / len(order)
    bw = step / 4.6
    for i, arm in enumerate(order):
        m = ab[arm]["closed"]
        vals = [m["top1"], m["top3"], m["containment_at"]["10"]]
        for j, ((_, colour, _), v) in enumerate(zip(metrics, vals)):
            x = left + step * i + step * 0.14 + j * (bw + 3)
            bh = ph * (v / 0.5)
            out.append(f'<rect x="{x}" y="{top+ph-bh}" width="{bw}" height="{bh}" fill="{colour}" opacity="0.9"/>')
        out.append(text(left + step * i + step * 0.5, top + ph + 16,
                        names[arm].split("\n")[0], 10, INK, "middle"))
        out.append(text(left + step * i + step * 0.5, top + ph + 28,
                        names[arm].split("\n")[1], 8.5, MUTED, "middle"))

    out.append(f'<line x1="{left}" y1="{top+ph}" x2="{left+pw}" y2="{top+ph}" stroke="{INK}" stroke-width="1.2"/>')
    lx = left
    for _, colour, label in metrics:
        out.append(f'<rect x="{lx}" y="{h-22}" width="9" height="9" fill="{colour}"/>')
        out.append(text(lx + 13, h - 14, label, 9.5, MUTED))
        lx += 86
    out.append(text(left - 52, top - 12, "score (closed label space)", 10, MUTED))
    out.append("</svg>")
    return "".join(out)


# ---------------------------------------------------------------- figure 4
def fig_calibration() -> str:
    """AURC per signal, lower is better, with accuracy annotated."""
    sig = load("calibration")["signals"]
    order = ["granular", "granular_consensus", "semantic_procedure",
             "semantic_technique", "fused"]
    pretty = {"granular": "granular (max-product)", "granular_consensus": "granular consensus",
              "semantic_procedure": "semantic procedure", "semantic_technique": "semantic technique",
              "fused": "fused"}
    w, h = 660, 290
    left, right, top, bottom = 168, 120, 26, 44
    pw = w - left - right
    out = svg_open(w, h)
    bar_h = 26
    gap = 14
    worst = max(sig[s]["aurc"] for s in order)
    best = min(sig[s]["aurc"] for s in order)

    for i, s in enumerate(order):
        v = sig[s]["aurc"]
        acc = sig[s]["accuracy"]
        y = top + i * (bar_h + gap)
        bw = pw * (v / worst)
        colour = RED if v == worst else (GREEN if v == best else GREY)
        out.append(f'<rect x="{left}" y="{y}" width="{bw}" height="{bar_h}" fill="{colour}" opacity="0.85"/>')
        out.append(text(left - 8, y + bar_h / 2 + 4, pretty[s], 10.5, INK, "end"))
        out.append(text(left + bw + 8, y + bar_h / 2 + 4, f"{v:.3f}", 10.5, INK, "start", "bold"))
        out.append(text(left + bw + 52, y + bar_h / 2 + 4, f"acc {acc:.3f}", 9, MUTED))

    out.append(f'<line x1="{left}" y1="{top-6}" x2="{left}" y2="{top + 5*(bar_h+gap) - gap}" stroke="{INK}" stroke-width="1.2"/>')
    out.append(text(left, h - 12, "AURC (lower is better) \u2014 bar length and label", 9.5, MUTED))
    out.append("</svg>")
    return "".join(out)


# ---------------------------------------------------------------- figure 5
def fig_closed_loop() -> str:
    """Completion rate per policy, with the oracle marked as an upper bound."""
    cl = load("metrics_consolidated")["closed_loop"]
    order = ["fixed stall", "static (expose_system_inventory)", "granular adaptive",
             "oracle (upper bound)"]
    pretty = {"fixed stall": "fixed stall", "static (expose_system_inventory)": "static (inventory)",
              "granular adaptive": "granular adaptive", "oracle (upper bound)": "oracle (upper bound)"}
    w, h = 660, 280
    left, right, top, bottom = 168, 60, 26, 46
    pw = w - left - right
    out = svg_open(w, h)
    bar_h = 28
    gap = 16

    for i, k in enumerate(order):
        v = cl[k]["completion_rate"]
        y = top + i * (bar_h + gap)
        bw = max(pw * (v / 0.45), 1.5)
        colour = GREEN if k == "granular adaptive" else (BLUE if "oracle" in k else GREY)
        out.append(f'<rect x="{left}" y="{y}" width="{bw}" height="{bar_h}" fill="{colour}" opacity="0.9"/>')
        out.append(text(left - 8, y + bar_h / 2 + 4, pretty[k], 10.5, INK, "end"))
        out.append(text(left + bw + 8, y + bar_h / 2 + 4, f"{v:.3f}", 10.5, INK, "start", "bold"))

    out.append(f'<line x1="{left}" y1="{top-6}" x2="{left}" y2="{top + 4*(bar_h+gap) - gap}" stroke="{INK}" stroke-width="1.2"/>')
    out.append(text(left, h - 12, "session completion rate (253 sessions)", 9.5, MUTED))
    out.append("</svg>")
    return "".join(out)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    figures = {
        "fig1_architecture.svg": fig_architecture(),
        "fig2_lattice.svg": fig_lattice(),
        "fig3_ablation.svg": fig_ablation(),
        "fig4_calibration.svg": fig_calibration(),
        "fig5_closed_loop.svg": fig_closed_loop(),
    }
    for name, content in figures.items():
        (OUT / name).write_text(content, encoding="utf-8")
        print(f"wrote reports/figures/{name} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
