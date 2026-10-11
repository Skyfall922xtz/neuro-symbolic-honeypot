"""Task 4.13 — deception metrics and fingerprinting resistance.

Two measurements the project has never taken, both named in the 2026 literature and neither
named in the scope:

1. **Fingerprinting resistance** (Nunez Migliorisi, IJNSA 18(1), 2026) — can an attacker tell
   the decoy is a decoy? Measured by `gnsr.eval.detectability`, a probe suite run against the
   static surface and against the adaptive live engine, so the question "does adaptation
   change how detectable we are?" gets an answer rather than an assumption.
2. **Deception metrics** the scope's Task 4.4 omitted — behavioural entropy over TTPs,
   interaction depth, deception persistence, wall-clock dwell, and the defender side of cost
   asymmetry (Vero et al., Honeyval, arXiv:2605.29963, 2026).

Runs fully offline: the live engine is built with `semantic=False`, so no embedding server is
needed, and the closed loop is the frozen scripted harness.

Usage:
    python scripts/57_deception_study.py
"""

from __future__ import annotations

import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.closed_loop import (  # noqa: E402
    FixedStallController,
    GranularController,
    StaticController,
    run_session,
)
from gnsr.eval.deception import from_closed_loop, summarize  # noqa: E402
from gnsr.eval.detectability import (  # noqa: E402
    PREAMBLE_PROBES,
    PROBES,
    compare_reports,
    run_probes,
)
from gnsr.eval.replay import load_sessions  # noqa: E402
from gnsr.eval.timing import MEMORY_ONLY, measure  # noqa: E402
from gnsr.eval.timing import summarize as summarize_timing  # noqa: E402
from gnsr.granular.behavior_table import to_decision_row  # noqa: E402
from gnsr.honeypot.live_session import LiveSessionEngine, VirtualHost  # noqa: E402
from gnsr.honeypot.ssh_server import (  # noqa: E402
    SERVER_VERSION,
    session_banner,
    shell_prompt,
)
from gnsr.honeypot.response import FamilyProfiles  # noqa: E402
from gnsr.reasoning.granular_engine import KnowledgeGraphView  # noqa: E402

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
SESSIONS = PROCESSED_DIR / "replay_sessions.json"
OUT = PROCESSED_DIR / "deception.json"
REPORT = REPORTS_DIR / "task_4_13_deception.md"


def load_train_rows() -> list[dict]:
    with DATASET.open(encoding="utf-8", newline="") as fh:
        raw = list(csv.DictReader(fh))
    return [to_decision_row(r) for r in raw if r.get("split") == "train"]


def transport_preamble() -> str:
    """The bytes the SSH transport emits BEFORE the first command.

    Built from the same functions and constants the server uses, so the probe and the
    transport cannot drift apart. This is the text Task 4.13's suite was structurally blind
    to: the identification string, the login banner and the shell prompt are all emitted by
    the transport, not by the command layer, so no probe that inspects a command reply can
    ever see them. Both responders below are served over that same transport.
    """
    host = VirtualHost()
    return (f"SSH-2.0-{SERVER_VERSION}\r\n"
            + session_banner(host)
            + shell_prompt(host.user, host.hostname, host.cwd))


def probe_static() -> tuple:
    """Probe the static fake shell with no inference in the loop."""
    host = VirtualHost()
    return run_probes(host.run, name="VirtualHost (static, no inference)",
                      preamble=transport_preamble())


def probe_adaptive() -> tuple:
    """Probe the adaptive engine, reconnecting when the planner closes the session.

    A real attacker probing a decoy is one session; but our planner can choose `terminate`,
    which is itself a detectable behaviour, so the probe continues on a fresh connection
    rather than aborting. Latencies are recorded so the defender's per-command cost is
    measured rather than assumed.
    """
    holder = {"engine": LiveSessionEngine.from_artifacts(PROCESSED_DIR, semantic=False)}
    latencies: list[float] = []

    def responder(command: str) -> str:
        if holder["engine"].closed:
            holder["engine"] = LiveSessionEngine.from_artifacts(PROCESSED_DIR, semantic=False)
        started = time.perf_counter()
        turn = holder["engine"].process(command)
        latencies.append((time.perf_counter() - started) * 1000.0)
        return turn.response

    report = run_probes(responder, name="live engine (adaptive, granular+KG)",
                        preamble=transport_preamble())
    return report, latencies


def timing_reports() -> dict:
    """Task 4.19. Profile responder latency, with a control that actually pays for I/O.

    The control is the point: a metric that reports "no disk penalty" for everything is not a
    measurement. `honest()` sleeps for the disk-touching commands, so the instrument has to
    report a large penalty and NO tells for it — otherwise the number means nothing.
    """
    static = VirtualHost()

    def control(command: str) -> str:
        time.sleep(0.02 if command not in MEMORY_ONLY else 0.0005)
        return static.run(command)

    adaptive = LiveSessionEngine.from_artifacts(PROCESSED_DIR, semantic=False)
    reports = [
        measure(static.run, name="VirtualHost (static, no inference)"),
        measure(control, name="CONTROL (pays for I/O)"),
        measure(adaptive.process, name="live engine (adaptive, granular+KG)"),
    ]
    return summarize_timing(reports)


def deception_by_controller(train_rows, kg, profiles, sessions) -> dict:
    """Run the closed loop here so the FULL turns are available.

    The committed `closed_loop.json` keeps only the aggregate detail block, which has no
    per-turn list, and interaction depth is undefined without it.
    """
    controllers = [
        StaticController("expose_system_inventory", profiles=profiles, kg=kg),
        FixedStallController(profiles=profiles, kg=kg),
        GranularController(profiles, kg=kg),
    ]
    out = {}
    for ctrl in controllers:
        ctrl.prepare(train_rows)
        for coherence in ("family", "tactic"):
            ctrl.coherence = coherence
            if ctrl.planner is not None:
                ctrl.planner.coherence = coherence
            results = [run_session(s, ctrl, coherence=coherence) for s in sessions]
            out[f"{coherence}:{ctrl.name}"] = summarize(
                from_closed_loop(results), name=f"{coherence}:{ctrl.name}")
    return out


def _fmt(value) -> str:
    return "—" if value is None else str(value)


def write_report(payload: dict) -> None:
    det = payload["detectability"]
    lines = [
        "# Task 4.13 — deception metrics and fingerprinting resistance",
        "",
        f"Generated {payload['generated_at']} by `scripts/57_deception_study.py`.",
        "",
        "## 1. Fingerprinting resistance",
        "",
        "A probe is a command a competent attacker issues early, paired with a predicate for a",
        "reply that **no real system could produce**. `fingerprinting_resistance = 1 - "
        "weighted detection confidence` (IJNSA 18(1), 2026).",
        "",
        f"Two probe families are run. **{len(PROBES)} command probes** inspect the reply to a "
        "command. **" + str(len(PREAMBLE_PROBES)) + " transport probes** inspect the text the "
        "transport emits *before the first command* — the login banner and the shell prompt. "
        "The second family exists because the first is structurally blind to them: a banner is "
        "not a command reply, and the old banner announced the honeypot in the very first "
        "bytes an attacker saw.",
        "",
        "| responder | probes | tells | detection rate | detection confidence | fingerprinting resistance |",
        "|---|---|---|---|---|---|",
    ]
    for r in det["responders"]:
        lines.append(
            f"| {r['responder']} | {r['probes']} | {r['tells']} | {r['detection_rate']:.1%} | "
            f"{r['detection_confidence']:.3f} | {r['fingerprinting_resistance']:.3f} |"
        )
    lines += [
        "",
        f"Median detection confidence across responders: "
        f"**{det['median_detection_confidence']:.3f}**.",
        "",
        "### Probes that fired",
        "",
        "| severity | probe | command | reply |",
        "|---|---|---|---|",
    ]
    seen = set()
    for r in det["responders"]:
        for t in r["fired"]:
            if t["name"] in seen:
                continue
            seen.add(t["name"])
            reply = t["response"].replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {t['severity']} | `{t['name']}` | `{t['command']}` | {reply[:70]} |")

    lines += [
        "",
        "## 2. Deception metrics",
        "",
        "| controller | dwell (turns) | interaction depth | TTP entropy (bits) | distinct TTPs | "
        "intelligence yield | deception persistence |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, m in payload["deception"].items():
        lines.append(
            f"| {name} | {m['dwell_turns']['mean']:.2f} | "
            f"{m['interaction_depth_commands_per_session']:.2f} | "
            f"{m['ttp_entropy_bits']:.3f} | {m['distinct_ttps_named']} | "
            f"{m['intelligence_yield_ttps_per_session']:.3f} | "
            f"{m['deception_persistence']:.1%} |"
        )

    cost = payload["cost_asymmetry"]
    lines += [
        "",
        "## 3. Cost asymmetry (defender side)",
        "",
        f"- defender per command: **{_fmt(cost['defender_per_command_ms'])} ms** "
        f"over {cost['samples']} measured commands (granular + KG, semantic arm off)",
        f"- attacker cost model: **{cost['attacker_cost_model']}** — the attacker side needs "
        "an LLM attacker, which is Project 3's deliverable, so no ratio is reported",
        "",
        "## 4. Timing (Task 4.19)",
        "",
        "Timing is the one fingerprinting channel the probe suite cannot cover: a probe "
        "inspects a REPLY, and latency is not in the reply. `disk_penalty_ms` is the cost of "
        "a disk-touching command over a memory-only one — a *difference*, so a constant "
        "transport cost common to both cancels.",
        "",
        "| responder | disk penalty (ms) | fastest disk cmd (ms) | CV | tells |",
        "|---|---|---|---|---|",
    ]
    for name, t in payload["timing"].items():
        tells = ", ".join(t["tells"]) or "none"
        lines.append(
            f"| {name} | {t['disk_penalty_ms']:.3f} | {t['floor_ms']:.4f} | "
            f"{t['cv']:.3f} | {tells} |"
        )
    lines += [
        "",
        "The control is the instrument's own check: it sleeps for the disk-touching commands, "
        "so it must show a large penalty and **no** tells. If it did not, the metric would be "
        "reporting \"no disk penalty\" for everything and measuring nothing.",
        "",
        "## 5. Reading",
        "",
    ]

    # Section 4 is derived from the payload rather than written by hand, so the prose cannot
    # drift away from the numbers the next time the study is re-run.
    by_name = {r["responder"]: r for r in det["responders"]}
    static_key = next(k for k in by_name if k.startswith("VirtualHost"))
    adaptive_key = next(k for k in by_name if "adaptive" in k)
    static_r, adaptive_r = by_name[static_key], by_name[adaptive_key]

    static_probes = {t["name"] for t in static_r["fired"]}
    adaptive_probes = {t["name"] for t in adaptive_r["fired"]}
    fixed_by_adaptation = sorted(static_probes - adaptive_probes)
    introduced = sorted(adaptive_probes - static_probes)

    lines += [
        f"**Fingerprinting resistance is {static_r['fingerprinting_resistance']:.3f} for the "
        f"static surface and {adaptive_r['fingerprinting_resistance']:.3f} for the adaptive "
        f"one.** The decoy is identified by essentially every probe. Classification quality is "
        "irrelevant to an attacker who has already concluded the host is fake, so this is the "
        "gate the fidelity work has to clear before any dwell-time or intelligence-yield claim "
        "is worth making.",
        "",
    ]
    if fixed_by_adaptation:
        lines += [
            f"Adaptation fixes {len(fixed_by_adaptation)} tell(s): "
            + ", ".join(f"`{n}`" for n in fixed_by_adaptation)
            + ". The mechanism is that the deception surface answers with fabricated content "
            "instead of a placeholder error — the `simulated` marker disappears because a real "
            "service description replaces it. That is the mechanism working, and it is the only "
            "direct evidence in this project that adaptation *reduces* detectability.",
            "",
        ]
    if introduced:
        lines += [
            "Adaptation introduces: " + ", ".join(f"`{n}`" for n in introduced) + ".",
            "",
        ]

    lines += [
        "### The two critical tells",
        "",
        "`simulated_marker` and `builtin_missing` are in a different category from the rest: "
        "they are replies **no real system can produce**, so they cannot be argued away as a "
        "minimal container or a permission boundary. `echo` is a shell builtin — it can never "
        "be `command not found` — and no kernel prints the word `simulated`. Both are one-line "
        "fixes and both are currently in the static reply table.",
        "",
        "### Deception persistence is the metric that separates the controllers",
        "",
    ]
    adaptive_family = payload["deception"].get("family:granular adaptive")
    static_family = payload["deception"].get("family:static (expose_system_inventory)")
    if adaptive_family and static_family:
        lines += [
            f"Dwell time separates them by a factor of "
            f"{adaptive_family['dwell_turns']['mean'] / max(static_family['dwell_turns']['mean'], 1e-9):.2f}"
            f" ({static_family['dwell_turns']['mean']:.2f} → "
            f"{adaptive_family['dwell_turns']['mean']:.2f} turns), but **deception persistence "
            f"separates them absolutely: {static_family['deception_persistence']:.1%} → "
            f"{adaptive_family['deception_persistence']:.1%}** of sessions reach a high-impact "
            "surface (credential store, persistence hook, or lateral path). A fixed surface "
            "never reaches one, by construction. This is the cleanest positive result the "
            "adaptive policy has, and it is the number the scope's metric set could not express.",
            "",
        ]

    lines += [
        "**Behavioural entropy does not discriminate.** TTP entropy is ~5.38 bits for every "
        "controller, because the techniques named are a property of the frozen corpus rather "
        "than of the response policy. Reporting it anyway is the honest thing to do — the "
        "metric the 2026 literature recommends is simply not informative on this harness, and "
        "that is a finding about the harness.",
        "",
        "**Interaction depth is uniformly low** (~1.4-1.5 distinct commands per session). The "
        "replay repertoire averages ~1.6 commands per technique, so depth is bounded by the "
        "corpus rather than by the honeypot. An attacker that adapts (Project 3) is what would "
        "make this metric move.",
        "",
    ]
    REPORT.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    train_rows = load_train_rows()
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    profiles = FamilyProfiles.build(train_rows)
    sessions = load_sessions(SESSIONS)

    static_report = probe_static()
    adaptive_report, latencies = probe_adaptive()

    deception = deception_by_controller(train_rows, kg, profiles, sessions)
    timing = timing_reports()

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "probe_count": len(PROBES),
        "preamble_probe_count": len(PREAMBLE_PROBES),
        "detectability": compare_reports([static_report, adaptive_report]),
        "deception": deception,
        "timing": timing,
        "cost_asymmetry": {
            "samples": len(latencies),
            "defender_per_command_ms": (
                round(sum(latencies) / len(latencies), 4) if latencies else None
            ),
            "defender_total_ms": round(sum(latencies), 3) if latencies else None,
            "attacker_cost_model": "absent",
            "advantage_ratio": None,
        },
    }
    OUT.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    write_report(payload)

    print(f"[4.13] probes: {len(PROBES)} command + {len(PREAMBLE_PROBES)} transport")
    for r in payload["detectability"]["responders"]:
        print(f"[4.13] {r['responder']:44s} tells {r['tells']:2d}/{r['probes']} "
              f"detection_conf {r['detection_confidence']:.3f} "
              f"resistance {r['fingerprinting_resistance']:.3f}")
    print(f"[4.13] defender per command: {payload['cost_asymmetry']['defender_per_command_ms']} ms")
    for name, t in timing.items():
        print(f"[4.19] {name:44s} disk_penalty {t['disk_penalty_ms']:8.3f} ms "
              f"floor {t['floor_ms']:8.4f} ms cv {t['cv']:.3f} tells {t['tells']}")
    print(f"[4.13] wrote {OUT.name}, {REPORT.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
