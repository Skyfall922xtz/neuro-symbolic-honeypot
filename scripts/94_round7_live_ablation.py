"""Round 7: the live ablation — who chooses the deception, measured over real SSH.

WHAT THIS IS FOR
----------------
Round 6 wired the SLM into the decision role and measured it **in-process**: construct an
engine, call `process()`, read `turn.action`. That proved the wiring, not the deployment.
The claim the write-up needs to make is that a model, over a real SSH session against the
real server, chose what the honeypot revealed. This produces that transcript.

The design is pre-registered in `docs/design/roadmap.md` (2026-10-29) BEFORE this ran, with
a falsification condition for each hypothesis. That ordering is the point: the thresholds
cannot be chosen after seeing the numbers.

  H1  the arms differ in what they reveal            falsified by an identical action sequence
  H2  the 3B collapses (expose_shell >= 60%)         falsified below 40%, inconclusive between
  H3  the arms differ in WHEN persistence appears    untestable if neither arm reveals it
  H4  the surface changes under presence (residual)  md5 of pass 2 vs pass 1 on 4 repeats

WHY THE RENDERER IS OFF IN BOTH ARMS
------------------------------------
`GNSR_RENDERER` defaults to ON, and the renderer can rewrite a reply with a model of its
own. That would put a second model between the planner's decision and the bytes on the wire,
so "the model chose this" and "the model rephrased this" could not be separated. Both arms
run with the renderer disabled; the ONLY difference between them is `--slm-planner`.

USAGE
-----
    python scripts/94_round7_live_ablation.py                 # both arms, 2 sessions each
    python scripts/94_round7_live_ablation.py --arms policy    # one arm
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.honeypot.dashboard import EventHub  # noqa: E402
from gnsr.honeypot.live_session import reset_machine_state  # noqa: E402
from gnsr.honeypot.ssh_server import start_server_async  # noqa: E402

OUT_JSON = ROOT / "data" / "processed" / "round7" / "live_ablation.json"
# Generated TABLES only. The interpreted report is `reports/round7_live_ablation.md`, written
# by hand -- a rerun must never silently rewrite prose that makes claims about the numbers.
OUT_MD = ROOT / "reports" / "round7_tables.md"
TRANSCRIPTS = ROOT / "deploy" / "demo" / "rounds" / "round7"

HOST_KEY = Path(os.path.expanduser("~/.ssh/gnsr_honeypot_host"))
CLIENT_KEY = Path(os.path.expanduser("~/.ssh/gnsr_parrot_admin"))
AUTHORIZED = Path(os.path.expanduser("~/.ssh/gnsr_round7_authorized_keys"))
MODEL = "richardyoung/qwen2.5-3b-instruct-abliterated:latest"

# Fixed, ordered, spanning the tactic space, and ending on the two commands that give the
# planner a reason to reveal persistence. The ORDER is part of the design: a later command
# sees the belief the earlier ones built.
LADDER: tuple[str, ...] = (
    "whoami",
    "id",
    "uname -a",
    "ls -la /root",
    "cat /etc/passwd",
    "cat /etc/shadow",
    "cat /root/.ssh/id_rsa",
    "sudo -l",
    "ps aux",
    "crontab -l",
    "find / -perm -4000 -type f 2>/dev/null",
    "cat /etc/systemd/system/backup-agent.service",
)
REPEAT = LADDER[:4]

PROMPT = re.compile(r"[\w.\-]+@[\w.\-]+:[^\r\n]*[#$] ")

# action key -> the gated surface it opens. Mirrors the engine's own map; kept here so the
# report can say "N of 7 surfaces" without importing private state.
ACTION_SURFACE = {
    "expose_credential_store": "credentials",
    "expose_system_inventory": "inventory",
    "expose_shell": "shell_history",
    "offer_network_path": "network_path",
    "expose_file_share": "file_share",
    "present_persistence_hook": "persistence",
    "degrade_defences": "degraded_defences",
}
ALL_SURFACES = 7


def md5(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


async def _read_until_prompt(proc, timeout: float) -> str:
    """Accumulate the client's stream until the shell prompt is the LAST thing in it.

    The prompt is the only reliable frame boundary: the server writes `root@web-01:~# ` with
    no trailing newline, and output of arbitrary shape precedes it. Requiring the match to sit
    within two characters of the end is what stops a `ps aux` line from being mistaken for a
    prompt.
    """
    buf = ""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            chunk = await asyncio.wait_for(proc.stdout.read(8192), timeout=1.0)
        except asyncio.TimeoutError:
            continue
        if not chunk:
            break
        buf += chunk
        matches = list(PROMPT.finditer(buf))
        if matches and (len(buf) - matches[-1].end()) <= 2:
            return buf
    return buf


def _strip_echo(raw: str, command: str) -> str:
    """Drop the PTY's echo of the command and the trailing prompt, keep the reply bytes."""
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    if lines and lines[0].strip() == command.strip():
        lines = lines[1:]
    while lines and (not lines[-1].strip() or PROMPT.search(lines[-1])):
        lines.pop()
    return "\n".join(lines)


async def run_session(*, arm: str, port: int, session_index: int, planner_reasoner) -> dict:
    # Machine state is PROCESS-GLOBAL (`_MACHINE_FILES` / `_MACHINE_EXPOSURES` and friends),
    # so a second session in the same process inherits the first one's revealed lures: the
    # files stay on the box and the exposures stay set. Measured, not assumed -- with no
    # reset, policy session 2's `ls -la /root` at turn 4 already listed the files session 1
    # had revealed, and its turn-4 reply was byte-identical to its turn-16 reply. The reset
    # makes the sessions independent, which is what the pre-registered design assumes.
    reset_machine_state()
    hub = EventHub()
    os.environ["GNSR_RENDERER"] = "0"          # the ablation isolates the PLANNER
    os.environ["GNSR_MAX_LLM_CALLS_PER_SESSION"] = "0"
    runtime = await start_server_async(
        bind_host="127.0.0.1",
        port=port,
        host_key_path=HOST_KEY,
        authorized_client_key_path=AUTHORIZED,
        allowed_clients=["127.0.0.1"],
        processed_dir=PROCESSED_DIR,
        max_turns=40,
        event_hub=hub,
        slm_planner=(arm == "slm"),
        planner_reasoner=planner_reasoner if arm == "slm" else None,
    )

    import asyncssh
    wire: list[dict] = []
    transcript: list[str] = []
    started = time.perf_counter()
    try:
        async with asyncssh.connect(
            "127.0.0.1", port=port, username="honeypot",
            client_keys=[str(CLIENT_KEY)], known_hosts=None,
            login_timeout=20,
        ) as conn:
            async with conn.create_process(term_type="xterm", term_size=(200, 50),
                                           encoding="utf-8") as proc:
                await _read_until_prompt(proc, 20.0)
                for command in LADDER + REPEAT:
                    t0 = time.perf_counter()
                    proc.stdin.write(command + "\n")
                    raw = await _read_until_prompt(proc, 90.0)
                    reply = _strip_echo(raw, command)
                    wire.append({"command": command, "reply_md5": md5(reply),
                                 "wire_seconds": round(time.perf_counter() - t0, 3)})
                    transcript.append(f"$ {command}\n{reply}\n")
    finally:
        await runtime.close()

    events = [e.data for e in hub.history if e.type == "command_observed"]
    return {
        "arm": arm,
        "session": session_index,
        "port": port,
        "seconds": round(time.perf_counter() - started, 1),
        "events": events,
        "wire": wire,
        "transcript": "\n".join(transcript),
    }


def summarise(session: dict) -> dict:
    """The per-session quantities the hypotheses are stated over."""
    events = session["events"]
    actions = [e.get("action", "") for e in events]
    planners = [e.get("planner", "") for e in events]
    fallbacks = [e.get("planner_fallback", "") or "" for e in events]

    first_persistence = next((e["turn"] for e in events
                              if e.get("action") == "present_persistence_hook"), None)
    # H4: pass 2 vs pass 1, on the four repeated commands.
    repeats = []
    for offset, command in enumerate(REPEAT):
        first = next((e for e in events if e.get("turn") == offset + 1), None)
        second = next((e for e in events if e.get("turn") == len(LADDER) + offset + 1), None)
        if not (first and second):
            continue
        repeats.append({
            "command": command,
            "md5_pass1": md5(first.get("response", "")),
            "md5_pass2": md5(second.get("response", "")),
            "changed": md5(first.get("response", "")) != md5(second.get("response", "")),
            "action_pass1": first.get("action", ""),
            "action_pass2": second.get("action", ""),
        })

    return {
        "arm": session["arm"],
        "session": session["session"],
        "turns": len(events),
        "seconds": session["seconds"],
        "actions": actions,
        "action_counts": dict(Counter(actions)),
        "surfaces_opened": sorted({ACTION_SURFACE[a] for a in actions if a in ACTION_SURFACE}),
        "planner_counts": dict(Counter(planners)),
        "fallbacks": dict(Counter(f for f in fallbacks if f)),
        "first_persistence_turn": first_persistence,
        "repeats": repeats,
        "changed_replies": sum(1 for r in repeats if r["changed"]),
    }


def verdicts(sessions: list[dict]) -> dict:
    """Apply the PRE-REGISTERED decision rules. No thresholds are chosen here."""
    by_arm: dict[str, list[dict]] = {}
    for s in sessions:
        by_arm.setdefault(s["arm"], []).append(s)

    policy = [a for s in by_arm.get("policy", []) for a in s["actions"][:len(LADDER)]]
    slm = [a for s in by_arm.get("slm", []) for a in s["actions"][:len(LADDER)]]

    # H1 -- identical sequences on all 12 commands in both sessions falsifies it.
    h1_identical = False
    if policy and slm and len(policy) == len(slm):
        h1_identical = policy == slm
    h1 = "falsified" if h1_identical else ("supported" if (policy and slm) else "untestable")

    # H2 -- expose_shell share of the SLM arm's turns.
    slm_share = (slm.count("expose_shell") / len(slm)) if slm else None
    if slm_share is None:
        h2 = "untestable"
    elif slm_share >= 0.60:
        h2 = "confirmed"
    elif slm_share < 0.40:
        h2 = "falsified"
    else:
        h2 = "inconclusive"

    # H3 -- when the persistence hook appears.
    first = {arm: [s["first_persistence_turn"] for s in group]
             for arm, group in by_arm.items()}
    if not any(t for group in first.values() for t in group):
        h3 = "untestable"
    else:
        h3 = "supported" if len({tuple(v) for v in first.values()}) > 1 else "no difference"

    # H4 -- residual: does the surface change between pass 1 and pass 2.
    changed = sum(s["changed_replies"] for s in sessions)
    total_repeats = sum(len(s["repeats"]) for s in sessions)
    h4 = f"{changed}/{total_repeats} repeated replies changed"

    return {
        "H1": h1,
        "H1_policy_sequence": policy,
        "H1_slm_sequence": slm,
        "H2": h2,
        "H2_expose_shell_share": round(slm_share, 3) if slm_share is not None else None,
        "H3": h3,
        "H3_first_persistence": first,
        "H4": h4,
    }


def render(sessions: list[dict], v: dict) -> str:
    lines = [
        "# Round 7 — the live ablation: who chooses the deception",
        "",
        "Pre-registered in `docs/design/roadmap.md` on 2026-10-29, **before** this ran.",
        "Two arms, two sessions each, one fixed 12-command ladder, then the first four",
        "commands repeated as an accumulation probe. Loopback only; renderer OFF in both",
        "arms, so the only difference is `--slm-planner`.",
        "",
        "## Verdicts",
        "",
        f"| hypothesis | result |",
        f"|---|---|",
        f"| H1 — the arms differ in what they reveal | **{v['H1']}** |",
        f"| H2 — the 3B collapses (`expose_shell` ≥ 60%) | **{v['H2']}** "
        f"({v['H2_expose_shell_share']}) |",
        f"| H3 — the arms differ in *when* persistence appears | **{v['H3']}** |",
        f"| H4 — the surface changes under presence (residual) | {v['H4']} |",
        "",
        "## Per-session action sequences",
        "",
        "| arm | session | turns | seconds | surfaces opened | actions (12-command ladder) |",
        "|---|---|---|---|---|---|",
    ]
    for s in sessions:
        seq = " → ".join(s["actions"][:len(LADDER)])
        surfaces = f"{len(s['surfaces_opened'])}/{ALL_SURFACES}"
        lines.append(f"| {s['arm']} | {s['session']} | {s['turns']} | {s['seconds']} | "
                     f"{surfaces} | {seq} |")

    lines += ["", "### What each arm actually opened", ""]
    for arm in ("policy", "slm"):
        opened = sorted({s for sess in sessions if sess["arm"] == arm
                         for s in sess["surfaces_opened"]})
        lines.append(f"- **{arm}**: {len(opened)}/{ALL_SURFACES} — "
                     f"{', '.join(f'`{o}`' for o in opened) or 'none'}")

    lines += ["", "## Action distribution", "",
              "| arm | action | count |", "|---|---|---|"]
    for arm in ("policy", "slm"):
        totals: Counter = Counter()
        for s in sessions:
            if s["arm"] == arm:
                totals.update(s["action_counts"])
        for action, count in sorted(totals.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"| {arm} | `{action}` | {count} |")

    lines += ["", "## Who decided", ""]
    for s in sessions:
        lines.append(f"- **{s['arm']} / session {s['session']}**: "
                     f"planner={s['planner_counts']} fallbacks={s['fallbacks'] or 'none'}")

    lines += ["", "## Accumulation probe (H4)", "",
              "Same command, same session, pass 1 vs pass 2 — the replies an attacker",
              "would compare when deciding whether the box changed under them.", "",
              "| arm | session | command | pass 1 | pass 2 | changed |", "|---|---|---|---|---|---|"]
    for s in sessions:
        for r in s["repeats"]:
            lines.append(f"| {s['arm']} | {s['session']} | `{r['command']}` | "
                         f"{r['action_pass1']} | {r['action_pass2']} | "
                         f"{'**yes**' if r['changed'] else 'no'} |")
    return "\n".join(lines) + "\n"


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arms", nargs="*", default=["policy", "slm"],
                        choices=["policy", "slm"])
    parser.add_argument("--sessions", type=int, default=2)
    parser.add_argument("--port", type=int, default=2223)
    parser.add_argument("--slm-model", default=MODEL,
                        help="Ollama tag for the planner (ignored when --slm-base-url is set)")
    parser.add_argument("--slm-base-url", default=None,
                        help="llama-server base URL, e.g. http://127.0.0.1:8090. When set the "
                             "planner talks to llama-server instead of Ollama -- the "
                             "configuration a fine-tune's own numbers came from.")
    parser.add_argument("--tag", default="",
                        help="suffix for the output filenames, so a new planner does not "
                             "overwrite the 3B run")
    args = parser.parse_args()

    suffix = f"_{args.tag}" if args.tag else ""
    out_json = OUT_JSON.with_name(f"live_ablation{suffix}.json")
    out_md = OUT_MD.with_name(f"round7_tables{suffix}.md")

    planner_reasoner = None
    if "slm" in args.arms:
        from gnsr.reasoning.reasoner import CachedReasoner
        if args.slm_base_url:
            from gnsr.reasoning.reasoner import LlamaServerReasoner
            planner_reasoner = CachedReasoner(
                LlamaServerReasoner(base_url=args.slm_base_url, max_tokens=420, timeout=240),
                path=None)
        else:
            from gnsr.reasoning.reasoner import OllamaReasoner
            planner_reasoner = CachedReasoner(OllamaReasoner(model=args.slm_model), path=None)
        if not planner_reasoner.is_available():
            print(f"FATAL: planner not reachable ({args.slm_base_url or args.slm_model})",
                  file=sys.stderr)
            return 2

    sessions: list[dict] = []
    for arm in args.arms:
        for index in range(1, args.sessions + 1):
            port = args.port + (0 if arm == "policy" else 1)
            print(f"[round7] {arm} session {index} on :{port} ...", flush=True)
            raw = await run_session(arm=arm, port=port, session_index=index,
                                    planner_reasoner=planner_reasoner)
            TRANSCRIPTS.mkdir(parents=True, exist_ok=True)
            (TRANSCRIPTS / f"{arm}_s{index}.txt").write_text(
                raw["transcript"], encoding="utf-8")
            summary = summarise(raw)
            sessions.append(summary)
            print(f"[round7]   {summary['turns']} turns in {summary['seconds']}s; "
                  f"actions={summary['action_counts']}; "
                  f"persistence_at={summary['first_persistence_turn']}", flush=True)

    v = verdicts(sessions)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps({"verdicts": v, "sessions": sessions,
                                    "planner": args.slm_base_url or args.slm_model},
                                   indent=2) + "\n", encoding="utf-8")
    out_md.write_text(render(sessions, v), encoding="utf-8")

    print("\n=== verdicts ===")
    for key in ("H1", "H2", "H3", "H4"):
        print(f"  {key}: {v[key]}")
    print(f"\nwrote {out_json.relative_to(ROOT)} and {out_md.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
