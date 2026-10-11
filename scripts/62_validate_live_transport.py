#!/usr/bin/env python3
"""Task 4.16 — live validation over the real SSH transport.

Everything in Task 4.16 was asserted against the banner and prompt FUNCTIONS, which the server
calls, so the server cannot drift from the probe. That is **not** the same as the bytes on the
wire, and the difference turned out to matter twice:

* `ssh -vv` reported `AsyncSSH_2.24.1` as the remote software version. No offline probe could
  see it, because the LIBRARY emits that string and not our code — and it identifies the
  honeypot before authentication, before the banner, before anything. It is now fixed by
  setting `server_version`.
* `ssh -tt ... < file` sends an EMPTY `TERM`, and an offline-written check that rejected it
  produced "PTY allocation request failed on channel 0" — a reply no real host produces.

Neither was reachable from the in-process responder. This script closes that gap: it takes a
transcript captured from a real client (ParrotOS over VMnet8) and runs the FULL suite against
what the client actually received.

WHY A CAPTURE AND NOT A SOCKET
------------------------------
The transcript is the evidence. Re-deriving it from a live connection would make the artifact
unreproducible and would hide the parsing step — which is itself part of the claim: if the
transcript cannot be parsed into clean command/reply pairs, the surface is not usable by a real
client.

Inputs (captured on the guest, copied into `data/processed/`):
  * `live_transport_transcript.txt` — one interactive session, CRLF preserved
  * `live_transport_ident.txt`      — the `ssh -vv` identification line
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.eval.detectability import (  # noqa: E402
    PREAMBLE_PROBES,
    PROBES,
    compare_reports,
    run_probes,
)

PROCESSED = ROOT / "data" / "processed"
TRANSCRIPT = PROCESSED / "live_transport_transcript.txt"
IDENT = PROCESSED / "live_transport_ident.txt"
OUT = PROCESSED / "live_transport.json"
REPORT = ROOT / "reports" / "task_4_16_transport.md"

# Output the OUTER ssh hop produces; it is not the honeypot's and must not be scored as one.
_NOISE = re.compile(
    r"^(Warning: Permanently added .*|Connection to .* closed\.|"
    r"Shared connection to .* closed\.|Killed by signal .*)$")
# `\u@\h:\w\$ ` with the command echoed after it, as a real PTY does.
_PROMPT = re.compile(r"^root@web-01:(?P<cwd>\S*?)(?P<marker>[#$]) ?(?P<command>.*)$")
_FRAMEWORK = re.compile(
    r"AsyncSSH|paramiko|libssh|Twisted|Cowrie|dropbear|Golang|crypto/ssh", re.I)


def parse_transcript(raw: str) -> dict:
    """Split a captured session into the preamble and a command -> reply map.

    A PTY echoes the command onto the prompt line, so each prompt line carries the NEXT
    command and the buffer before it is the PREVIOUS command's reply. Parsing it this way is
    also the test that the surface is usable: a client that cannot separate replies from
    prompts would show up here as a parse failure rather than as a silent pass.
    """
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = [ln for ln in text.split("\n") if not _NOISE.match(ln.strip())]
    preamble: list[str] = []
    replies: dict[str, str] = {}
    buffer: list[str] = []
    current: str | None = None
    seen_prompt = False
    prompts: list[re.Match] = []
    for line in lines:
        match = _PROMPT.match(line)
        if match:
            prompts.append(match)
            if current is not None:
                replies[current] = "\n".join(buffer).strip("\n")
            elif not seen_prompt:
                preamble = list(buffer)
            seen_prompt = True
            current = match.group("command").strip() or None
            buffer = []
        else:
            buffer.append(line)
    if current is not None and current not in replies:
        replies[current] = "\n".join(buffer).strip("\n")
    return {
        "preamble": "\n".join(preamble).strip("\n"),
        "replies": replies,
        "prompts": prompts,
    }


def transport_facts(raw: str, ident: str, parsed: dict) -> dict:
    """The invariants only a real wire can exhibit."""
    prompts = parsed["prompts"]
    return {
        "identification": ident.strip(),
        "identification_names_framework": bool(_FRAMEWORK.search(ident)),
        "crlf_line_endings": "\r\n" in raw,
        "prompt_count": len(prompts),
        "commands_parsed": len(parsed["replies"]),
        # bash renders `#` for root and `~` for $HOME; every prompt must agree.
        "all_prompts_root_marker": all(p.group("marker") == "#" for p in prompts),
        "prompt_cwds": sorted({p.group("cwd") for p in prompts}),
        "telemetry_leaked": ("[intent]" in raw) or ("[defender]" in raw),
        "self_disclosure_in_transcript": bool(
            re.search(r"\bsimulated\b|GN-SR|honeypot framework", raw, re.I)),
    }


def main() -> int:
    if not TRANSCRIPT.exists():
        print(f"missing capture: {TRANSCRIPT}")
        print("capture it on the guest and copy it into data/processed/ first.")
        return 2

    # newline="" is load-bearing: universal-newline mode rewrites \r\n to \n, and the CRLF
    # check below would then report a false negative on a transport that is doing it right.
    with TRANSCRIPT.open(encoding="utf-8", errors="replace", newline="") as handle:
        raw = handle.read()
    ident = IDENT.read_text(encoding="utf-8", errors="replace") if IDENT.exists() else ""
    parsed = parse_transcript(raw)
    facts = transport_facts(raw, ident, parsed)

    # --- coverage: which probe commands did the capture actually exercise? ----
    missing = [p.command for p in PROBES if p.command not in parsed["replies"]]
    facts["probe_commands_captured"] = len(PROBES) - len(missing)
    facts["probe_commands_missing"] = missing

    # --- the suite, against the captured bytes -------------------------------
    responder = lambda command: parsed["replies"].get(command, "")  # noqa: E731
    report = run_probes(responder, name="live SSH transport (ParrotOS over VMnet8)",
                        preamble=f"SSH-2.0-{facts['identification']}\n{parsed['preamble']}")

    payload = {
        "task": "4.16",
        "source": "live SSH session captured from the ParrotOS guest (192.168.198.128) "
                  "against the honeypot on the host (192.168.198.1:2222)",
        "transport": facts,
        "detectability": compare_reports([report]),
        "suite": {"command_probes": len(PROBES), "transport_probes": len(PREAMBLE_PROBES)},
    }
    OUT.write_text(json.dumps(payload, indent=1), encoding="utf-8")

    print(f"[4.16] identification      : {facts['identification']}")
    print(f"[4.16] framework named     : {facts['identification_names_framework']}")
    print(f"[4.16] CRLF preserved      : {facts['crlf_line_endings']}")
    print(f"[4.16] prompts             : {facts['prompt_count']} "
          f"cwd={facts['prompt_cwds']} all '#'={facts['all_prompts_root_marker']}")
    print(f"[4.16] commands parsed     : {facts['commands_parsed']}")
    print(f"[4.16] telemetry leaked    : {facts['telemetry_leaked']}")
    print(f"[4.16] probe cmd coverage  : "
          f"{facts['probe_commands_captured']}/{len(PROBES)}"
          + (f"  MISSING {missing}" if missing else ""))
    print(f"[4.16] probes              : {report.probes} "
          f"({len(PROBES)} command + {len(PREAMBLE_PROBES)} transport)")
    print(f"[4.16] tells               : {len(report.tells)}")
    for tell in report.worst:
        print(f"        [{tell.severity}] {tell.name} :: {tell.command}")
    print(f"[4.16] resistance          : {report.fingerprinting_resistance:.3f}")
    print(f"[4.16] wrote {OUT.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
