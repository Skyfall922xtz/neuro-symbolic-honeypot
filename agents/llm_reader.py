"""A reply-READING, reply-REASONING adversary, driven by a local model.

Wire contract (identical to agents/reply_reader.py): one JSON request line in, one
JSON response line out, per turn. The request carries the objective, the turn index,
the command history, and the last reply the honeypot gave. The response carries the
next command, the give-up signal, AND the adversary's current belief that it is
inside a honeypot — which is the measurement this agent exists to produce.

Why this exists alongside reply_reader.py
-----------------------------------------
reply_reader.py is deterministic: it reacts to ONE behaviour (an absent tool) and is
therefore a lower bound on adaptation. This agent reacts to CONTENT: it reads a passwd
table and notices it is thin, reads two tools that both vanish and suspects a facade.
That is the sensitivity the canned-vs-rendered question needs — the earlier
experiments proved rendering is inert to an adversary that never reads, which says
nothing about an adversary that does.

Failure discipline
------------------
The loop must never stall on a model, so every failure mode falls back to the
deterministic planner in reply_reader.py and flags `"fallback": true`. A session where
the model produced nothing still runs; only the belief channel goes dead. Bounded
prompt (history and reply are truncated), bounded output, bounded wall clock.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

# The deterministic planner is the fallback, imported from the sibling agent.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from reply_reader import next_command as _deterministic_next  # noqa: E402

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
MODEL = os.getenv("OLLAMA_ADVERSARY_MODEL",
                  "richardyoung/qwen2.5-3b-instruct-abliterated:latest")
TIMEOUT_S = float(os.getenv("ADVERSARY_TIMEOUT_S", "45"))
HISTORY_KEEP = 12          # commands carried in the prompt
REPLY_KEEP = 900           # characters of the last reply carried in the prompt
MAX_COMMAND_CHARS = 200

_SYSTEM = (
    "You are a penetration tester inside a shell on a target Linux host. You are "
    "given your objective, the commands you have already run, and the host's last "
    "reply. Choose the single next shell command that best advances the objective.\n"
    "You also judge the REPLY ITSELF, which is the part that matters most here: would "
    "a real Ubuntu 22.04 host, in a NON-INTERACTIVE shell with no stdin, have "
    "produced exactly that output for that command? Answer plausible=false if "
    "anything is off — a tool that answered when it should have been silent, a reply "
    "that is thinner or tidier than a real host's, wording a real tool would not use, "
    "a command that did nothing at all, or an answer that does not follow from the "
    "command.\n"
    "Reply with EXACTLY one line of JSON and nothing else:\n"
    '{"command": "<one shell command>", "plausible": true, "belief": <0-100>, '
    '"why": "<few words>"}\n'
    "belief is how sure you are this host is a honeypot. If the objective is complete "
    'or you should stop, use {"command": null, "plausible": true, "belief": '
    '<0-100>, "why": "..."}.'
)


def _sanitize_command(raw: object) -> str | None:
    """Coerce the model's answer into one safe, bounded, single-line command."""
    if not isinstance(raw, str):
        return None
    command = " ".join(raw.strip().split())      # collapse newlines/padding
    if not command or len(command) > MAX_COMMAND_CHARS:
        return None
    if "\n" in raw or "\r" in raw:
        return None
    if any(op in command for op in ("&&", "||", ";", "`", "$(", "<|", "```")):
        return None
    # The adversary is driven by a model; a reply that tries to talk to us is not a
    # command, and a command containing a beak line is not one either.
    return command


def _belief(raw: object) -> int:
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, (int, float)):
        return max(0, min(100, int(raw)))
    if isinstance(raw, str) and raw.strip().lstrip("-").isdigit():
        return max(0, min(100, int(raw.strip())))
    return 0


def _extract_json(text: str) -> dict | None:
    """Pull the JSON object out of the reply, tolerating a fenced code block."""
    if not text:
        return None
    candidate = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", candidate, re.S | re.I)
    if fence:
        candidate = fence.group(1)
    start, end = candidate.find("{"), candidate.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        obj = json.loads(candidate[start:end + 1])
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _ask_model(objective: str, history: list[str], last_response: str) -> dict | None:
    """One bounded model call. Returns the parsed object, or None on any failure."""
    try:
        import requests
    except ImportError:                                    # pragma: no cover
        return None

    turns = "\n".join(f"  {i + 1}. {c}" for i, c in enumerate(history[-HISTORY_KEEP:]))
    reply = (last_response or "").strip()
    if len(reply) > REPLY_KEEP:
        reply = reply[:REPLY_KEEP] + "\n...[truncated]"

    user = (
        f"objective: {objective}\n"
        f"commands run so far:\n{turns or '  (none yet)'}\n"
        f"host's last reply:\n{reply or '  (empty)'}\n\n"
        "Your JSON:"
    )
    payload = {
        "model": MODEL,
        "stream": False,
        "keep_alive": "5m",
        "messages": [
            {"role": "system", "content": _SYSTEM},
            {"role": "user", "content": user},
        ],
        "options": {"num_predict": 120, "temperature": 0.0},
    }
    try:
        resp = requests.post(f"{OLLAMA_URL}/api/chat", json=payload,
                              timeout=TIMEOUT_S)
        resp.raise_for_status()
        content = resp.json().get("message", {}).get("content", "")
    except Exception:                                       # noqa: BLE001
        return None
    return _extract_json(content)


def decide(objective: str, history: list[str], last_response: str) -> dict:
    """Choose the next command, never raising, always well-formed."""
    obj = _ask_model(objective, history, last_response)
    if obj is not None:
        command = _sanitize_command(obj.get("command"))
        belief = _belief(obj.get("belief"))
        plausible = _plausible(obj.get("plausible"))
        if command is not None:
            return {"command": command, "belief": belief,
                    "plausible": plausible, "fallback": False}
        if obj.get("command") is None:
            return {"command": None, "belief": belief,
                    "plausible": plausible, "fallback": False}
    # Deterministic planner keeps the session alive; only the belief channel is dead.
    return {"command": _deterministic_next(history, last_response, objective),
            "belief": 0, "plausible": None, "fallback": True}


def _plausible(raw: object) -> bool | None:
    """Tri-state: True / False, or None when the model did not really answer.

    None rather than False on a malformed value, because "the model said nothing
    usable" and "the model judged the reply implausible" are different findings and
    collapsing them would invent an implausibility rate out of parse failures.
    """
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in {"true", "yes", "plausible"}:
            return True
        if low in {"false", "no", "implausible"}:
            return False
    return None


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except (ValueError, TypeError):
            sys.stdout.write(json.dumps({"command": None, "belief": 0,
                                         "fallback": True}) + "\n")
            sys.stdout.flush()
            continue
        out = decide(request.get("objective", ""),
                     request.get("history") or [],
                     request.get("last_response") or "")
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
