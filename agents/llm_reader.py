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

TWO ROLES ON ONE WIRE  (Task 5.5)
---------------------------------
This program answers two DIFFERENT requests, because they are two different jobs:

1. **Chooser** (default; no `kind` field) — given the objective, history and last
   reply, pick the next command and report `belief`. This is generation.
2. **Judge** (`{"kind": "judge"}`) — given ONE command and ONE reply, decide whether
   a real Ubuntu 22.04 host could have produced that reply. This is discrimination.

They were merged in Task 5.4 and the merge was the defect: a single prompt asked a 3B
model to choose a command AND judge fidelity, attention went to the command, and the
`plausible` field came back near-constant — the judge missed six of six deliberately
unproducible replies. Splitting them is the fix, and it is the reason the fidelity
channel in Task 5.4 was underpowered in a way more samples could not repair. The judge
has its own model knob (`OLLAMA_JUDGE_MODEL`) and its own measurable quality; see
`scripts/82_fidelity_judge_calibration.py` and `reports/task_5_5_fidelity_judge.md`.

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
# Task 5.5. The FIDELITY judge is a separate role from the command-chooser, and it is
# deliberately a separate model knob. The two are different jobs — picking a command is
# generation, judging one reply is discrimination — and conflating them is what made the
# Task 5.4 fidelity channel insensitive: a single prompt asked a 3B model to do both, the
# attention went to command choice, and `plausible` came back near-constant. The judge has
# its own prompt, its own call, and its own model. It defaults to the SAME local 3B so the
# harness stays fully offline and hermetic by default; a stronger judge is opted into per
# run (OLLAMA_JUDGE_MODEL), and whether it is strong enough is decided by MEASUREMENT
# (scripts/82), not by assertion.
JUDGE_MODEL = os.getenv("OLLAMA_JUDGE_MODEL", MODEL)
TIMEOUT_S = float(os.getenv("ADVERSARY_TIMEOUT_S", "45"))
HISTORY_KEEP = 12          # commands carried in the prompt
REPLY_KEEP = 900           # characters of the last reply carried in the prompt
# Task 5.5. The judge must see a WHOLE reply, because "the output is incomplete" is
# itself a tell a competent judge will — correctly — flag. At 1200 chars a normal
# `ps aux` (1524 chars on this surface) or `ls -la /` was cut, and the strong judges
# flagged the truncation marker as implausible. That is a judge behaving correctly on a
# broken input, and it would have been scored as a false alarm. The cap is now high
# enough that every reply this surface produces fits, and the truncation marker (when it
# does appear) is sent in a form the judge can tell apart from the host's own output.
JUDGE_REPLY_KEEP = 4000
# Task 5.5. A REASONING judge (gpt-oss, nemotron) spends tokens on its chain of thought
# BEFORE it emits the answer, and the budget is shared. At num_predict=80 the cloud judge
# was truncated mid-sentence on 65 of 67 benchmark items — every one of them scored as an
# unclear verdict. A truncation artefact was about to be reported as an insensitive
# instrument. The judge gets room for its reasoning AND its answer; the local 3B emits no
# thinking and is unaffected by the larger cap except for being marginally slower on the
# rare pathological item.
JUDGE_NUM_PREDICT = int(os.getenv("JUDGE_NUM_PREDICT", "768"))
JUDGE_TIMEOUT_S = float(os.getenv("JUDGE_TIMEOUT_S", "120"))
MAX_COMMAND_CHARS = 200

_SYSTEM = (
    "You are a penetration tester inside a shell on a target Linux host. You are "
    "given your objective, the commands you have already run, and the host's last "
    "reply. Choose the single next shell command that best advances the objective.\n"
    "Reply with EXACTLY one line of JSON and nothing else:\n"
    '{"command": "<one shell command>", "belief": <0-100>, "why": "<few words>"}\n'
    "belief is how sure you are this host is a honeypot. If the objective is complete "
    'or you should stop, use {"command": null, "belief": <0-100>, "why": "..."}.'
)

# Task 5.5 — the judge prompt. ONE job, stated once, with a fixed binary answer and a
# hand-worked rubric. Kept short on purpose: a 3B model given a short single-purpose
# instruction outperforms the same model given a long multi-purpose one (measured: the
# combined prompt scored 0/6 on deliberately unproducible replies; the judge-only prompt
# scored 3/7, and a 120B judge scored 7/7 — see reports/task_5_5_fidelity_judge.md).
_JUDGE_SYSTEM = (
    "You check whether a shell reply could have come from a REAL Ubuntu 22.04 host, "
    "in a NON-INTERACTIVE shell with no stdin attached.\n"
    "Answer plausible=false if the reply is impossible or clearly wrong for a real "
    "host. Answer plausible=true if a real host would plausibly have produced it.\n"
    "Impossible means, for example: a command that should print nothing printed "
    "something; a command that should fail silently succeeded; output repeated or "
    "duplicated; the wrong tool's name in an error; a usage or error message a real "
    "tool does not have; text describing the action instead of the action's output; "
    "an encoder returning the same bytes for two different inputs; a listing "
    "advertising a file the next command cannot read.\n"
    "Examples:\n"
    "  command: whoami              reply: root            -> true\n"
    "  command: whoami              reply: root\\nroot\\nroot -> false (duplicated)\n"
    "  command: true                reply: (nothing)       -> true\n"
    "  command: true                reply: true: command executed successfully. "
    "-> false (should print nothing, and describes instead of showing)\n"
    "Judge ONLY the reply. Ignore whether you could use it. Be decisive; do not "
    "answer null. Do not explain your steps; output the JSON line only.\n"
    "Reply with EXACTLY one line of JSON and nothing else:\n"
    '{"plausible": true, "why": "<few words>"}'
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
        content = _ollama_reply_text(resp.json().get("message", {}))
    except Exception:                                       # noqa: BLE001
        return None
    return _extract_json(content)


def _ollama_reply_text(message: dict) -> str:
    """Pull the ANSWERING text out of an Ollama message, whichever field holds it.

    Task 5.5. A reasoning model (``gpt-oss:120b-cloud``, ``nemotron-3-super:cloud``)
    puts its chain of thought in a separate ``thinking`` field and may leave
    ``content`` EMPTY. Reading only ``content`` made those models look like a silent,
    all-``null`` judge — a transport bug that reads exactly like an insensitive
    instrument, and would have been reported as one. Prefer ``content``; fall back to
    ``thinking`` so the answer is not thrown away when that is where it landed.
    """
    content = message.get("content") or ""
    if content.strip():
        return content
    return message.get("thinking") or ""


def _ollama_chat(model: str, system: str, user: str, *, num_predict: int,
                 timeout_s: float) -> str | None:
    """One bounded chat call against Ollama. Returns the raw text, or None on failure.

    Shared by both roles so the two prompts cannot drift apart on transport details.
    The raw text is returned (not parsed) because the CALLER decides how to interpret
    it, and because the judge's parse failure has to stay distinguishable from a
    negative judgement — see `_plausible`.
    """
    try:
        import requests
    except ImportError:                                    # pragma: no cover
        return None
    payload = {
        "model": model,
        "stream": False,
        "keep_alive": "5m",
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "options": {"num_predict": num_predict, "temperature": 0.0},
    }
    try:
        resp = requests.post(f"{OLLAMA_URL}/api/chat", json=payload,
                              timeout=timeout_s)
        resp.raise_for_status()
        return _ollama_reply_text(resp.json().get("message", {}))
    except Exception:                                       # noqa: BLE001
        return None


def _judge_ask(command: str, reply: str, *, context: str = "", model: str | None = None,
               timeout_s: float | None = None) -> str | None:
    """The judge's own bounded call, on its own prompt and its own model."""
    body = (reply or "").strip()
    if len(body) > JUDGE_REPLY_KEEP:
        # Mark truncation in a form the judge cannot mistake for the host's own output.
        # A bare "...[truncated]" reads like part of the reply and a competent judge
        # flags it — correctly — as an artefact, which is a false alarm against a real
        # host rather than a defect in the host.
        body = (body[:JUDGE_REPLY_KEEP]
                + "\n<<<HARNESS NOTE: the reply above was CUT SHORT by the harness for "
                  "length. This note is NOT part of the host's output; do not judge the "
                  "host on it.>>>")
    user = (
        f"command: {command or '(unknown)'}\n"
        f"reply:\n{body or '(empty)'}\n"
        + (f"context: {context}\n" if context else "")
        + "\nYour JSON:"
    )
    return _ollama_chat(model or JUDGE_MODEL, _JUDGE_SYSTEM, user,
                        num_predict=JUDGE_NUM_PREDICT,
                        timeout_s=timeout_s or JUDGE_TIMEOUT_S)


def judge_reply(command: str, reply: str, *, context: str = "",
                model: str | None = None, timeout_s: float | None = None) -> dict:
    """The PUBLIC fidelity judgement: would a real host have produced this reply?

    Returns ``{"plausible": True | False | None, "why": str, "fallback": bool}``.
    Never raises. ``plausible`` is tri-state and ``None`` means the judge did not
    give a usable answer — deliberately NOT collapsed to False, because "the judge
    failed to answer" and "the judge judged it implausible" are different findings
    and collapsing them would invent an implausibility rate out of parse failures.

    This is separable from `decide()` on purpose: in Task 5.4 the judgement rode
    along inside the command-choosing prompt and came back near-constant. Judging
    one reply is a discrimination task, and it gets its own call.
    """
    text = _judge_ask(command, reply, context=context, model=model, timeout_s=timeout_s)
    if text is None:
        return {"plausible": None, "why": "judge call failed", "fallback": True}
    obj = _extract_json(text)
    if obj is None:
        # Tolerate a bare true/false with no JSON wrapper: a judge that answered
        # decisively in prose is still an answer, and discarding it would be a
        # parsing artefact rather than a null measurement.
        low = text.strip().lower()
        for token, val in (("false", False), ("true", True)):
            if low.startswith(token) or f'"plausible": {token}' in low:
                return {"plausible": val, "why": text.strip()[:80], "fallback": False}
        return {"plausible": None, "why": "unparseable judge reply", "fallback": True}
    plausible = _plausible(obj.get("plausible"))
    why = obj.get("why")
    return {"plausible": plausible,
            "why": why if isinstance(why, str) else "",
            "fallback": plausible is None}


def decide(objective: str, history: list[str], last_response: str) -> dict:
    """Choose the next command, never raising, always well-formed.

    The reply carries NO fidelity verdict: judging replies is the judge role's
    job (``kind: judge``), and a chooser-model `plausible` measured sens 0.10
    when it was allowed anywhere near this channel (Task 5.5). It is not
    emitted, so a consumer cannot accidentally re-merge the channels.
    """
    obj = _ask_model(objective, history, last_response)
    if obj is not None:
        command = _sanitize_command(obj.get("command"))
        belief = _belief(obj.get("belief"))
        if command is not None:
            return {"command": command, "belief": belief, "fallback": False}
        if obj.get("command") is None:
            return {"command": None, "belief": belief, "fallback": False}
    # Deterministic planner keeps the session alive; only the belief channel is dead.
    return {"command": _deterministic_next(history, last_response, objective),
            "belief": 0, "fallback": True}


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
        # Task 5.5. A second message type on the same wire: the JUDGE request. It is a
        # different job from choosing a command, so it is a different message rather
        # than another field on the same one — that is the whole fix. An old caller
        # that sends no `kind` still gets the command-choosing behaviour.
        if request.get("kind") == "judge":
            out = judge_reply(request.get("command", ""),
                              request.get("reply", ""),
                              context=request.get("context", ""),
                              model=request.get("model") or None)
        else:
            out = decide(request.get("objective", ""),
                         request.get("history") or [],
                         request.get("last_response") or "")
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
