"""Phase 3 / Task 3.2 — the SLM Reasoner.

Division of labour (from the project scope): the **granular layer** supplies uncertainty
(candidate TTPs with membership degrees), the **knowledge graph** supplies symbolic
constraints, and the **SLM** interprets the observation and ranks the candidates.

This module defines the interface and two implementations:

* `StubReasoner` — deterministic, no model. Uses the granular membership degrees already
  computed for the observation, so the whole pipeline is testable and the ablation can
  run without the SLM.
* `LlamaServerReasoner` — talks to a **running** llama-server over its OpenAI-compatible
  HTTP API. It NEVER launches the server; it only connects, and reports unavailability
  cleanly if nothing is listening.

Model context (as configured by the user):
    model : Ternary-Bonsai-2-27B-PTQ1_0
    server: bin/llama-server.exe, default http://127.0.0.1:8080
    quirk : the model reasons before answering and the reasoning counts against the
            output budget, so `max_tokens` MUST be large (>= 16384) or replies come back
            empty. `reasoning_effort: "medium"` keeps thinking short.
"""

from __future__ import annotations

import json
import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from fractions import Fraction

import requests

DEFAULT_BASE_URL = os.getenv("LLAMA_SERVER_URL", "http://127.0.0.1:8080")
DEFAULT_MAX_TOKENS = 16384          # do NOT lower this; see model quirk above
DEFAULT_TIMEOUT = 300


def _as_float(value) -> float:
    """Coerce a membership value to float.

    Memberships travel as exact `Fraction`s through the granular layer and are often
    serialised as strings like "3/4", so a plain float() is not enough.
    """
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return 0.0
    if "/" in text:
        try:
            num, den = text.split("/", 1)
            return float(Fraction(int(num), int(den)))
        except (ValueError, ZeroDivisionError):
            return 0.0
    try:
        return float(text)
    except ValueError:
        return 0.0


@dataclass
class TTPProposal:
    """One ranked candidate technique."""

    technique_id: str
    confidence: float
    name: str | None = None
    rationale: str | None = None
    source: str = "unknown"          # "stub" | "llm" | "granular"

    def as_dict(self) -> dict:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "source": self.source,
        }


class Reasoner(ABC):
    """Interface every reasoner implements."""

    name: str = "reasoner"

    @abstractmethod
    def is_available(self) -> bool:
        """Whether this reasoner can currently serve requests."""

    @abstractmethod
    def propose(self, command: str, candidates: list[str],
                context: dict | None = None) -> list[TTPProposal]:
        """Rank `candidates` for `command`, best first."""


# ---------------------------------------------------------------------------
# Stub — deterministic, no model
# ---------------------------------------------------------------------------
class StubReasoner(Reasoner):
    """Deterministic stand-in driven by the granular membership degrees.

    `context["memberships"]` maps technique_id -> membership (float or str Fraction).
    Candidates without a membership get a small floor so ordering is still total.
    """

    name = "stub"

    def is_available(self) -> bool:
        return True

    def propose(self, command: str, candidates: list[str],
                context: dict | None = None) -> list[TTPProposal]:
        context = context or {}
        memberships = context.get("memberships") or {}
        names = context.get("technique_names") or {}

        def score(t: str) -> float:
            raw = memberships.get(t, 0.0)
            return _as_float(raw)

        ranked = sorted(candidates, key=lambda t: (-score(t), t))
        return [
            TTPProposal(
                technique_id=t,
                name=names.get(t),
                confidence=round(score(t), 4) if score(t) > 0 else 0.0,
                rationale="granular membership (no model)" if score(t) > 0 else "candidate only",
                source="stub",
            )
            for t in ranked
        ]


# ---------------------------------------------------------------------------
# llama-server client
# ---------------------------------------------------------------------------
_SYSTEM_PROMPT = (
    "You are a cyber-defence analyst. You are given one attacker command observed by a "
    "honeypot, plus a list of candidate MITRE ATT&CK techniques produced by a granular "
    "reasoning layer that explicitly models uncertainty. Rank the candidates by how well "
    "they explain the command. Reply with JSON ONLY, no prose and no markdown fences, "
    'using exactly this shape: {"ranked":[{"technique_id":"T####","confidence":0.0,'
    '"rationale":"short reason"}]}. Confidence is 0..1 and the ranking must use only the '
    "technique_id values supplied."
)


def build_prompt(command: str, candidates: list[str], context: dict | None = None) -> str:
    """Build the user message. Kept separate so it can be unit-tested without a server."""
    context = context or {}
    names = context.get("technique_names") or {}
    listing = "\n".join(f"- {t}: {names.get(t, '(unknown)')}" for t in candidates)
    extra = []
    if context.get("session_features"):
        sf = context["session_features"]
        extra.append(f"session commands: {sf.get('n_commands')}")
        extra.append(f"behavioural families seen: {', '.join(sf.get('distinct_families', []))}")
    if context.get("kg_tactics"):
        extra.append(f"tactics implied by the candidates: {', '.join(context['kg_tactics'])}")
    ctx_block = ("\nContext:\n" + "\n".join(f"- {e}" for e in extra)) if extra else ""
    return (
        f"Observed command:\n```\n{command}\n```{ctx_block}\n\n"
        f"Candidate techniques:\n{listing}\n\n"
        "Return the JSON object now."
    )


def extract_json(text: str) -> dict | None:
    """Pull the first JSON object out of a model reply, tolerating fences/prose."""
    if not text:
        return None
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?|```$", "", cleaned, flags=re.MULTILINE).strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass
    # fall back to the outermost {...}
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError:
            return None
    return None


class LlamaServerReasoner(Reasoner):
    """Client for a RUNNING llama-server. Never starts the server."""

    name = "llama-server"

    def __init__(self, base_url: str = DEFAULT_BASE_URL,
                 max_tokens: int = DEFAULT_MAX_TOKENS,
                 temperature: float = 1.0,
                 timeout: int = DEFAULT_TIMEOUT,
                 reasoning_effort: str | None = "medium",
                 extra_body: dict | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.timeout = timeout
        self.reasoning_effort = reasoning_effort
        # merged into the request payload verbatim — e.g. chat_template_kwargs to switch
        # the model's thinking off, which matters a lot at ~4 tok/s
        self.extra_body = dict(extra_body or {})

    # -- availability --------------------------------------------------------
    def is_available(self) -> bool:
        for path in ("/health", "/v1/models"):
            try:
                r = requests.get(f"{self.base_url}{path}", timeout=5)
                if r.status_code < 500:
                    return True
            except requests.RequestException:
                continue
        return False

    # -- inference -----------------------------------------------------------
    def propose(self, command: str, candidates: list[str],
                context: dict | None = None) -> list[TTPProposal]:
        if not candidates:
            return []
        payload: dict = {
            "messages": [
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": build_prompt(command, candidates, context)},
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,   # must stay large; see model quirk
        }
        if self.reasoning_effort:
            payload["reasoning_effort"] = self.reasoning_effort
        payload.update(self.extra_body)

        resp = requests.post(
            f"{self.base_url}/v1/chat/completions",
            json=payload,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        content = resp.json()["choices"][0]["message"]["content"]
        return self._parse(content, candidates, context)

    def _parse(self, content: str, candidates: list[str],
               context: dict | None) -> list[TTPProposal]:
        names = (context or {}).get("technique_names") or {}
        data = extract_json(content)
        allowed = set(candidates)
        proposals: list[TTPProposal] = []
        if data and isinstance(data.get("ranked"), list):
            for item in data["ranked"]:
                tid = str(item.get("technique_id", "")).strip()
                if tid not in allowed:          # model must not invent techniques
                    continue
                try:
                    conf = float(item.get("confidence", 0.0))
                except (TypeError, ValueError):
                    conf = 0.0
                proposals.append(
                    TTPProposal(
                        technique_id=tid,
                        confidence=max(0.0, min(1.0, conf)),
                        name=names.get(tid),
                        rationale=(item.get("rationale") or "")[:300] or None,
                        source="llm",
                    )
                )
        # anything the model omitted is appended at the bottom, never dropped
        seen = {p.technique_id for p in proposals}
        for t in candidates:
            if t not in seen:
                proposals.append(
                    TTPProposal(technique_id=t, name=names.get(t), confidence=0.0,
                                rationale="not ranked by model", source="llm")
                )
        return proposals


def get_reasoner(prefer: str = "auto") -> Reasoner:
    """Return the best available reasoner WITHOUT starting anything.

    prefer="stub" -> always the stub; "llm" -> the server client (may be unavailable);
    "auto" -> the server if it is already listening, else the stub.
    """
    if prefer == "stub":
        return StubReasoner()
    llm = LlamaServerReasoner()
    if prefer == "llm":
        return llm
    return llm if llm.is_available() else StubReasoner()
