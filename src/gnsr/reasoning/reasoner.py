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
from pathlib import Path

import requests

DEFAULT_BASE_URL = os.getenv("LLAMA_SERVER_URL", "http://127.0.0.1:8080")
DEFAULT_MAX_TOKENS = 16384          # do NOT lower this; see model quirk above
DEFAULT_TIMEOUT = 300

# Ollama serves an OpenAI-compatible endpoint on its own port, so the live honeypot can
# use a small chat model without a llama-server process.
DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
# llama3.2 is retired in favour of the abliterated qwen2.5-3b (see renderer.py). The
# committed llama3.2 SLM analysis/cache is UNTOUCHED (model-keyed) and reproducible on a
# re-pull; override with OLLAMA_CHAT_MODEL for any arm-specific run.
DEFAULT_OLLAMA_MODEL = os.getenv(
    "OLLAMA_CHAT_MODEL", "richardyoung/qwen2.5-3b-instruct-abliterated:latest")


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


def _iter_json_objects(text: str):
    """Yield every TOP-LEVEL balanced ``{...}`` substring, left to right.

    String-literal aware, so a brace inside a rationale does not desynchronise the scan,
    and nested objects are not yielded separately (depth must return to zero).
    """
    depth = 0
    start: int | None = None
    in_str = False
    esc = False
    for i, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
            if depth == 0 and start is not None:
                yield text[start : i + 1]
                start = None


def _merge_ranked_pairs(pairs):
    """`object_pairs_hook` that merges a REPEATED `ranked` key instead of dropping it.

    Python's ``json.loads`` keeps the LAST value for a duplicate key and silently discards
    the rest. A small model asked for one ``{"ranked":[...]}`` object instead emits
    ``{"ranked":[A],"ranked":[B],"ranked":[C]}`` — which parses *successfully* and yields
    only ``[C]``. That is worse than a parse failure: the reply looks valid and the model's
    TOP-ranked candidate is thrown away without a trace, so the arm is scored on a
    corrupted ranking rather than on the model's judgement.
    """
    out: dict = {}
    ranked: list = []
    for key, value in pairs:
        if key == "ranked" and isinstance(value, list):
            ranked.extend(value)
        else:
            out[key] = value
    if ranked:
        out["ranked"] = ranked
    return out


def extract_ranked(text: str) -> list[dict]:
    """Collect the ranked items from a reply, tolerating BOTH malformations.

    Measured in Task 4.3, a small model produces two variants of the same mistake:
    ``{"ranked":[A],"ranked":[B]}`` (one object, repeated key — silently truncated by
    ``json.loads``) and ``{"ranked":[A]}{"ranked":[B]}`` (concatenated objects — rejected
    outright). Both lose the model's ranking; this recovers it, preserving order, because
    order is what carries the ranking. The first mention of a technique wins.
    """
    if not text:
        return []
    cleaned = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.MULTILINE).strip()
    items: list[dict] = []
    for blob in _iter_json_objects(cleaned):
        try:
            obj = json.loads(blob, object_pairs_hook=_merge_ranked_pairs)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        ranked = obj.get("ranked")
        if isinstance(ranked, list):
            items.extend(x for x in ranked if isinstance(x, dict))
        elif obj.get("technique_id"):
            items.append(obj)
    return items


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
        self.last_raw: str | None = None     # most recent unparsed reply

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
        self.last_raw = content          # kept so a cache can store the unparsed reply
        return self._parse(content, candidates, context)

    def _parse(self, content: str, candidates: list[str],
               context: dict | None) -> list[TTPProposal]:
        names = (context or {}).get("technique_names") or {}
        allowed = set(candidates)
        proposals: list[TTPProposal] = []
        seen: set[str] = set()
        for item in extract_ranked(content):
            tid = str(item.get("technique_id", "")).strip()
            if tid not in allowed or tid in seen:   # model must not invent or repeat
                continue
            seen.add(tid)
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
    "ollama" -> the Ollama-served small chat model; "auto" -> the llama-server if it is
    already listening, else the stub.
    """
    if prefer == "stub":
        return StubReasoner()
    if prefer == "ollama":
        return OllamaReasoner()
    llm = LlamaServerReasoner()
    if prefer == "llm":
        return llm
    return llm if llm.is_available() else StubReasoner()


class OllamaReasoner(LlamaServerReasoner):
    """Ranking via an Ollama-served chat model on its OpenAI-compatible endpoint.

    WHY THIS AND NOT THE 27B
    ------------------------
    The offline arm runs Ternary-Bonsai-2-27B at ~4 tok/s, measured at **432 s for one
    ranking call** (Task 3.2). That is a batch component, not an interactive one, which is
    why the live honeypot path omitted the SLM entirely and was therefore symbolic-only.

    The identical prompt against ``llama3.2:latest`` on the same machine measured **5.5 s
    on the first (cold) call and 0.74 s warm** -- the difference between a component that
    can sit in a live loop and one that cannot.

    This is explicitly NOT a claim that the small model ranks better. Task 4.3 measured
    the online SLM arm at 10.6% top-1 against 11.1% for the granular layer alone, i.e. no
    improvement. It is wired in as an optional, measured component for that reason, and
    the live path reports per turn whether it was used.
    """

    name = "ollama"

    def __init__(self, model: str = DEFAULT_OLLAMA_MODEL,
                 base_url: str = DEFAULT_OLLAMA_URL, **kwargs) -> None:
        kwargs.setdefault("max_tokens", 512)
        kwargs.setdefault("temperature", 0.0)
        kwargs.setdefault("reasoning_effort", None)
        kwargs.setdefault("timeout", 60)
        extra = dict(kwargs.pop("extra_body", None) or {})
        # Ollama's OpenAI endpoint selects the model per request, unlike llama-server.
        extra.setdefault("model", model)
        extra.setdefault("stream", False)
        super().__init__(base_url=base_url, extra_body=extra, **kwargs)
        self.model = model

    def is_available(self) -> bool:
        try:
            r = requests.get(f"{self.base_url}/api/tags", timeout=5)
            if r.status_code >= 500:
                return False
            models = {m.get("name", "") for m in r.json().get("models", [])}
        except (requests.RequestException, ValueError):
            return False
        # Accept a bare name against a tagged one ("llama3.2" vs "llama3.2:latest").
        return any(m == self.model or m.split(":")[0] == self.model.split(":")[0]
                   for m in models)


# ---------------------------------------------------------------------------
# Task 4.3 — caching wrapper (makes a slow arm run once and stay reproducible)
# ---------------------------------------------------------------------------
class CachedReasoner(Reasoner):
    """Memoise another reasoner's proposals, optionally persisting them to disk.

    WHY THIS EXISTS (Task 4.3)
    --------------------------
    The offline arm runs a 27B model at ~4 tok/s, and the ablation scores every arm twice
    (open and closed vocabulary). Re-running it casually is not possible. Memoising on
    ``(reasoner name, command, candidate tuple)`` means the model is asked each distinct
    question exactly once, and — more importantly — the persisted cache turns the model's
    raw replies into **committed evidence**. A re-run replays the recorded answers instead
    of quietly producing different ones, which is what makes an LLM arm citable in a
    reproducible ablation at all.

    The cache is content-addressed on the exact candidate list, so a change in the
    granular layer (which produces the candidates) correctly misses rather than silently
    reusing a stale ranking.
    """

    def __init__(self, inner: Reasoner, path=None) -> None:
        self.inner = inner
        self.name = inner.name
        self.path = Path(path) if path is not None else None
        self.hits = 0
        self.misses = 0
        self._cache: dict[str, list[dict]] = {}
        if self.path is not None and self.path.exists():
            self._cache = json.loads(self.path.read_text(encoding="utf-8"))

    def is_available(self) -> bool:
        return self.inner.is_available()

    @staticmethod
    def _key(name: str, command: str, candidates: list[str]) -> str:
        return json.dumps([name, command, list(candidates)], ensure_ascii=False)

    def propose(self, command: str, candidates: list[str],
                context: dict | None = None) -> list[TTPProposal]:
        if not candidates:
            return []
        key = self._key(self.name, command, candidates)
        cached = self._cache.get(key)
        if cached is not None:
            self.hits += 1
            stored = cached["proposals"] if isinstance(cached, dict) else cached
            return [TTPProposal(**p) for p in stored]
        self.misses += 1
        proposals = self.inner.propose(command, candidates, context)
        # The RAW reply is stored alongside the parsed proposals. Without it a parsing bug
        # is undiagnosable after the fact — which is exactly what happened in Task 4.3,
        # where 23% of replies were discarded by a too-strict parser and the only way to
        # find out why was to re-query the model.
        self._cache[key] = {
            "raw": getattr(self.inner, "last_raw", None),
            "proposals": [p.as_dict() for p in proposals],
        }
        self.flush()
        return proposals

    def flush(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(self._cache, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    @property
    def stats(self) -> dict:
        return {"cached_calls": self.hits, "model_calls": self.misses,
                "cache_entries": len(self._cache)}
