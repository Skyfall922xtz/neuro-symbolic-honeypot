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
from concurrent.futures import ThreadPoolExecutor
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

    def propose_open(self, command: str, vocabulary: set[str] | None = None,
                     limit: int = 8, context: dict | None = None) -> list[TTPProposal]:
        """Open recall: propose techniques with NO candidate set supplied.

        The scope's "SLM-only" arm needs the model to name techniques on its own. This is
        a concrete (non-abstract) method with a null default, so a reasoner that cannot do
        open recall — the stub, or any model that only re-orders — degrades to "no
        proposals" instead of breaking the interface. `vocabulary`, when given, is the set
        of ids that are real: anything outside it is a hallucination and is dropped.
        """
        return []

    def choose(self, prompt: str, options: list[str],
               context: dict | None = None) -> list[TTPProposal]:
        """Pick ONE option for a caller-built `prompt`, best first.

        A DIFFERENT job from `propose`, with its own system prompt — Task 5.5's rule that
        one prompt gets one job. `propose` re-ranks the ATT&CK techniques the granular layer
        supplied; `choose` selects from an arbitrary catalogue (the deception actions) using
        a prompt the caller already assembled. Concrete with a null default, so a reasoner
        that cannot choose degrades to "no proposals" rather than breaking the interface.
        """
        return []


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

# The scope's "SLM-only" arm: the model proposes with NO candidate set supplied by the
# granular layer and no symbolic constraint. Kept as a SEPARATE prompt from the re-rank
# prompt on purpose — one prompt gets one job (Task 5.5), and asking the same model to
# both recall and re-rank measurably degrades the recall.
_OPEN_SYSTEM_PROMPT = (
    "You are a cyber-defence analyst. You are given ONE attacker command observed by a "
    "honeypot on a Linux host. Name the MITRE ATT&CK techniques that best explain the "
    "command, using ONLY real ATT&CK technique IDs. Reply with JSON ONLY, no prose and no "
    'markdown fences, using exactly this shape: {"ranked":[{"technique_id":"T####",'
    '"confidence":0.0,"rationale":"short reason"}]}. Confidence is 0..1 and the list is '
    "best first."
)

# The deception-choice role (Task 3.4's `SLMPlanner`). Its OWN prompt, for the same reason
# `_OPEN_SYSTEM_PROMPT` is separate: the model is not ranking ATT&CK techniques here, it is
# choosing one deception surface from a catalogue. Feeding the planner's prompt to
# `propose` made the model answer an ATT&CK question, so every option came back at
# confidence 0 and the planner silently fell back to the policy — a "wired" SLM planner
# that never actually decided. The reply SHAPE is kept identical to `propose` so the same
# tolerant parser and the same hallucination gate apply.
_CHOOSE_SYSTEM_PROMPT = (
    "You are a cyber-defence analyst running an adaptive honeypot. You are given the "
    "honeypot's current belief about the attacker — its verdict, the surviving candidate "
    "techniques, and the inferred tactic — plus a CATALOGUE of deception actions the "
    "honeypot can take. Choose the ONE action that best serves the current objective: "
    "while the belief is uncertain, prefer the surface that would most reduce that "
    "uncertainty; once the intent is clear, prefer the surface that best engages it. Reply "
    "with JSON ONLY, no prose and no markdown fences, using exactly this shape: "
    '{"ranked":[{"technique_id":"<action_key>","confidence":0.0,'
    '"rationale":"short reason"}]}. Confidence is 0..1 and the action key must be one of '
    "the keys supplied."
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


def build_open_prompt(command: str, limit: int = 8) -> str:
    """User message for OPEN RECALL (the SLM-only arm). No candidate list is given.

    `limit` is the model's budget, NOT a filter: anything it returns beyond the limit is
    dropped after parsing, and anything it returns that is not a real ATT&CK id is dropped
    too. The limit exists so the SLM-only arm's candidate set is comparable to the other
    arms' budgets rather than growing with the model's verbosity.
    """
    return (
        f"Observed command:\n```\n{command}\n```\n\n"
        f"Name at most {limit} MITRE ATT&CK techniques that explain it. "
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


def extract_proposals(text: str) -> list[dict]:
    """Like `extract_ranked`, but also tolerates the model RENAMING the key.

    `extract_ranked` handles the two malformations Task 4.3 measured (a repeated `ranked`
    key; concatenated objects). It does not handle the model simply calling the list
    something else — and a small model does: a first SLM-only smoke run scored **0 on
    every turn** because qwen2.5-3b answered ``{"techniques":[...]}`` and a parser that
    only knows `ranked` silently returned nothing for all of them. A silent empty result
    is the same failure class as the Task 4.3 truncation: the arm looks broken, not the
    parser.

    This keeps `extract_ranked`'s tolerance and adds: any list-valued key whose items are
    objects carrying a `technique_id`, in document order. Order is preserved because order
    IS the ranking.
    """
    if not text:
        return []
    items = extract_ranked(text)
    if items:
        return items
    cleaned = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.MULTILINE).strip()
    found: list[dict] = []
    for blob in _iter_json_objects(cleaned):
        try:
            obj = json.loads(blob)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        for value in obj.values():
            if isinstance(value, list):
                found.extend(x for x in value
                             if isinstance(x, dict) and x.get("technique_id"))
    return found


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
        content, proposals = self._rerank_once(command, candidates, context)
        self.last_raw = content
        return proposals

    def _rerank_once(self, command: str, candidates: list[str],
                     context: dict | None) -> tuple[str, list[TTPProposal]]:
        """One re-rank call, returning (raw reply, proposals) and touching NO shared state.

        Split out from `propose` so it can run in a thread pool: the concurrent prefetch
        (see `CachedReasoner.prefetch_rerank`) needs the raw reply back per call, and
        `last_raw` is a single slot that would race between workers.
        """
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
        return content, self._parse(content, candidates, context)

    def propose_open(self, command: str, vocabulary: set[str] | None = None,
                     limit: int = 8, context: dict | None = None) -> list[TTPProposal]:
        """Open recall over the ATT&CK vocabulary (the SLM-only arm).

        Different PROMPT from `propose`, not a different code path, because the two do
        different jobs: `propose` re-orders a supplied set, `propose_open` has to recall
        one. The vocabulary gate is what keeps a hallucinated id out of the candidate set
        — a model that invents `T9999` is answering with something that is not a technique,
        and counting it would inflate the arm's candidate set with noise.
        """
        if not command:
            return []
        content, proposals = self._open_once(command, vocabulary, limit)
        self.last_raw = content
        return proposals

    def _open_once(self, command: str, vocabulary: set[str] | None,
                   limit: int) -> tuple[str, list[TTPProposal]]:
        """One open-recall call. Thread-safe: no shared state, returns the raw reply."""
        payload: dict = {
            "messages": [
                {"role": "system", "content": _OPEN_SYSTEM_PROMPT},
                {"role": "user", "content": build_open_prompt(command, limit)},
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if self.reasoning_effort:
            payload["reasoning_effort"] = self.reasoning_effort
        payload.update(self.extra_body)

        resp = requests.post(f"{self.base_url}/v1/chat/completions", json=payload,
                             timeout=self.timeout)
        resp.raise_for_status()
        content = resp.json()["choices"][0]["message"]["content"]
        return content, self._parse_open(content, vocabulary, limit)

    def choose(self, prompt: str, options: list[str],
               context: dict | None = None) -> list[TTPProposal]:
        """Pick ONE option for a caller-built `prompt` (the deception catalogue).

        The prompt is used VERBATIM as the user message — unlike `propose`, which wraps its
        argument in `build_prompt` as an attacker command. That wrapping was the defect:
        the planner's prompt went in as a "command", the model answered an ATT&CK question,
        every action came back at confidence 0, and `SLMPlanner` silently returned the
        policy's decision while the dashboard claimed an SLM planner was driving.
        """
        if not prompt or not options:
            return []
        content, proposals = self._choose_once(prompt, options, context)
        self.last_raw = content
        return proposals

    def _choose_once(self, prompt: str, options: list[str],
                     context: dict | None) -> tuple[str, list[TTPProposal]]:
        """One choice call. Thread-safe: no shared state, returns the raw reply."""
        payload: dict = {
            "messages": [
                {"role": "system", "content": _CHOOSE_SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if self.reasoning_effort:
            payload["reasoning_effort"] = self.reasoning_effort
        payload.update(self.extra_body)

        resp = requests.post(f"{self.base_url}/v1/chat/completions", json=payload,
                             timeout=self.timeout)
        resp.raise_for_status()
        content = resp.json()["choices"][0]["message"]["content"]
        # `_parse_named`, NOT `_parse`: the catalogue bound belongs to the CALLER (the
        # planner knows the catalogue), and the caller must be able to tell "the model named
        # nothing" apart from "the model named something outside the catalogue".
        return content, self._parse_named(content)

    def _parse_named(self, content: str) -> list[TTPProposal]:
        """Every option the model NAMED, in order — no allow-list, no back-fill, no gate.

        `_parse` cannot serve the choice role: it filters to an allow-list and appends every
        omitted candidate at confidence 0, so its output ALWAYS looks like a full ranking and
        "named nothing" is indistinguishable from "named nine things badly".

        Two other deliberate differences from `_parse`, both measured on the live rig:

        * No confidence floor. `_parse`'s consumer re-ranks a supplied set, where 0 means
          "not ranked"; here the model answers with ONE key plus a rationale, and a small
          model routinely reports a correct choice with `confidence: 0.0`. Measured:
          `expose_credential_store` chosen for `cat /etc/shadow` with confidence 0.0 —
          gating on confidence threw away the right answer and fell back to the policy.
          The rationale, not the number, is the evidence that the model answered.
        * An invented id is RETURNED, not dropped, so the caller can report it as a
          hallucination instead of silently treating it as silence.
        """
        out: list[TTPProposal] = []
        seen: set[str] = set()
        for item in extract_proposals(content):
            tid = str(item.get("technique_id", "")).strip()
            if not tid or tid in seen:
                continue
            seen.add(tid)
            try:
                conf = float(item.get("confidence", 0.0))
            except (TypeError, ValueError):
                conf = 0.0
            out.append(TTPProposal(
                technique_id=tid,
                confidence=max(0.0, min(1.0, conf)),
                rationale=(item.get("rationale") or "")[:300] or None,
                source="llm-choose",
            ))
        return out

    def _parse_open(self, content: str, vocabulary: set[str] | None,
                    limit: int) -> list[TTPProposal]:
        proposals: list[TTPProposal] = []
        seen: set[str] = set()
        for item in extract_proposals(content):
            tid = str(item.get("technique_id", "")).strip().upper()
            if not tid or tid in seen:
                continue
            if vocabulary is not None and tid not in vocabulary:
                continue                     # not a real technique — dropped, not counted
            seen.add(tid)
            try:
                conf = float(item.get("confidence", 0.0))
            except (TypeError, ValueError):
                conf = 0.0
            proposals.append(TTPProposal(
                technique_id=tid,
                confidence=max(0.0, min(1.0, conf)),
                rationale=(item.get("rationale") or "")[:300] or None,
                source="llm-open",
            ))
            if len(proposals) >= limit:
                break
        return proposals

    def _parse(self, content: str, candidates: list[str],
               context: dict | None) -> list[TTPProposal]:
        names = (context or {}).get("technique_names") or {}
        allowed = set(candidates)
        proposals: list[TTPProposal] = []
        seen: set[str] = set()
        for item in extract_proposals(content):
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

    def _open_key(self, command: str, limit: int) -> str:
        return json.dumps(["open", self.name, command, limit], ensure_ascii=False)

    def prefetch_open(self, commands: list[str], vocabulary: set[str] | None = None,
                      limit: int = 8, workers: int = 8) -> int:
        """Fill the open-recall cache CONCURRENTLY; `propose_open` then replays it.

        WHY THIS EXISTS. The model's COMPUTE is fast — measured `eval_duration` 0.3 s for a
        23-token reply — but one sequential HTTP request to Ollama costs ~5 s of wall time
        on this host, so per-request overhead dominates by ~15x. Eight concurrent requests
        cut the per-call cost to ~1.1 s (measured), the difference between a 393-command
        sweep taking ~33 minutes and taking ~7. The ANSWERS ARE IDENTICAL — same prompt,
        same `temperature=0`, same parser; only the transport is parallel. The latency a
        single-command deployment actually sees is measured SEPARATELY and reported as
        such, because a concurrent throughput figure would flatter it.
        """
        inner = getattr(self.inner, "_open_once", None)
        todo = [c for c in dict.fromkeys(commands)
                if c and self._open_key(c, limit) not in self._cache]
        if not todo or inner is None:
            return 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outs = list(pool.map(lambda c: inner(c, vocabulary, limit), todo))
        for command, (raw, proposals) in zip(todo, outs):
            self._cache[self._open_key(command, limit)] = {
                "raw": raw, "proposals": [p.as_dict() for p in proposals]}
        # Each prefilled entry WAS a model request — count it, exactly like the
        # single-call path in `propose`. Without this the stats under-count every
        # prefetch-driven run to model_calls=0, which the gate (rightly) reads as
        # "the model was never queried". That false negative made gate 89 fail on a
        # run that had spent 1899 s of real inference filling the cache.
        self.misses += len(todo)
        self.flush()
        return len(todo)

    def prefetch_rerank(self, calls: list[tuple[str, list[str], dict | None]],
                        workers: int = 8) -> int:
        """The same concurrent fill for the re-rank path. `calls` are (cmd, cands, ctx)."""
        inner = getattr(self.inner, "_rerank_once", None)
        todo = [(c, list(cands), ctx) for c, cands, ctx in calls
                if c and cands and self._key(self.name, c, list(cands)) not in self._cache]
        if not todo or inner is None:
            return 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            outs = list(pool.map(lambda t: inner(t[0], t[1], t[2]), todo))
        for (command, candidates, _ctx), (raw, proposals) in zip(todo, outs):
            self._cache[self._key(self.name, command, candidates)] = {
                "raw": raw, "proposals": [p.as_dict() for p in proposals]}
        self.misses += len(todo)   # same accounting as prefetch_open
        self.flush()
        return len(todo)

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

    def propose_open(self, command: str, vocabulary: set[str] | None = None,
                     limit: int = 8, context: dict | None = None) -> list[TTPProposal]:
        """Memoised open recall. Cached on (name, command, limit).

        The vocabulary is NOT part of the key: it is a validity filter applied to the
        model's answer, not an input to the model, so the same question has the same
        answer whether the filter is the full active set or a closed one. Putting it in
        the key would re-query the model once per label-space condition for no reason.
        """
        if not command:
            return []
        key = self._open_key(command, limit)
        cached = self._cache.get(key)
        if cached is not None:
            self.hits += 1
            stored = cached["proposals"] if isinstance(cached, dict) else cached
            return [TTPProposal(**p) for p in stored]
        self.misses += 1
        proposals = self.inner.propose_open(command, vocabulary, limit, context)
        self._cache[key] = {
            "raw": getattr(self.inner, "last_raw", None),
            "proposals": [p.as_dict() for p in proposals],
        }
        self.flush()
        return proposals

    def choose(self, prompt: str, options: list[str],
               context: dict | None = None) -> list[TTPProposal]:
        """Memoised deception choice. Cached on (name:choose, prompt, options).

        The `:choose` suffix keeps this namespace separate from the ATT&CK re-rank path —
        the two send different system prompts, so the same text must not collide in the
        cache. The prompt is part of the key because it carries the verdict and the
        surviving candidates, which is exactly what changes the answer.
        """
        if not prompt or not options:
            return []
        key = self._key(f"{self.name}:choose", prompt, list(options))
        cached = self._cache.get(key)
        if cached is not None:
            self.hits += 1
            stored = cached["proposals"] if isinstance(cached, dict) else cached
            return [TTPProposal(**p) for p in stored]
        self.misses += 1
        proposals = self.inner.choose(prompt, options, context)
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
