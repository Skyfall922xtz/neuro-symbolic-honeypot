"""Task 3.2 / gate — verify the Reasoner interface, stub, and client.

The gate NEVER starts a model server. It asserts that the client only ever CONNECTS,
and that the whole pipeline works on the stub.

Usage:
    python scripts/25_verify_task_3_2.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.reasoning.reasoner import (  # noqa: E402
    DEFAULT_MAX_TOKENS,
    LlamaServerReasoner,
    Reasoner,
    StubReasoner,
    build_prompt,
    extract_json,
    get_reasoner,
)

DEAD_URL = "http://127.0.0.1:9"


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    # --- interface ---
    add(issubclass(StubReasoner, Reasoner), "StubReasoner implements the Reasoner interface")
    add(issubclass(LlamaServerReasoner, Reasoner), "LlamaServerReasoner implements the interface")
    add(StubReasoner().is_available(), "stub is always available")

    # --- stub behaviour ---
    stub = StubReasoner()
    out = stub.propose("sudo -l", ["T1548", "T1059", "T1082"],
                       {"memberships": {"T1548": 0.75, "T1082": 0.25}})
    add([p.technique_id for p in out] == ["T1548", "T1082", "T1059"],
        "stub ranks by granular membership", str([p.technique_id for p in out]))
    add(out[0].confidence == 0.75, "stub carries membership through as confidence")
    add(len(out) == 3, "stub is total (drops no candidate)")
    add([p.technique_id for p in stub.propose("x", ["T2", "T1"])]
        == [p.technique_id for p in stub.propose("x", ["T2", "T1"])],
        "stub is deterministic")

    # --- the client only connects; it must not launch anything ---
    llm = LlamaServerReasoner(base_url=DEAD_URL)
    add(llm.is_available() is False, "client reports unavailable when nothing is listening")
    add(llm.propose("x", []) == [], "client short-circuits on empty candidates (no call)")
    add(llm.max_tokens >= 16384,
        "client max_tokens respects the model's reasoning-budget quirk",
        f"{llm.max_tokens} (default {DEFAULT_MAX_TOKENS})")

    # --- model output handling ---
    parsed = llm._parse(
        '```json\n{"ranked":[{"technique_id":"T9999","confidence":0.9},'
        '{"technique_id":"T1059","confidence":0.8}]}\n```',
        ["T1059", "T1082"], {},
    )
    ids = [p.technique_id for p in parsed]
    add("T9999" not in ids, "invented technique ids are rejected", str(ids))
    add(ids == ["T1059", "T1082"], "omitted candidates are appended, never dropped", str(ids))
    add(llm._parse('{"ranked":[{"technique_id":"T1","confidence":9}]}', ["T1"], {})[0].confidence == 1.0,
        "confidence is clamped to [0,1]")
    add([p.technique_id for p in llm._parse("garbage", ["T1", "T2"], {})] == ["T1", "T2"],
        "unparseable reply degrades gracefully to candidates")

    # --- prompt + json helpers ---
    p = build_prompt("sudo -l", ["T1548"], {"technique_names": {"T1548": "Abuse Elevation"}})
    add("sudo -l" in p and "T1548" in p, "prompt carries the command and candidates")
    add(extract_json('```json\n{"ranked":[]}\n```') == {"ranked": []},
        "extract_json tolerates markdown fences")
    add(extract_json("nope") is None, "extract_json returns None on garbage")

    # --- factory falls back safely ---
    add(isinstance(get_reasoner("stub"), StubReasoner), "get_reasoner('stub') returns the stub")
    # 'auto' must pick the server when one is listening and the stub when none is.
    # (The Bonsai server may or may not be running when this gate executes.)
    llm_up = LlamaServerReasoner().is_available()
    auto = get_reasoner("auto")
    expected = LlamaServerReasoner if llm_up else StubReasoner
    add(isinstance(auto, expected),
        "get_reasoner('auto') picks the server if listening, else the stub",
        f"server {'up' if llm_up else 'down'} -> {auto.name}")

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(n) for _, n, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 3.2 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
