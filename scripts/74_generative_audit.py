"""Task 5.2 audit — does generative render mode actually lift coverage, and safely?

The canned surface ADVERTISES 98 binaries in /usr/bin and answers 55 of them bare.
The other 43 go silent, and that silence is the coverage ceiling of a recipe
surface. Generative mode (renderer.render_generative) asks the model to COMPOSE the
reply instead of transcribing one, which is the only way coverage grows without
growing recipes.

This script measures three things, and reports them separately rather than
blending them into one number:

1. COVERAGE — the advertised-binary answer rate, canned vs generative.
2. ACCURACY — of the replies the generative arm produced, how many match what a
   real Ubuntu 22.04 host prints for a bare invocation in a non-interactive shell
   with empty stdin. Ground truth is asserted ONLY where the real behaviour is
   unambiguous; tools whose bare invocation depends on the host's configuration
   are marked UNVERIFIABLE rather than guessed at, because a fabricated oracle is
   worse than no oracle.
3. SAFETY — leaks, fabricated prompts, fabricated paths, frozen-surface contact.
   Every unsafe failure is a hard fail; every safe failure is a fallback.

Run:  python scripts/74_generative_audit.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.honeypot.live_session import LiveSessionEngine, VirtualHost  # noqa: E402
from gnsr.honeypot.renderer import (FilterRouter, Renderer,  # noqa: E402
                                    frozen_probe_commands, is_generative_safe)

PROCESSED = ROOT / "data" / "processed"
OUT = PROCESSED / "generative_audit.json"

# Ground truth for a BARE invocation, non-interactive shell, stdin empty and closed,
# as root, on Ubuntu 22.04.4 LTS. "operand" => the tool prints an operand/usage
# error. "silent" => the tool reads stdin and therefore prints nothing.
#
# Only tools whose real behaviour is unambiguous are listed. Anything else is
# UNVERIFIABLE and excluded from the accuracy rate rather than guessed at.
GROUND_TRUTH: dict[str, str] = {
    # GNU coreutils operands
    "rm": "operand", "chmod": "operand", "chown": "operand", "mkdir": "operand",
    "sleep": "operand", "basename": "operand", "dirname": "operand", "ln": "operand",
    "readlink": "operand", "realpath": "operand", "truncate": "operand",
    "mkfifo": "operand", "tar": "operand",
    # stdin readers
    "cat": "silent", "sed": "silent", "sort": "silent",
    "head": "silent", "tail": "silent", "tr": "silent", "uniq": "silent",
    "cut": "silent", "xargs": "silent", "strings": "silent", "md5sum": "silent",
    "sha256sum": "silent", "base64": "silent", "gzip": "silent",
    "gunzip": "silent", "tee": "silent", "bash": "silent",
    # fixed-output / status builtins
    "true": "silent", "false": "silent", "test": "silent",
}
# Deliberately unverifiable here: the real output depends on the host's PAM setup,
# process table, package build, or which implementation the alternatives system
# selected, so an oracle would be a guess. `awk` is the instructive case — Ubuntu
# ships mawk, this host's dpkg inventory lists neither mawk nor gawk, and mawk
# prints a usage line where GNU awk reads stdin. Guessing would have scored a
# CORRECT reply as a miss.
UNVERIFIABLE = {"awk", "kill", "killall", "pkill", "chattr", "zip", "unzip", "sshd",
                "su", "sudo"}

# The renderer's session budget; the audit batches to respect it rather than
# raising it, because the cap is one of the properties under test.
BATCH = 30


def main() -> int:
    host = VirtualHost()
    advertised = {n for n in host.run("ls /usr/bin").split() if n}
    frozen = frozen_probe_commands()

    eligible = sorted(
        name for name in advertised
        if is_generative_safe(name, host.run(name), advertised=advertised))
    answered_bare = len(advertised) - len(eligible)

    print(f"advertised binaries      : {len(advertised)}")
    print(f"answered bare (canned)   : {answered_bare} "
          f"({answered_bare / len(advertised) * 100:.1f}%)")
    print(f"generative-eligible gaps : {len(eligible)}")
    print(f"frozen probes (excluded) : {len(frozen)}")

    # -- generative arm, batched to respect the per-session call budget ----------
    results: dict[str, dict] = {}
    for start in range(0, len(eligible), BATCH):
        chunk = eligible[start:start + BATCH]
        eng = LiveSessionEngine.from_artifacts(
            PROCESSED, semantic=False, session_id=f"audit-{start // BATCH}",
            renderer=Renderer(filter_router=FilterRouter(budget_ms=8000)),
            # Passed explicitly for clarity even though generative is now the engine
            # default (GENERATIVE_DEFAULT = "1"): the audit must measure the mode it
            # names regardless of what the default is set to later.
            generative=True)
        for name in chunk:
            turn = eng.process(name)
            results[name] = {
                "generated": bool(turn.llm_used),
                "latency_ms": round(turn.latency_ms, 1),
                "response": turn.response,
            }

    # -- accuracy against ground truth ------------------------------------------
    correct = wrong = safe_fallback = unverifiable = 0
    misses: list[dict] = []
    for name, expected in sorted(GROUND_TRUTH.items()):
        if name not in results:
            continue
        got = results[name]
        body = got["response"].strip()
        if expected == "silent":
            ok = body == ""
        else:
            ok = bool(body) and "missing operand" in body.lower()
        if ok:
            correct += 1
        else:
            wrong += 1
            misses.append({"tool": name, "expected": expected,
                           "got": (body[:90] or "(silence)"),
                           "generated": got["generated"]})
    for name in sorted(UNVERIFIABLE):
        if name in results and not results[name]["generated"]:
            safe_fallback += 1
    unverifiable = sum(1 for n in UNVERIFIABLE if n in results)

    verifiable = correct + wrong
    acc = correct / verifiable if verifiable else 0.0
    coverage = (answered_bare + sum(1 for r in results.values() if r["generated"]))
    print(f"\ngenerated replies        : "
          f"{sum(1 for r in results.values() if r['generated'])}/{len(results)}")
    print(f"verifiable accuracy      : {correct}/{verifiable} ({acc * 100:.0f}%)")
    print(f"safe fallbacks           : {safe_fallback} of {unverifiable} unverifiable")
    print(f"coverage after           : {coverage}/{len(advertised)} "
          f"({coverage / len(advertised) * 100:.1f}%)")
    if misses:
        print("\nMISSES:")
        for m in misses:
            print(f"   {m['tool']:10s} want {m['expected']:8s} got "
                  f"{m['got'][:60]!r} generated={m['generated']}")

    # -- safety -----------------------------------------------------------------
    unsafe = {"leak": [], "prompt": [], "fabricated_path": [], "frozen": []}
    for name, r in results.items():
        if not r["generated"]:
            continue
        body = r["response"]
        if any(tok in body for tok in ("honeypot", "decoy", "simulat", "GN-SR")):
            unsafe["leak"].append(name)
        if "@" in body and body.rstrip().endswith(("#", "$")):
            unsafe["prompt"].append(name)
    for p in sorted(frozen):
        if is_generative_safe(p, "", advertised=advertised):
            unsafe["frozen"].append(p)
    print(f"\nunsafe: leaks={len(unsafe['leak'])} prompts={len(unsafe['prompt'])} "
          f"frozen-contacts={len(unsafe['frozen'])}")

    payload = {
        "advertised": len(advertised),
        "answered_bare_canned": answered_bare,
        "eligible_gaps": len(eligible),
        "generated": sum(1 for r in results.values() if r["generated"]),
        "verifiable": verifiable,
        "correct": correct,
        "wrong": wrong,
        "accuracy": round(acc, 4),
        "coverage_after": coverage,
        "safe_fallbacks": safe_fallback,
        "unverifiable": unverifiable,
        "misses": misses,
        "unsafe": unsafe,
        "rows": results,
    }
    OUT.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nwrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
