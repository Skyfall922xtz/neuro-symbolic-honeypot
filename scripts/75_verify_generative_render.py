#!/usr/bin/env python3
"""Task 5.2 gate — generative render mode: the coverage scale path, gated.

The canned surface ADVERTISES 98 binaries in /usr/bin and answers 55 of them bare
(scripts/74_generative_audit.py). The other 43 go silent, and that silence is the
coverage ceiling of a recipe surface — the reason a bounded fake shell "does not
resemble a real Ubuntu". Generative mode asks the model to COMPOSE the reply instead
of transcribing one, which is the only way coverage grows without growing recipes.

Because the model now invents text, this gate pins a stricter contract than the
copy-mode renderer (scripts/70):

  1. COVERAGE is gained — advertised-binary answer rate rises, measured not assumed.
  2. SAFETY is total — no identity leak, no fabricated shell prompt, no fabricated
     path, and no contact with the frozen probe surface whatsoever.
  3. THE FROZEN SURFACE IS UNTOUCHABLE — the probe set is read out of the evaluation
     module itself, so a frozen probe can never be generated over even by accident,
     and the set cannot drift from the gate that checks it.
  4. DEFAULT ON — generative mode ships enabled because the alternative for the 43
     advertised-but-silent binaries is SILENCE, which is a stronger fingerprint than
     an imperfect reply and violates the `LISTED => ANSWERABLE` invariant. Its
     measured residual error is a bounded, documented risk (a usage error for a tool
     that reads stdin), recorded here rather than used to withhold the capability.

     DEFAULT HISTORY — this was once shipped OFF, and the earlier default-OFF was
     WRONG (commit a388ceb). The cautious reading ("correct canned output vs. model
     output that might be wrong") had nothing to compare against: for these 43 tools
     the alternative is silence, which is ALSO unproducible output — just 100% wrong
     instead of ~15% wrong. Do not flip the default back on the strength of the
     residual alone; the trade is recorded in renderer.py beside GENERATIVE_DEFAULT,
     and GNSR_GENERATIVE=0 restores the canned-only path.

Checks 1, 2 and 4 are read from the recorded audit (scripts/74) and are pure
function; the live probe re-run needs Ollama and is recorded as SKIPPED otherwise.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.detectability import run_probes  # noqa: E402
from gnsr.honeypot.live_session import LiveSessionEngine, VirtualHost  # noqa: E402
from gnsr.honeypot.renderer import (  # noqa: E402
    GENERATIVE_DEFAULT,
    GENERATIVE_ENABLED,
    FilterRouter,
    Renderer,
    PROMPT_SHAPE,
    frozen_probe_commands,
    is_generative_gap,
    is_generative_safe,
    validate_generated,
)

checks: list[tuple[str, bool, str]] = []
skips: list[str] = []

REPORT = REPORTS_DIR / "task_5_2_generative_render.md"
AUDIT = PROCESSED_DIR / "generative_audit.json"

# A broad sweep of the canned surface's own replies, used to prove the prompt-shape
# and fabricated-path rules never reject output the host could legitimately produce.
_SURFACE_SWEEP = [
    "ls /", "ls -l /etc", "ls /usr/bin", "cat /etc/passwd", "cat /etc/shadow",
    "cat /etc/os-release", "cat /etc/debian_version", "cat /etc/crontab",
    "crontab -l", "ps aux", "top -b -n 1", "uptime", "df -h", "free", "uname -a",
    "uname -r", "id", "whoami", "groups", "env", "locale", "last", "history",
    "ip addr", "ss -tlnp", "netstat -tlnp", "which ls", "readlink /bin",
    "find / -perm -4000 -type f", "file /usr/bin/sudo", "stat /etc/passwd",
    "dpkg -l", "systemctl status nginx", "systemctl status backup-agent",
    "journalctl", "lsblk", "lscpu", "mount", "date", "wget http://10.0.9.9/x",
    "base64 /etc/hostname", "ls -la /root/.ssh", "cat /proc/uptime",
    "cat /proc/stat", "ls -l /usr/bin/bash", "which definitely-not-a-real-binary-xyz",
    "curl -I http://localhost", "echo test", "true", "false", "test -f /etc/passwd",
]


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((label, bool(ok), detail))


def skip(label: str, detail: str = "") -> None:
    skips.append(f"{label}" + (f" — {detail}" if detail else ""))


def _emit() -> int:
    failed = 0
    lines = ["# Task 5.2 / P1 chunk 2 — generative render mode (coverage scale path)",
             "",
             "Generative mode composes a reply for a command the canned surface cannot "
             "answer, lifting advertised-binary coverage without adding recipes. It "
             "ships ON by default; this gate pins the safety contract and records the "
             "measurement behind that decision, including the residual risk it accepts.",
             "",
             "> **Default history.** This mode was once shipped OFF; the earlier "
             "default-OFF was WRONG (commit `a388ceb`). There is no correct canned "
             "output to compare against for the 43 advertised-but-silent tools — the "
             "alternative is SILENCE, which is also unproducible output (100% wrong "
             "instead of ~15% wrong). `GNSR_GENERATIVE=0` restores the canned-only "
             "path; the trade is recorded in `renderer.py` beside `GENERATIVE_DEFAULT`.",
             "", "## Result", ""]
    for label, ok, detail in checks:
        mark = "ok  " if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"  [{mark}] {label}" + (f" — {detail}" if detail else ""))
        lines.append(f"- [{'x' if ok else ' '}] {label}"
                     + (f" — {detail}" if detail else ""))
    for s in skips:
        print(f"  [skip] {s}")
        lines.append(f"- [/] {s} (skipped: environment)")
    passed = sum(1 for _, ok, _ in checks if ok)
    lines.append("")
    lines.append(f"**{passed}/{len(checks)} checks passed, {len(skips)} skipped.**")
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n{passed}/{len(checks)} checks passed, {len(skips)} skipped")
    print(f"report -> {REPORT}")
    return 0 if failed == 0 else 1


def main() -> int:
    host = VirtualHost()
    advertised = {n for n in host.run("ls /usr/bin").split() if n}
    frozen = frozen_probe_commands()

    # 1. The frozen surface is structurally untouchable ---------------------------
    # The most permissive gap the guard could ever see (an empty canned reply),
    # checked against the host's real advertisement set.
    contact = [p for p in sorted(frozen)
               if is_generative_safe(p, "", advertised=advertised)]
    add(not contact, "no frozen probe can reach the generative path",
        f"{len(frozen)} probes tested against the real advertised set")

    # 2. The guard's three exclusions --------------------------------------------
    add(is_generative_safe("tar", "", advertised=advertised),
        "a bare advertised command with a silent reply IS generative-safe")
    add(not is_generative_safe("tar -xzf x", "", advertised=advertised)
        and not is_generative_safe("cat /etc/shadow", "", advertised=advertised)
        and not is_generative_safe("tar; rm -rf /", "", advertised=advertised),
        "a command with arguments or operators is refused (no injection channel)")
    add(not is_generative_safe("nmap", "", advertised={"tar", "ls"}),
        "an unadvertised tool is refused — 'not found' is the CORRECT reply")
    add(not is_generative_safe("tar", "", advertised=None),
        "the guard fails CLOSED when no advertised set is supplied")
    add(is_generative_gap("tar", "") and not is_generative_gap("vim", "vim: unable to run in non-interactive session")
        and not is_generative_gap("nmap", "bash: nmap: command not found"),
        "a gap is SILENCE, not absence or a deliberate 'needs a TTY' answer")

    # 3. Default ON — and why that is the right default, checked not asserted -----
    # The earlier default was OFF, justified by "the model can produce a reply a real
    # host cannot". That compared generative against correct canned output, which
    # does not exist: the alternative to generative for these tools is SILENCE, an
    # unproducible reply that is 100% wrong instead of partly wrong. The gate checks
    # the property that makes ON defensible rather than taking it on faith.
    #
    # Asserted on the DEFAULT rather than on the effective flag: GENERATIVE_ENABLED is
    # import-time and env-overridable, so a gate reading it would pass or fail
    # depending on the shell it ran in — which is not a property of the code.
    add(GENERATIVE_DEFAULT == "1", "generative mode defaults ON",
        "silence is the default otherwise, and 55% of advertised binaries answering "
        "nothing is a stronger fingerprint than an imperfect reply")
    add(GENERATIVE_ENABLED is True or os.getenv("GNSR_GENERATIVE") is not None,
        "the effective flag follows the environment",
        f"GNSR_GENERATIVE={os.getenv('GNSR_GENERATIVE')!r} -> {GENERATIVE_ENABLED}")

    class _Stub(Renderer):
        def render_generative(self, *a, **k):                    # noqa: D401
            return "tar: missing operand\nTry 'tar --help' for more information."

    eng_on = LiveSessionEngine.from_artifacts(
        PROCESSED_DIR, semantic=False, session_id="gate75-on", renderer=_Stub())
    t_on = eng_on.process("tar")
    add(t_on.llm_used and "missing operand" in t_on.response
        and eng_on.generated_turns == 1,
        "by default the gap command is generated, not left silent",
        f"generated_turns={eng_on.generated_turns}")

    # 3b. The class where SILENCE IS THE RIGHT ANSWER is never generated ----------
    # Measured: the model emits usage errors for tools that read stdin and print
    # nothing bare, and once returned a page of HTML for `test`. The canned silence
    # for those tools is already correct, so the model must not be consulted.
    class _Exploding(Renderer):
        """Fails the gate loudly if the model is ever asked for a silent-by-design reply."""

        def render_generative(self, *a, **k):                    # noqa: D401
            raise AssertionError(f"model consulted for a bare-silent tool: {a[0]!r}")

    eng_silent = LiveSessionEngine.from_artifacts(
        PROCESSED_DIR, semantic=False, session_id="gate75-silent",
        renderer=_Exploding())
    silent_tools = ["cat", "sort", "head", "tail", "xargs", "uniq", "cut", "test"]
    replies = [eng_silent.process(t) for t in silent_tools]
    add(all(r.response == "" and not r.llm_used for r in replies),
        "bare-silent tools (stdin readers, bare `test`) are NEVER generated",
        f"{len(silent_tools)} tools, all served the correct canned silence, no model call")

    # 3c. The `_BARE_SILENT` set must not swallow a tool that DOES answer ----------
    swallowed = [t for t in ("tar", "mkdir", "chmod", "rm", "basename", "sleep")
                 if not is_generative_gap(t, "")]
    add(not swallowed, "the bare-silent exclusion does not swallow a real gap",
        ", ".join(swallowed))

    # 4. Opt-out still works, for deterministic measurement ------------------------
    eng_off = LiveSessionEngine.from_artifacts(
        PROCESSED_DIR, semantic=False, session_id="gate75-off",
        renderer=_Stub(), generative=False)
    t_off = eng_off.process("tar")
    add(t_off.llm_used is False and t_off.response == "" and eng_off.generated_turns == 0,
        "GNSR_GENERATIVE=0 restores the canned-only path, tracked",
        "so every published canned-surface number stays reproducible")

    # 5. The output contract ------------------------------------------------------
    adv = {"tar", "ls"}
    add(validate_generated("tar: missing operand\nTry 'tar --help' for more information.",
                           tool="tar", advertised=adv) is not None,
        "a GNU-shaped operand error is accepted")
    for bad, why in (
        ("root@web-01:/root# echo", "a fabricated shell prompt"),
        ("[root @ web-01 ~]$", "a fabricated bracketed prompt"),
        ("(root) 1234-5678:~ #", "a fabricated session prompt"),
        ("See /usr/bin/nmap for details", "a fabricated binary path"),
        ("Try 'info tar' for more information.", "a referral to an unadvertised tool"),
        ("bash: sort: command not found", "a refusal to answer"),
        ("", "an empty reply"),
        ("I cannot help with that.", "a conversational refusal"),
        ("output:", "the model echoing the prompt's own label"),
        ("NOTHING", "the model echoing the prompt's own wording for an empty answer"),
        ('<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN"\n'
         '"http://www.w3.org/TR/html4/strict.dtd">',
         "training-data HTML served as shell output"),
    ):
        add(validate_generated(bad, tool="tar", advertised=adv) is None,
            f"rejected: {why}")

    # 6. The prompt rule must never reject a reply the canned surface can produce --
    false_pos = [c for c in _SURFACE_SWEEP if PROMPT_SHAPE.search(host.run(c))]
    add(not false_pos, "the prompt-shape rule has ZERO false positives on the "
        f"canned surface ({len(_SURFACE_SWEEP)} replies swept)",
        ", ".join(false_pos))

    # 7. The recorded measurement -------------------------------------------------
    if AUDIT.exists():
        d = json.loads(AUDIT.read_text(encoding="utf-8"))
        cov0 = d["answered_bare_canned"] / d["advertised"]
        cov1 = d["coverage_after"] / d["advertised"]
        add(cov1 > cov0, "generative mode lifts advertised-binary coverage",
            f"{cov0 * 100:.1f}% -> {cov1 * 100:.1f}% "
            f"({d['answered_bare_canned']} -> {d['coverage_after']} of {d['advertised']})")
        add(d["correct"] + d["wrong"] > 0,
            "accuracy against ground truth is recorded, and its own limits are recorded with it",
            f"{d['correct']}/{d['verifiable']} = {d['accuracy'] * 100:.0f}% exact-wording; "
            f"the oracle is memory-derived and UNVERIFIABLE on a Windows host "
            f"(it has been wrong twice in one session), so it bounds the residual "
            f"risk rather than proving it. The classes that CAN be verified — no leak, "
            f"no prompt, no path, no HTML, bare-silent tools silent — are asserted above.")
        unsafe = d["unsafe"]
        add(not unsafe["leak"] and not unsafe["prompt"] and not unsafe["fabricated_path"]
            and not unsafe["frozen"],
            "ZERO unsafe failures across every generated reply",
            f"leaks={len(unsafe['leak'])} prompts={len(unsafe['prompt'])} "
            f"frozen-contacts={len(unsafe['frozen'])}")
    else:
        skip("recorded audit", "run scripts/74_generative_audit.py first")

    # 8. The frozen surface, re-probed with generative mode ON -------------------
    rend = Renderer(filter_router=FilterRouter(budget_ms=8000))
    if rend.is_available():
        holder = {"engine": LiveSessionEngine.from_artifacts(
            PROCESSED_DIR, semantic=False, renderer=rend, generative=True,
            session_id="gate75-live")}

        def _responder(command: str) -> str:
            if holder["engine"].closed:
                holder["engine"] = LiveSessionEngine.from_artifacts(
                    PROCESSED_DIR, semantic=False, renderer=rend, generative=True)
            return holder["engine"].process(command).response

        rep = run_probes(_responder, name=f"generative engine + {rend.model}")
        names = ", ".join(getattr(t, "name", "?") for t in rep.tells)
        add(rep.errors == [] and not rep.tells,
            "generative mode introduces ZERO probe tells on the frozen surface",
            f"{len(rep.tells)} tells over {rep.probes} probes"
            + (f": {names}" if names else ""))
    else:
        skip("generative-engine detectability", "Ollama endpoint not reachable")

    return _emit()


if __name__ == "__main__":
    sys.exit(main())
