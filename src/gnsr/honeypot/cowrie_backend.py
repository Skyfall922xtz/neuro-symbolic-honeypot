"""GNSR backend for Cowrie — the same adaptive shell, on the reference honeypot.

WHY THIS EXISTS
---------------
Task 4.9 measured stock Cowrie as the static baseline: 100% deterministic, 0%
adaptive. That establishes the comparison point, but it compares two *different
systems*. This puts the GNSR policy INSIDE Cowrie, so the comparison becomes
"Cowrie alone" vs "Cowrie + GNSR" on the same server, the same emulated
filesystem, the same session machinery — one variable.

HOW IT PLUGS IN
---------------
Cowrie's `shell/protocol.py` hardcodes `honeypot.HoneyPotShell(self)` (lines 402
and 471) and this version exposes no `shell_class` config hook, so there is no
supported extension point. `install()` therefore swaps the module attribute
before `twistd` starts. `protocol.py` looks the name up at call time
(`honeypot.HoneyPotShell(...)`), so patching the module attribute is enough.

The override is deliberately narrow: it intercepts `lineReceived`, answers from
the GNSR engine, and then calls Cowrie's own `showPrompt()`. Everything else —
the SSH transport, the PTY, the event log, the prompt format, the session
lifecycle — is untouched Cowrie. If the engine is unavailable for any reason the
shell falls back to `super().lineReceived(line)`, so a broken engine degrades to
stock Cowrie rather than to a dead session.

WHAT IT DOES NOT DO
-------------------
The GNSR engine does not execute anything, and neither does this. Submitted
commands are treated as data, exactly as in the standalone honeypot.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

# Cowrie's default shell name, used in the fallback error path.
_FALLBACK_NAME = "bash"


def build_shell_class(
    base: type,
    engine_factory: Callable[[], Any],
    *,
    max_turns: int = 200,
    banner: str | None = None,
) -> type:
    """Build a Cowrie shell class that answers from the GNSR engine.

    ``base`` is injected rather than imported so this module can be tested
    without Cowrie installed — the tests pass a minimal stand-in.
    """

    class GNSRSessionShell(base):  # type: ignore[misc, valid-type]
        """A Cowrie shell whose responses come from `LiveSessionEngine`."""

        def __init__(self, protocol: Any, interactive: bool = True,
                     reads_stdin: bool = False) -> None:
            super().__init__(protocol, interactive=interactive, reads_stdin=reads_stdin)
            self._gnsr_engine: Any = None
            self._gnsr_broken = False
            self._gnsr_turns = 0

        # -- engine ---------------------------------------------------------
        def _engine(self) -> Any:
            """The per-session engine, created on first use.

            Deferred rather than built in `__init__` because loading the artifacts
            takes a moment and most connections never submit a command. A failure
            is remembered so one broken load does not retry on every keystroke.
            """
            if self._gnsr_engine is None and not self._gnsr_broken:
                try:
                    self._gnsr_engine = engine_factory()
                except Exception:  # pragma: no cover - depends on the environment
                    self._gnsr_broken = True
                    self._log.failure("GNSR engine unavailable; falling back to stock shell")
            return self._gnsr_engine

        # -- output ---------------------------------------------------------
        def _emit(self, text: str) -> None:
            """Write to the client the way Cowrie's SHELL writes.

            The shell writes through `protocol.terminal.write(bytes)` — see
            `HoneyPotShell.showPrompt` (honeypot.py:1134) and `handle_CTRL_C`. That is a
            different channel from `HoneyPotCommand.write`, which resolves its writer from
            `protocol.pp`. The shell protocol has neither `outReceived` nor `transport`,
            so the two earlier attempts here raised AttributeError on the first command and
            killed the session. `
` is passed through: the terminal does the translation,
            which is why `handle_CTRL_C` can write a bare `b"
"`.
            """
            self.protocol.terminal.write(text.encode("utf-8"))

        def _emit_telemetry(self, turn: Any) -> None:
            """The operator view, matching the standalone adapter's format."""
            ttp = f"{turn.ttp} {turn.ttp_name}" if getattr(turn, "ttp", None) else "-"
            self._emit(
                f"[intent] tactic={turn.tactic_label or '-'} "
                f"conf={turn.intent_confidence:.2f} margin={turn.intent_margin:.2f} "
                f"support={turn.intent_support} phase_age={turn.phase_age} "
                f"transitions={turn.tactic_transitions} "
                f"| session estimate: {turn.session_tactic or '-'}\n"
            )
            self._emit(
                f"[defender] action={turn.action} mode={turn.mode} ttp={ttp} "
                f"verdict={turn.verdict} confidence={turn.confidence:.3f} "
                f"survivors={turn.survivors} candidates={turn.candidate_count} "
                f"deception={'yes' if turn.deception_applied else 'no'} "
                f"semantic={'yes' if turn.semantic_used else 'no'} "
                f"latency={turn.latency_ms:.1f}ms\n"
            )

        # -- the hook -------------------------------------------------------
        def lineReceived(self, line: str) -> None:
            engine = self._engine()
            if engine is None:
                return super().lineReceived(line)

            # Log the input exactly as Cowrie does: what the attacker typed is worth
            # recording whether or not the GNSR engine answers it.
            self.protocol.events.dispatch(
                "cowrie.command.input", "CMD: %(input)s", input=line
            )

            if self._reject_oversized(line):
                self.showPrompt()
                return

            command = line.strip()
            if not command:
                self.showPrompt()
                return

            try:
                turn = engine.process(command)
            except Exception:
                # A malformed or over-long line, or an engine fault. Stock Cowrie is a
                # better answer than dropping the session.
                self._log.failure("GNSR command handling failed; deferring to stock shell")
                return super().lineReceived(line)

            if turn.response:
                # Terminate the response. Without this the `[intent]` line is appended to
                # the LAST LINE of the response, so the attacker sees
                # `Permission denied[intent] tactic=...` and the capture tools that strip
                # telemetry see a different response per session -- which showed up as a
                # false 100% adaptation rate in the comparison.
                self._emit(turn.response.rstrip("\n") + "\n")
            self._emit_telemetry(turn)

            self._gnsr_turns += 1
            if self._gnsr_turns >= max_turns:
                self._emit("Session turn limit reached.\n")
                self.protocol.end_process(0)
                return
            if getattr(turn, "closed", False):
                self.protocol.end_process(0)
                return

            self.showPrompt()

    GNSRSessionShell.__name__ = "GNSRSessionShell"
    GNSRSessionShell.__qualname__ = "GNSRSessionShell"
    return GNSRSessionShell


def install(processed_dir: Path, *, max_turns: int = 200,
            session_prefix: str = "cowrie") -> type:
    """Patch Cowrie so every shell session is driven by the GNSR engine.

    Returns the installed class. Raises RuntimeError if Cowrie is not importable,
    which is the correct failure: this is an adapter, and silently doing nothing
    would leave an operator believing the honeypot was adaptive when it was not.
    """
    # Callers pass whatever the environment gave them, which is usually a string.
    # `from_artifacts` joins with `/`, so a str fails at the first artifact lookup.
    processed_dir = Path(processed_dir)

    try:
        import cowrie.shell.honeypot as honeypot_module
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise RuntimeError(
            "Cowrie is not importable; install the GNSR backend inside the Cowrie "
            "environment (see deploy/cowrie/README.md)."
        ) from exc

    from .live_session import LiveSessionEngine

    counter = {"n": 0}

    import os as _os
    _renderer = None
    if _os.getenv("GNSR_RENDERER", "1") != "0":
        from .renderer import Renderer as _Renderer
        _candidate = _Renderer()
        if _candidate.is_available():
            _renderer = _candidate
            # Warm the model in the background; see the note in ssh_server. Without
            # it the first generative turn pays Ollama's model load (~2.1 s) instead
            # of a ~350 ms generate, which is a latency tell of its own.
            _candidate.warm()

    def engine_factory() -> Any:
        counter["n"] += 1
        return LiveSessionEngine.from_artifacts(
            processed_dir, session_id=f"{session_prefix}-{counter['n']:04d}",
            renderer=_renderer
        )

    shell_class = build_shell_class(
        honeypot_module.HoneyPotShell, engine_factory, max_turns=max_turns
    )
    honeypot_module.HoneyPotShell = shell_class
    return shell_class
