"""Task 4.9 — offline tests for the Cowrie baseline capture helpers.

The capture itself needs a running Cowrie, so it is not exercised here. What is
exercised is the logic that decides what a capture *means*: response cleaning,
the hang detector that produced a false "adapted" row for Cowrie on the first
run, and the rate arithmetic the headline rests on.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "51_cowrie_baseline.py"


def _load():
    spec = importlib.util.spec_from_file_location("cowrie_baseline", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["cowrie_baseline"] = module
    spec.loader.exec_module(module)
    return module


mod = _load()


# --------------------------------------------------------------------------
# _rate
# --------------------------------------------------------------------------
def test_rate_of_empty_is_zero() -> None:
    assert mod._rate([], "identical") == 0.0


def test_rate_counts_only_truthy_rows() -> None:
    rows = [{"adapted": True}, {"adapted": False}, {"adapted": True}, {"adapted": False}]
    assert mod._rate(rows, "adapted") == pytest.approx(0.5)


def test_rate_of_all_true_is_one() -> None:
    assert mod._rate([{"x": True}, {"x": True}], "x") == 1.0


# --------------------------------------------------------------------------
# _truncate
# --------------------------------------------------------------------------
def test_truncate_passes_short_text_through() -> None:
    assert mod._truncate("whoami", limit=40) == "whoami"


def test_truncate_flattens_newlines_into_one_line() -> None:
    """Markdown table cells cannot contain newlines, so they must be joined."""
    assert mod._truncate("a\nb\nc", limit=40) == "a ⏎ b ⏎ c"


def test_truncate_drops_blank_lines_and_strips() -> None:
    assert mod._truncate("  a  \n\n  b  ", limit=40) == "a ⏎ b"


def test_truncate_marks_a_long_string() -> None:
    out = mod._truncate("x" * 100, limit=20)
    assert len(out) == 20
    assert out.endswith("…")


# --------------------------------------------------------------------------
# _clean
# --------------------------------------------------------------------------
def test_clean_strips_the_echoed_command_and_the_prompt() -> None:
    raw = "whoami\r\nroot\r\nroot@web-01:~#"
    assert mod._clean(raw, "whoami") == "root"


def test_clean_strips_ansi_sequences() -> None:
    raw = "id\r\n\x1b[01;32muid=0(root)\x1b[00m\r\nroot@web-01:~#"
    assert mod._clean(raw, "id") == "uid=0(root)"


def test_clean_keeps_multiline_output() -> None:
    raw = "ls\r\na\r\nb\r\nc\r\nroot@web-01:~#"
    assert mod._clean(raw, "ls") == "a\nb\nc"


def test_clean_of_an_empty_response_is_empty() -> None:
    assert mod._clean("whoami\r\nroot@web-01:~#", "whoami") == ""


# --------------------------------------------------------------------------
# _looks_hung  — the guard that fixed a false "adapted" row
# --------------------------------------------------------------------------
def test_looks_hung_detects_a_password_prompt() -> None:
    """Cowrie's `ssh` reaches a password prompt and never returns to the shell.

    The first version of the capture read that leftover prompt as the NEXT
    probe's response, which made the static baseline look adaptive.
    """
    assert mod._looks_hung("Warning: Permanently added '10.0.4.8' (RSA)\nroot@10.0.4.8's password:")


def test_looks_hung_detects_a_host_key_confirmation() -> None:
    assert mod._looks_hung("The authenticity of host 'x' can't be established.\n(yes/no)?")


def test_looks_hung_is_false_for_normal_output() -> None:
    assert mod._looks_hung("uid=0(root) gid=0(root) groups=0(root)") is False


def test_looks_hung_is_false_for_empty_output() -> None:
    assert mod._looks_hung("") is False
    assert mod._looks_hung("   \n  ") is False


def test_looks_hung_ignores_a_mention_of_password_mid_output() -> None:
    """Only the FINAL line matters — a file listing may contain the word."""
    assert mod._looks_hung("password: something\nroot@web-01:~#") is False


# --------------------------------------------------------------------------
# render_report — the headline must follow from the data
# --------------------------------------------------------------------------
def _payload(cowrie_adapted: list[bool], gnsr_adapted: list[bool]) -> dict:
    """One adaptation row per supplied flag, so length never has to match."""

    def rows(flags: list[bool]) -> list[dict]:
        return [
            {"case": f"case {i}", "probe": "p", "cold": "a", "primed": "b", "adapted": f}
            for i, f in enumerate(flags)
        ]

    det = [{"command": "whoami", "run1": "r", "run2": "r", "identical": True}]
    rep = [{"command": "whoami", "response": "root"}]
    return {
        "generated_at": "2026-01-01T00:00:00+00:00",
        "cowrie": {"available": True, "determinism": det, "repertoire": rep,
                   "adaptation": rows(cowrie_adapted)},
        "gnsr": {"determinism": det, "repertoire": rep, "adaptation": rows(gnsr_adapted)},
    }


def test_report_prints_a_zero_rate_for_a_static_side() -> None:
    text = mod.render_report(_payload([False, False], [False, False]))
    assert "| Cowrie (stock) | 100% | 0% |" in text


def test_report_prints_the_gnsr_rate() -> None:
    text = mod.render_report(_payload([False, False], [True, False]))
    assert "| GNSR engine | 100% | 50% |" in text


def test_report_handles_an_unreachable_cowrie() -> None:
    payload = _payload([False], [True])
    payload["cowrie"] = {"available": False, "error": "ConnectionRefused: nope"}
    text = mod.render_report(payload)
    assert "Cowrie was not reachable" in text
    assert "ConnectionRefused: nope" in text
    # No headline table without a comparison. (The phrase "GNSR engine" does
    # appear later in the shared "What this shows" section, so assert the
    # table header instead.)
    assert "| system | deterministic | adapts to context |" not in text


def test_report_states_the_static_property_and_the_limitations() -> None:
    text = mod.render_report(_payload([False], [True]))
    assert "pure function of the command" in text
    assert "## Limitations" in text
    assert "no inferred intent" in text
