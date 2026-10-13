"""Shared pytest setup.

The fake host's filesystem and its revealed surfaces are MACHINE-scoped, because a real
host's are: a file written in one session is still there in the next, and a lure that has
been listed does not vanish when a client reconnects (Round 1 F6 / Round 2 F7). That is
correct behaviour for the running honeypot and wrong for a test suite, where one case's
writes must not leak into the next. This resets the machine state around every test.

It also puts `src` on the path, so a bare `pytest` works without `PYTHONPATH=src`.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot import live_session  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_machine_state():
    live_session.reset_machine_state()
    yield
    live_session.reset_machine_state()
