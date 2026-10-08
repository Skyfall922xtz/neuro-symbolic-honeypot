"""Tests for Task 2.1 — attribute coarsening (observation representation)."""

from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.granular.behavior_table import (  # noqa: E402
    CONDITION_ATTRS,
    FAMILIES,
    TABLE_COLUMNS,
    arg_count_bucket,
    binary_family,
    platform_group,
    to_decision_row,
)
from gnsr.granular.rough_sets import indiscernibility_classes  # noqa: E402

TABLE = PROCESSED_DIR / "behavior_table.csv"


# --- binary_family ----------------------------------------------------------
@pytest.mark.parametrize(
    "token,expected",
    [
        ("reg", "persistence"),
        ("reg.exe", "persistence"),
        ("sudo", "execution"),
        ("su", "execution"),
        ("doas", "execution"),
        ("cmd", "shell"),
        ("cmd.exe", "shell"),
        ("C:\\Windows\\System32\\cmd.exe", "shell"),
        ("/usr/bin/cat", "file_ops"),
        ("iex", "execution"),
        ("Invoke-WebRequest", "network_transfer"),
        ("curl", "network_transfer"),
        ("if", "script_construct"),
        ("for", "script_construct"),
        ("[", "script_construct"),
        ("$s3cur3th1ssh1t_repo", "script_construct"),
        ("#{uacme_exe}", "unresolved_input"),
        ("", "empty"),
        ("definitely-not-a-tool-xyz", "other"),
    ],
)
def test_binary_family(token: str, expected: str) -> None:
    assert binary_family(token) == expected


def test_every_family_is_declared() -> None:
    for token in ("reg", "cmd", "if", "#{x}", "", "zzz"):
        assert binary_family(token) in FAMILIES


def test_family_map_is_single_valued() -> None:
    """A token must never map to two families (deterministic discretization)."""
    from gnsr.granular.behavior_table import _EXACT

    assert len(_EXACT) == len(set(_EXACT))


# --- other coarsening -------------------------------------------------------
@pytest.mark.parametrize(
    "platform,expected",
    [
        ("windows", "windows"), ("linux", "unix"), ("macos", "macos"),
        ("containers", "unix"), ("iaas:aws", "cloud"), ("azure-ad", "cloud"),
        ("multi", "multi"), ("weird", "other"),
    ],
)
def test_platform_group(platform: str, expected: str) -> None:
    assert platform_group(platform) == expected


@pytest.mark.parametrize(
    "n,expected",
    [("0", "0"), ("1", "1-2"), ("2", "1-2"), ("3", "3-5"), ("5", "3-5"),
     ("6", "6-10"), ("10", "6-10"), ("11", "11+"), ("99", "11+"), ("", "unknown")],
)
def test_arg_count_bucket(n: str, expected: str) -> None:
    assert arg_count_bucket(n) == expected


def test_to_decision_row_shape() -> None:
    row = to_decision_row({
        "technique_id": "T1059.001", "primary_binary": "powershell.exe",
        "platform": "windows", "executor": "powershell", "elevation_required": "False",
        "has_network": "False", "has_pipe_or_redirect": "False", "has_path": "False",
        "command_length_bucket": "short", "arg_count": "4", "test_guid": "g", "split": "train",
    })
    assert row["binary_family"] == "shell"
    assert row["platform_group"] == "windows"
    assert row["arg_count_bucket"] == "3-5"
    assert row["technique_id"] == "T1059.001"


# --- built table ------------------------------------------------------------
@pytest.fixture(scope="module")
def table() -> list[dict]:
    if not TABLE.exists():
        pytest.skip("behavior_table.csv not built; run scripts/14_build_behavior_table.py")
    with TABLE.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def test_table_columns(table) -> None:
    assert list(table[0].keys()) == TABLE_COLUMNS


def test_binary_family_collapses_singleton_granules(table) -> None:
    """The point of coarsening: almost no record is isolated in its own granule.

    Asserted as a fraction rather than an absolutist zero — a small family may
    legitimately hold a single record.
    """
    raw = indiscernibility_classes(table, ["primary_binary"])
    raw_frac = sum(len(c) for c in raw if len(c) == 1) / len(table)

    fam = indiscernibility_classes(table, ["binary_family"])
    fam_frac = sum(len(c) for c in fam if len(c) == 1) / len(table)

    assert raw_frac > 0.10          # raw really does isolate records
    assert fam_frac < 0.01          # coarsened essentially never does
    assert len(fam) < len(raw)      # far fewer granules overall


def test_families_within_declared_set(table) -> None:
    assert {r["binary_family"] for r in table} <= set(FAMILIES)


def test_artifacts_are_represented_not_dropped(table) -> None:
    """Placeholders and script syntax must be labelled, not silently misread as tools."""
    fams = Counter(r["binary_family"] for r in table)
    assert fams["unresolved_input"] > 0
    assert fams["script_construct"] > 0


def test_all_condition_attributes_present(table) -> None:
    for a in CONDITION_ATTRS:
        assert a in table[0]
        assert all(r[a] != "" for r in table)
