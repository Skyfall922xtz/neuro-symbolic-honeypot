"""Task 1.4 — discretize Atomic Red Team records into a labelled behaviour table.

The Rough/Fuzzy layer (Phase 2) needs a decision table: discrete condition
attributes -> a decision attribute (the ATT&CK technique). We derive a handful of
cheap, interpretable discrete attributes from each command plus the executor
context. These are deliberately simple and can be refined in Task 2.1; the point
of Task 1.4 is to have a frozen, technique-labelled corpus to reason over.

Attributes
    primary_binary          first executable token of the command (lowercased)
    has_network             command references a network/download tool
    has_pipe_or_redirect    contains | > >> <
    has_path                references a filesystem path
    arg_count               whitespace-token count minus one
    command_length_bucket   short | medium | long
    executor                powershell | bash | command_prompt | sh | ...
    platform                windows | linux | macos | multi
    elevation_required      from the atomic executor flag
"""

from __future__ import annotations

import csv
import random
import re
from collections import Counter
from pathlib import Path

_NETWORK_TOKENS = {
    "curl", "wget", "nc", "ncat", "netcat", "certutil", "bitsadmin", "scp", "ssh",
    "ftp", "tftp", "telnet", "ping", "nslookup", "mshta", "powershell",
    "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "downloadstring",
    "downloadfile", "start-bitstransfer", "socat", "python", "python3",
}
_COMMENT_PREFIXES = ("#", "::", "rem ", "@rem ", "//")
# Only strip prefixes that carry no behavioural signal. Wrappers like sudo/cmd.exe
# are themselves informative, so they stay as the primary binary.
_LEADING_WRAPPERS = {"call", "&"}

CSV_COLUMNS = [
    "technique_id", "technique_name", "sub_technique", "test_guid", "test_name",
    "executor", "platform", "elevation_required", "primary_binary", "has_network",
    "has_pipe_or_redirect", "has_path", "arg_count", "command_length_bucket",
    "split", "command",
]


def _first_meaningful_line(command: str) -> str:
    for line in command.splitlines():
        s = line.strip()
        if s and not s.lower().startswith(_COMMENT_PREFIXES):
            return s
    return ""


def _basename(token: str) -> str:
    token = token.strip("\"'`")
    token = re.split(r"[\\/]", token)[-1]
    return token.lower()


def primary_binary(command: str) -> str:
    line = _first_meaningful_line(command)
    if not line:
        return ""
    tokens = line.split()
    tok = _basename(tokens[0])
    if tok in _LEADING_WRAPPERS and len(tokens) > 1:
        tok = _basename(tokens[1])
    return tok


def _bucket_length(command: str) -> str:
    n = len(command)
    if n < 80:
        return "short"
    if n < 300:
        return "medium"
    return "long"


def discretize(record: dict) -> dict:
    command = record.get("command") or ""
    low = command.lower()
    platforms = record.get("platforms") or []
    platform = platforms[0] if len(platforms) == 1 else ("multi" if platforms else "unknown")
    tokens = command.split()
    return {
        "technique_id": record.get("technique_id"),
        "technique_name": record.get("technique_name"),
        "sub_technique": "." in (record.get("technique_id") or ""),
        "test_guid": record.get("test_guid"),
        "test_name": record.get("test_name"),
        "executor": record.get("executor"),
        "platform": platform,
        "elevation_required": record.get("elevation_required", False),
        "primary_binary": primary_binary(command),
        "has_network": any(t in low for t in _NETWORK_TOKENS),
        "has_pipe_or_redirect": any(c in command for c in "|><"),
        "has_path": bool(re.search(r"[\\/]|[A-Za-z]:\\", command)),
        "arg_count": max(0, len(tokens) - 1),
        "command_length_bucket": _bucket_length(command),
        "split": "",  # filled by assign_split
        "command": command,
    }


def build_rows(records: list[dict]) -> list[dict]:
    return [discretize(r) for r in records]


def assign_split(rows: list[dict], seed: int = 42, test_ratio: float = 0.2) -> list[dict]:
    """Stratified split by technique: every technique appears in both sides where
    possible (size >= 2), otherwise its single test goes to train. Deterministic."""
    by_tech: dict[str, list[dict]] = {}
    for r in rows:
        by_tech.setdefault(r["technique_id"], []).append(r)

    for tech, group in by_tech.items():
        group.sort(key=lambda r: (r["test_guid"] or "", r["test_name"] or ""))
        n = len(group)
        if n == 1:
            group[0]["split"] = "train"
            continue
        n_test = max(1, round(test_ratio * n))
        idx = list(range(n))
        random.Random(f"{seed}:{tech}").shuffle(idx)
        test_idx = set(idx[:n_test])
        for i, r in enumerate(group):
            r["split"] = "test" if i in test_idx else "train"
    return rows


def write_csv(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r.get(k) for k in CSV_COLUMNS})


def dataset_stats(rows: list[dict], attack_techniques: set[str] | None = None) -> dict:
    techniques = {r["technique_id"] for r in rows}
    per_tech = Counter(r["technique_id"] for r in rows)
    stats = {
        "rows": len(rows),
        "distinct_techniques": len(techniques),
        "sub_technique_rows": sum(1 for r in rows if r["sub_technique"]),
        "split_train": sum(1 for r in rows if r["split"] == "train"),
        "split_test": sum(1 for r in rows if r["split"] == "test"),
        "platform_histogram": dict(Counter(r["platform"] for r in rows)),
        "executor_histogram": dict(Counter(r["executor"] for r in rows)),
        "elevation_required": sum(1 for r in rows if r["elevation_required"]),
        "has_network": sum(1 for r in rows if r["has_network"]),
        "primary_binary_top": Counter(r["primary_binary"] for r in rows).most_common(15),
        "techniques_with_most_tests": per_tech.most_common(10),
        "min_tests_per_technique": min(per_tech.values()) if per_tech else 0,
        "max_tests_per_technique": max(per_tech.values()) if per_tech else 0,
    }
    if attack_techniques is not None:
        covered = techniques & attack_techniques
        stats["kg_coverage"] = {
            "art_techniques": len(techniques),
            "in_attack_kg": len(covered),
            "not_in_kg": sorted(techniques - attack_techniques),
        }
    return stats
