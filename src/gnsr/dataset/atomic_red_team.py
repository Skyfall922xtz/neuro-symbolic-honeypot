"""Atomic Red Team ingestion (Task 1.4).

Atomic Red Team (redcanaryco/atomic-red-team) ships one YAML per ATT&CK technique
at `atomics/T####/T####.yaml` (sub-techniques: `atomics/T####.###/T####.###.yaml`).
Each file lists `atomic_tests`, and each test has an `executor` with the concrete
command, plus `supported_platforms` and an optional `elevation_required` flag.

That gives us technique-labelled behaviour examples: the command is the raw
observation, the technique id is the decision attribute.

Windows AV note
---------------
Atomic Red Team ships real attack payloads, so Windows Defender quarantines files.

Two mitigations are in place:

1. **The clone is metadata-only** (see `scripts/00_fetch_atomics.sh`). `atomics/` holds
   1,321 tracked files but only **360 are YAML metadata**; the other **961 are payloads**
   (63 `.dll`, 43 `.exe`, 31 `.ps1`, 31 `.bat`, 45 `.c`, ...) that we never read — the
   command STRING is the observation, and the payload's path inside it is the feature.
   A sparse checkout keeps only the YAML, so the clone is 58 MB instead of 418 MB and
   almost nothing malicious is ever written to disk.
2. **Network fallback for whatever Defender still removes.** Two YAML files
   (`T1518.yaml`, `T1548.002.yaml`) are quarantined even in the sparse clone, because
   their content embeds malicious command strings. Rather than silently drop those
   techniques we fetch the SAME file from GitHub raw pinned to the local clone's commit
   SHA, and record which files needed it.

Measured after the sparse switch: 342 local + 2 recovered = **344/344 techniques, zero
lost**. Do NOT disable real-time protection or exclude the project folder to "fix" this —
that would leave the payloads unmonitored.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import requests
import yaml

_ATOMIC_DIR_PREFIX = "T"
_RAW_URL = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/{sha}/{rel}"


def _tracked_yaml_paths(root: Path) -> list[str] | None:
    """Tracked `atomics/T*/T*.yaml` paths from git (independent of what is on disk).

    Windows Defender quarantines some Atomic Red Team payload files, which DELETES
    them from the working tree. Enumerating from git keeps the expected file set
    stable so those techniques are recovered via the network fallback instead of
    silently vanishing.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "atomics"],
            capture_output=True, text=True, timeout=30,
        )
        if out.returncode != 0:
            return None
        rels = [p for p in out.stdout.split("\0") if p]
    except Exception:  # noqa: BLE001
        return None

    keep = []
    for rel in rels:
        parts = rel.split("/")
        if len(parts) != 3 or parts[0] != "atomics":
            continue
        d, fname = parts[1], parts[2]
        if d.startswith(_ATOMIC_DIR_PREFIX) and fname == f"{d}.yaml":
            keep.append(rel)
    return sorted(keep) or None


def iter_atomic_files(root: Path) -> list[Path]:
    """Return every technique YAML under `atomics/` (sorted, deterministic).

    Prefers the git-tracked list; falls back to a filesystem walk.
    """
    atomics = root / "atomics"
    if not atomics.is_dir():
        raise FileNotFoundError(f"atomics/ not found under {root}")

    tracked = _tracked_yaml_paths(root)
    if tracked is not None:
        return [root / rel for rel in tracked]

    files = []
    for d in sorted(atomics.iterdir()):
        if not d.is_dir() or not d.name.startswith(_ATOMIC_DIR_PREFIX):
            continue
        files.extend(sorted(d.glob(f"{d.name}.yaml")))
    return files


def repo_sha(root: Path) -> str | None:
    """Commit SHA of the local clone, used to pin the network fallback."""
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=15,
        )
        return out.stdout.strip() or None
    except Exception:  # noqa: BLE001
        return None


def parse_atomic_text(text: str) -> dict:
    doc = yaml.safe_load(text) or {}
    return {
        "attack_technique": doc.get("attack_technique"),
        "display_name": doc.get("display_name"),
        "tests": doc.get("atomic_tests") or [],
    }


def parse_atomic_file(path: Path) -> dict:
    return parse_atomic_text(path.read_text(encoding="utf-8"))


def _read_with_fallback(path: Path, root: Path, sha: str | None) -> tuple[str | None, str]:
    """Read a YAML file; on a local read failure fall back to GitHub raw.

    Returns (text_or_None, source) where source is "local" or "remote".
    """
    try:
        return path.read_text(encoding="utf-8"), "local"
    except OSError:
        if not sha:
            return None, "blocked"
        rel = path.relative_to(root).as_posix()
        try:
            resp = requests.get(_RAW_URL.format(sha=sha, rel=rel), timeout=30)
            if resp.status_code == 200:
                return resp.text, "remote"
        except Exception:  # noqa: BLE001
            pass
        return None, "blocked"


def load_all(root: Path, allow_network_fallback: bool = True) -> tuple[list[dict], dict]:
    """Flatten every atomic test into a record with technique + executor context.

    Returns (records, meta). `meta` records local/remote/blocked file counts.
    """
    sha = repo_sha(root) if allow_network_fallback else None
    records: list[dict] = []
    meta = {"files_total": 0, "files_local": 0, "files_remote": 0, "files_blocked": 0,
            "blocked": [], "recovered": [], "repo_sha": sha}

    for path in iter_atomic_files(root):
        meta["files_total"] += 1
        text, source = _read_with_fallback(path, root, sha)
        if text is None:
            meta["files_blocked"] += 1
            meta["blocked"].append(path.relative_to(root).as_posix())
            continue
        if source == "remote":
            meta["files_remote"] += 1
            meta["recovered"].append(path.relative_to(root).as_posix())
        else:
            meta["files_local"] += 1

        doc = parse_atomic_text(text)
        technique = doc["attack_technique"]
        for test in doc["tests"]:
            executor = test.get("executor") or {}
            command = executor.get("command") or ""
            if not isinstance(command, str):
                command = str(command)
            records.append(
                {
                    "technique_id": technique,
                    "technique_name": doc["display_name"],
                    "test_name": test.get("name"),
                    "test_guid": test.get("auto_generated_guid"),
                    "description": (test.get("description") or "").strip(),
                    "platforms": test.get("supported_platforms") or [],
                    "executor": executor.get("name"),
                    "elevation_required": bool(executor.get("elevation_required", False)),
                    "command": command.strip(),
                }
            )
    return records, meta
