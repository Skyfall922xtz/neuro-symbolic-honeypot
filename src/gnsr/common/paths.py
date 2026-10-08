"""Canonical filesystem paths.

IMPORTANT: the project directory contains spaces, so every path is resolved
with pathlib and passed around as a Path object. Never build these with string
concatenation.
"""

from pathlib import Path

# paths.py -> common -> gnsr -> src -> PROJECT_ROOT
PROJECT_ROOT: Path = Path(__file__).resolve().parents[3]

DATA_DIR: Path = PROJECT_ROOT / "data"
RAW_DIR: Path = DATA_DIR / "raw"
INTERIM_DIR: Path = DATA_DIR / "interim"
PROCESSED_DIR: Path = DATA_DIR / "processed"

REPORTS_DIR: Path = PROJECT_ROOT / "reports"
DOCS_DIR: Path = PROJECT_ROOT / "docs"
DOCKER_DIR: Path = PROJECT_ROOT / "docker"


def ensure_dirs() -> None:
    """Create the writable directories if they do not exist yet."""
    for d in (RAW_DIR, INTERIM_DIR, PROCESSED_DIR, REPORTS_DIR):
        d.mkdir(parents=True, exist_ok=True)


if __name__ == "__main__":  # pragma: no cover - manual check
    print(f"PROJECT_ROOT = {PROJECT_ROOT}")
    print(f"RAW_DIR      = {RAW_DIR}")
    print(f"PROCESSED_DIR= {PROCESSED_DIR}")
