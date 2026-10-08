"""Task 1.1 / Step 1 — download and manifest the pinned MITRE ATT&CK STIX bundle.

Design notes:
- The release is PINNED (see common.config) so downstream counts never drift.
- Idempotent: if the local file already matches the recorded sha256 we skip the
  download, which keeps re-runs (and CI) offline-safe.
- Network to raw.githubusercontent.com was observed to be flaky, so we retry
  with exponential backoff and stream to disk rather than buffering 54MB in RAM.
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

from ..common import config
from ..common.paths import RAW_DIR

MANIFEST_PATH: Path = RAW_DIR / "attack_manifest.json"

_CHUNK = 1 << 20  # 1 MiB
_MAX_ATTEMPTS = 5


def _sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(url: str, dest: Path) -> None:
    """Stream `url` to `dest` with retry/backoff. Raises on final failure."""
    last_err: Exception | None = None
    for attempt in range(1, _MAX_ATTEMPTS + 1):
        try:
            with requests.get(url, stream=True, timeout=60) as resp:
                resp.raise_for_status()
                tmp = dest.with_suffix(dest.suffix + ".part")
                with tmp.open("wb") as fh:
                    for chunk in resp.iter_content(chunk_size=_CHUNK):
                        if chunk:
                            fh.write(chunk)
                tmp.replace(dest)
            return
        except Exception as exc:  # noqa: BLE001 - we retry on anything transient
            last_err = exc
            wait = 2 ** attempt
            print(f"  attempt {attempt}/{_MAX_ATTEMPTS} failed: {exc} -- retrying in {wait}s")
            time.sleep(wait)
    raise RuntimeError(f"download failed after {_MAX_ATTEMPTS} attempts: {last_err}")


def _read_spec_version(path: Path) -> str:
    """Cheaply read spec_version from the first STIX object in the bundle."""
    with path.open(encoding="utf-8") as fh:
        bundle = json.load(fh)
    for obj in bundle.get("objects", []):
        sv = obj.get("spec_version")
        if sv:
            return sv
    return "unknown"


def fetch_bundle(force: bool = False) -> Path:
    """Ensure the pinned bundle exists locally. Returns its path."""
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    dest = RAW_DIR / config.ATTACK_BUNDLE_FILENAME

    manifest: dict = {}
    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    if dest.exists() and not force:
        current = _sha256_of(dest)
        if manifest.get("sha256") == current:
            print(f"[fetch] cached and verified: {dest.name} ({dest.stat().st_size:,} bytes)")
            return dest
        print("[fetch] local file does not match manifest hash -- re-downloading")

    print(f"[fetch] downloading {config.ATTACK_BUNDLE_URL}")
    _download(config.ATTACK_BUNDLE_URL, dest)

    digest = _sha256_of(dest)
    spec_version = _read_spec_version(dest)
    manifest = {
        "attack_version": config.ATTACK_VERSION,
        "domain": config.ATTACK_DOMAIN,
        "spec_version": spec_version,
        "source_url": config.ATTACK_BUNDLE_URL,
        "retrieved_utc": datetime.now(timezone.utc).isoformat(),
        "sha256": digest,
        "bytes": dest.stat().st_size,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[fetch] saved {dest.name} ({manifest['bytes']:,} bytes, spec {spec_version})")
    print(f"[fetch] sha256 {digest}")
    print(f"[fetch] manifest -> {MANIFEST_PATH}")
    return dest


if __name__ == "__main__":  # pragma: no cover
    fetch_bundle()
