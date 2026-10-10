#!/usr/bin/env python3
"""Start Cowrie with the GNSR adaptive shell installed.

Cowrie's `shell/protocol.py` hardcodes `honeypot.HoneyPotShell(self)` and this
version exposes no `shell_class` config hook, so the class is swapped on the
module before `twistd` starts. Everything else — transport, PTY, event log,
prompt, session lifecycle — is stock Cowrie.

If the engine cannot be built, `install()` still returns and the shell falls back
to stock Cowrie per line, so the container stays usable.
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    processed_dir = os.environ.get("GNSR_PROCESSED_DIR", "/gnsr/data/processed")
    src = os.environ.get("GNSR_SRC", "/gnsr/src")
    if src not in sys.path:
        sys.path.insert(0, src)

    try:
        from gnsr.honeypot.cowrie_backend import install

        shell = install(processed_dir)
        print(f"[gnsr] adaptive shell installed: {shell.__name__} "
              f"(artifacts: {processed_dir})", flush=True)
    except Exception as exc:  # pragma: no cover - environment dependent
        print(f"[gnsr] backend NOT installed ({type(exc).__name__}: {exc}); "
              f"running stock Cowrie", flush=True)

    from twisted.scripts.twistd import run

    sys.argv = [
        "twistd",
        "-n",
        "--umask=0022",
        "--pidfile=",
        "--logger",
        "cowrie.python.logfile.stdoutLogger",
        "cowrie",
    ]
    run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
