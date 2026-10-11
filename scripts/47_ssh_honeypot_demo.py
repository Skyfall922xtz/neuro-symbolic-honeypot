"""Opt-in AsyncSSH wrapper for the synthetic GN-SR honeypot.

Examples (run only inside the isolated lab plan documented in the project):
  Local transport check, loopback only:
    python scripts/47_ssh_honeypot_demo.py --host-key <server-key> --authorized-keys <client.pub>

  Internal/private lab address (must be an IPv4 address on an isolated virtual switch):
    python scripts/47_ssh_honeypot_demo.py --host 172.28.64.1 --allow-private-bind \\
      --allow-client 172.28.64.10 --host-key <server-key> \\
      --authorized-keys <client.pub>

The script never generates keys, opens firewall rules, creates VMs, or runs at import time.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.honeypot.ssh_server import DEFAULT_BIND_HOST, DEFAULT_PORT, start_server_async  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run an opt-in, synthetic SSH honeypot")
    parser.add_argument("--host", default=DEFAULT_BIND_HOST,
                        help="bind IPv4 address (default: loopback only)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--host-key", required=True, type=Path,
                        help="existing SSH server private key; never generated automatically")
    parser.add_argument("--authorized-keys", required=True, type=Path,
                        help="file containing allowed SSH client public keys")
    parser.add_argument("--allow-client", action="append", default=[],
                        help="allowed client IPv4 address; repeat as needed")
    parser.add_argument("--allow-private-bind", action="store_true",
                        help="explicitly allow a private/link-local IPv4 bind")
    parser.add_argument("--max-turns", type=int, default=40)
    parser.add_argument("--operator-telemetry", action="store_true",
                        help="ALSO write the defender's [intent]/[defender] reasoning to the "
                             "CLIENT's terminal. Off by default: an attacker who can read the "
                             "inference has nothing left to be deceived about. The dashboard "
                             "receives the same data either way.")
    parser.add_argument("--verbose", action="store_true")
    return parser


async def serve(args: argparse.Namespace) -> None:
    runtime = await start_server_async(
        bind_host=args.host,
        port=args.port,
        host_key_path=args.host_key,
        authorized_client_key_path=args.authorized_keys,
        allowed_clients=args.allow_client,
        allow_private_bind=args.allow_private_bind,
        processed_dir=PROCESSED_DIR,
        max_turns=args.max_turns,
        operator_telemetry=args.operator_telemetry,
    )
    print(f"Synthetic SSH honeypot listening on {runtime.bind_host}:{runtime.port}")
    print("No host commands run. Only configured public-key client authentication is accepted.")
    if args.operator_telemetry:
        print("WARNING: --operator-telemetry is ON. The client can read the inference.")
    print("Press Ctrl+C to stop.")
    try:
        await asyncio.Future()
    finally:
        await runtime.close()


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(message)s")
    try:
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        print("\nSSH demo stopped.")
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"SSH demo not started: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
