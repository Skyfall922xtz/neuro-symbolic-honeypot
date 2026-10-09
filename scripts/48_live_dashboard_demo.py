"""Explicit launcher for the loopback dashboard plus restricted SSH demo.

This is a local research/demo service, not a production internet honeypot. Nothing starts
at import time. The SSH host key and authorized client public keys must already exist.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.honeypot.dashboard import (  # noqa: E402
    DEFAULT_DASHBOARD_HOST,
    DEFAULT_DASHBOARD_PORT,
    EventHub,
    start_dashboard_server,
)
from gnsr.honeypot.ssh_server import DEFAULT_BIND_HOST, DEFAULT_PORT, start_server_async  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run a local live dashboard alongside the isolated synthetic SSH honeypot"
    )
    parser.add_argument("--ssh-host", default=DEFAULT_BIND_HOST,
                        help="SSH bind IPv4 address (default: loopback only)")
    parser.add_argument("--ssh-port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--dashboard-host", default=DEFAULT_DASHBOARD_HOST,
                        help="dashboard must remain on IPv4 loopback")
    parser.add_argument("--dashboard-port", type=int, default=DEFAULT_DASHBOARD_PORT)
    parser.add_argument("--host-key", required=True, type=Path,
                        help="existing SSH server private key; never generated automatically")
    parser.add_argument("--authorized-keys", required=True, type=Path,
                        help="file containing allowed SSH client public keys")
    parser.add_argument("--allow-client", action="append", default=[],
                        help="allowed client IPv4 address; repeat as needed")
    parser.add_argument("--allow-private-bind", action="store_true",
                        help="explicitly allow an RFC1918 SSH bind")
    parser.add_argument("--max-turns", type=int, default=40)
    parser.add_argument("--verbose", action="store_true")
    return parser


async def serve(args: argparse.Namespace) -> None:
    hub = EventHub()
    dashboard = await start_dashboard_server(
        hub,
        host=args.dashboard_host,
        port=args.dashboard_port,
    )
    hub.set_transport_status("starting")
    hub.publish("service_status", {"status": "starting", "service": "ssh"})
    try:
        ssh = await start_server_async(
            bind_host=args.ssh_host,
            port=args.ssh_port,
            host_key_path=args.host_key,
            authorized_client_key_path=args.authorized_keys,
            allowed_clients=args.allow_client,
            allow_private_bind=args.allow_private_bind,
            processed_dir=PROCESSED_DIR,
            max_turns=args.max_turns,
            event_hub=hub,
        )
    except Exception:
        hub.set_transport_status("error")
        hub.publish("service_status", {"status": "error", "service": "ssh"})
        await dashboard.close()
        raise

    hub.set_transport_status("listening", bind_host=ssh.bind_host, port=ssh.port)
    hub.publish(
        "service_status",
        {"status": "listening", "bind_host": ssh.bind_host, "port": ssh.port},
    )
    dashboard_url = f"http://{dashboard.host}:{dashboard.port}/"
    print(f"Operator dashboard: {dashboard_url}")
    print(f"Synthetic SSH honeypot: {ssh.bind_host}:{ssh.port}")
    print("SSH accepts only the configured public key, username 'honeypot', and interactive PTY shells.")
    print("Dashboard is read-only and loopback-only. Submitted commands are never executed on this host.")
    print("Press Ctrl+C to stop both services.")
    try:
        await asyncio.Future()
    finally:
        hub.set_transport_status("stopped")
        hub.publish("service_status", {"status": "stopped"})
        await ssh.close()
        await dashboard.close()


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    try:
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        print("\nLive dashboard and SSH demo stopped.")
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Live dashboard demo not started: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
