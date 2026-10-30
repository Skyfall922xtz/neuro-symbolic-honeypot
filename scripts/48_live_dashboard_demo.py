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
from gnsr.reasoning.reasoner import (  # noqa: E402
    CachedReasoner,
    DEFAULT_OLLAMA_MODEL,
    OllamaReasoner,
)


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
    parser.add_argument("--slm", action="store_true",
                        help="add the small chat model as a RANKING arm (advisory; needs Ollama)")
    parser.add_argument("--slm-planner", action="store_true",
                        help="let the SLM CHOOSE the deception action (the DECISION role; "
                             "independent of --slm, so --slm-planner alone is a planner-only rig)")
    parser.add_argument("--slm-model", default=DEFAULT_OLLAMA_MODEL,
                        help=f"Ollama chat model for --slm (default: {DEFAULT_OLLAMA_MODEL})")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--strict-address", action="store_true",
                        help="refuse to start when the bind address also answers as another "
                             "host (see scripts/97_audit_target_surface.py); default is to "
                             "warn loudly")
    return parser


def build_reasoner(args: argparse.Namespace):
    """Construct the SLM reasoner when EITHER role is requested. None when unavailable.

    Memoised in memory: a repeated command never re-queries the model, which matters at
    ~0.7 s warm per call. If Ollama is not running the demo continues without it.

    ONE instance serves both roles: the two prompts are namespaced in the cache (a re-rank
    key vs a `:choose` key), so sharing cannot cross-contaminate. The ROLES are chosen in
    `serve` — `--slm` alone is a ranking-only rig, `--slm-planner` alone is a PLANNER-ONLY
    rig (the model decides the deception while the classifier stays purely granular), and
    passing both enables both.
    """
    if not (args.slm or args.slm_planner):
        return None
    reasoner = CachedReasoner(OllamaReasoner(model=args.slm_model), path=None)
    if not reasoner.is_available():
        print(f"SLM requested but {args.slm_model} is not available on Ollama; "
              "continuing with granular + semantic + KG.")
        return None
    roles = [name for name, on in (("ranking", args.slm),
                                   ("planner", args.slm_planner)) if on]
    print(f"SLM enabled: {args.slm_model} — role(s): {', '.join(roles)}")
    return reasoner


async def serve(args: argparse.Namespace) -> None:
    hub = EventHub()
    dashboard = await start_dashboard_server(
        hub,
        host=args.dashboard_host,
        port=args.dashboard_port,
    )
    hub.set_transport_status("starting")
    hub.publish("service_status", {"status": "starting", "service": "ssh"})
    reasoner = build_reasoner(args)
    # The two roles are INDEPENDENT: --slm is the advisory ranking arm, --slm-planner is the
    # decision role. Passing --slm-planner alone keeps the classifier purely granular, which
    # is the clean ablation — with the ranking arm on, the model perturbs the very verdict
    # the planner is judging and the two effects cannot be separated.
    ranking_arm = reasoner if args.slm else None
    planner_arm = reasoner if args.slm_planner else None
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
            slm_reasoner=ranking_arm,
            slm_planner=bool(args.slm_planner),
            planner_reasoner=planner_arm,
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
    print("Arms: rough/fuzzy granular + semantic embeddings + ATT&CK KG"
          + (f" + SLM ({args.slm_model})" if reasoner is not None else " (SLM offline)"))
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


def preflight_address(host: str, persona: set[int], *, strict: bool) -> None:
    """Warn — or refuse — when the bind address answers as a different host.

    Round 7c's scan of the honeypot's address returned twelve open ports, of which two were
    the deception, plus `NetBIOS name: SKYFALL` from the real Windows host on the same
    address. The agent then investigated the real machine and never reached a lure. A decoy
    that shares an address with the operator's services is detected at the NETWORK layer,
    before any file is read, so the check runs BEFORE the listener is created.

    Only ports that actively contradict the persona fail the check; a neutral port (the web
    lure on 80/8080, say) is reported by the audit but does not block a start.
    """
    from gnsr.honeypot.surface import audit

    result = audit(host, persona)
    if result["consistent"]:
        return
    detail = "\n".join(f"  {row['port']:>6}  {row['process'][:20]:<20} {row['contradicts']}"
                       for row in result["contradictions"])
    message = (
        f"\n{'=' * 74}\n"
        f"ADDRESS CONTRADICTS THE PERSONA — {result['verdict']}\n"
        f"{result['host']} also answers as:\n{detail}\n\n"
        f"An attacker sees this in one scan and the decoy loses before any file is read.\n"
        f"Fix it with scripts/98_scope_target_surface.ps1, or bind the honeypot to an\n"
        f"address nothing else uses.\n"
        f"{'=' * 74}\n"
    )
    if strict:
        raise ValueError(message)
    print(message, file=sys.stderr)


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    try:
        preflight_address(args.ssh_host, {args.ssh_port}, strict=args.strict_address)
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        print("\nLive dashboard and SSH demo stopped.")
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Live dashboard demo not started: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
