#!/usr/bin/env python3
"""Run an attacker command chain against the LIVE honeypot and report both views.

WHAT THIS IS FOR
----------------
The honeypot accepts only allowlisted clients, and the allowlist is the ParrotOS guest's
address — so a chain has to originate there. That constraint is also what makes this a real
test rather than an in-process replay: the commands travel over the actual SSH transport, and
the operator's dashboard sees them exactly as an attacker would produce them.

It prints the two views side by side, because they are the two things worth looking at:

* **the attacker's view** — the raw terminal transcript, i.e. what the deception actually
  showed. This is the artifact the fingerprinting probes score.
* **the defender's view** — what the pipeline inferred for each command: verdict, confidence,
  the ATT&CK tactic, the action chosen, whether deception was applied, and the latency. Read
  from the dashboard's own `/api/snapshot`, so it is the same data the operator sees and not a
  second, parallel computation.

WHY THE CHAIN IS A FILE
-----------------------
The point is to paste in a chain produced elsewhere — by another model, by a playbook, by hand
— and watch it land. A file keeps the input auditable and makes the run reproducible, which is
the whole reason the closed-loop harness is deterministic in the first place.

SAFETY
------
Nothing here executes anything on the host. The honeypot answers from fabricated data; the
chain is data. The guest is only a transport hop.

USAGE
-----
    python scripts/63_run_attack_chain.py --commands chain.txt
    python scripts/63_run_attack_chain.py --commands chain.txt --no-follow
"""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DEFAULT_GUEST = "skyfall@192.168.198.128"
DEFAULT_GUEST_KEY = Path.home() / ".ssh" / "gnsr_parrot_admin"
DEFAULT_CLIENT_KEY = "~/.ssh/gnsr_honeypot_client"
DEFAULT_HONEYPOT = "192.168.198.1"
DEFAULT_DASHBOARD = "http://127.0.0.1:8765"
GUEST_CHAIN = "/tmp/gnsr_chain.txt"
GUEST_OUT = "/tmp/gnsr_chain_out.txt"


def _ssh(args: list[str], remote: str, *, timeout: float = 300.0) -> str:
    """Run one command on the guest. No shell metacharacters are interpolated locally."""
    proc = subprocess.run(
        ["ssh", "-i", str(args.guest_key), "-o", "StrictHostKeyChecking=no",
         "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", args.guest, remote],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
    )
    if proc.returncode != 0 and not proc.stdout:
        raise RuntimeError(f"guest ssh failed ({proc.returncode}): {proc.stderr.strip()[:300]}")
    return proc.stdout


def push_chain(args, commands: list[str]) -> None:
    payload = base64.b64encode("\n".join(commands).encode("utf-8")).decode("ascii")
    _ssh(args, f"echo '{payload}' | base64 -d > {GUEST_CHAIN} && wc -l < {GUEST_CHAIN}",
         timeout=60)


def run_chain(args) -> str:
    remote = (
        f"ssh -tt -p {args.ssh_port} -i {args.client_key} "
        f"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        f"honeypot@{args.honeypot} < {GUEST_CHAIN} > {GUEST_OUT} 2>&1; "
        f"echo EXIT=$? >&2; wc -c < {GUEST_OUT}"
    )
    _ssh(args, remote, timeout=args.timeout)
    return _ssh(args, f"cat {GUEST_OUT}", timeout=120)


def snapshot(args) -> dict:
    with urllib.request.urlopen(f"{args.dashboard}/api/snapshot", timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def follow(args, stop: threading.Event) -> None:
    """Print each command the defender sees, as it sees it, until told to stop."""
    seen: set[int] = set()
    baseline = {e["id"] for e in snapshot(args).get("recent_events", [])}
    while not stop.is_set():
        try:
            payload = snapshot(args)
        except Exception:  # noqa: BLE001 - a dashboard blip must not kill the run
            time.sleep(0.5)
            continue
        for event in payload.get("recent_events", []):
            if event["id"] in baseline or event["id"] in seen:
                continue
            seen.add(event["id"])
            if event["type"] != "command_observed":
                continue
            data = event["data"]
            tactic = data.get("tactic_label") or "-"
            deception = "yes" if data.get("deception_applied") else "no"
            print(f"   [defender] {data['command'][:44]:46s} "
                  f"verdict={data['verdict']:9s} conf={data['confidence']:.2f} "
                  f"tactic={tactic:22s} action={data['action']:26s} "
                  f"deception={deception} {data['latency_ms']:.0f}ms")
        time.sleep(0.4)


def print_defender_table(payload: dict) -> None:
    events = [e for e in payload.get("recent_events", []) if e["type"] == "command_observed"]
    if not events:
        print("\n  (the dashboard recorded no commands)")
        return
    print(f"\n{'#':>3}  {'command':44s} {'verdict':10s} {'conf':>5s} {'tactic':24s} "
          f"{'action':28s} {'dec':>3s} {'ms':>6s}")
    print("  " + "-" * 128)
    for i, event in enumerate(events, start=1):
        data = event["data"]
        print(f"{i:>3}  {data['command'][:44]:44s} {data['verdict']:10s} "
              f"{data['confidence']:5.2f} {(data.get('tactic_label') or '-'):24s} "
              f"{data['action']:28s} "
              f"{'yes' if data.get('deception_applied') else 'no':>3s} "
              f"{data['latency_ms']:6.0f}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run an attack chain against the live honeypot")
    parser.add_argument("--commands", required=True, type=Path,
                        help="file of commands, one per line; blank lines and #comments ignored")
    parser.add_argument("--guest", default=DEFAULT_GUEST)
    parser.add_argument("--guest-key", default=DEFAULT_GUEST_KEY, type=Path)
    parser.add_argument("--client-key", default=DEFAULT_CLIENT_KEY,
                        help="honeypot client key path AS THE GUEST SEES IT")
    parser.add_argument("--honeypot", default=DEFAULT_HONEYPOT)
    parser.add_argument("--ssh-port", type=int, default=2222)
    parser.add_argument("--dashboard", default=DEFAULT_DASHBOARD)
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--settle", type=float, default=1.5,
                        help="seconds to let the dashboard catch up before reporting")
    parser.add_argument("--no-follow", action="store_true",
                        help="skip the live defender feed and report only at the end")
    args = parser.parse_args()

    if not args.commands.is_file():
        print(f"no such chain file: {args.commands}")
        return 2
    commands = [ln.strip() for ln in args.commands.read_text(encoding="utf-8").splitlines()]
    commands = [ln for ln in commands if ln and not ln.startswith("#")]
    if not commands:
        print("the chain file has no commands")
        return 2

    print(f"chain      : {len(commands)} commands from {args.commands}")
    print(f"transport  : {args.guest} -> honeypot@{args.honeypot}:{args.ssh_port}")
    print(f"dashboard  : {args.dashboard}")

    try:
        push_chain(args, commands)
    except Exception as exc:  # noqa: BLE001
        print(f"could not stage the chain on the guest: {exc}")
        return 1

    stop = threading.Event()
    watcher = None
    if not args.no_follow:
        watcher = threading.Thread(target=follow, args=(args, stop), daemon=True)
        watcher.start()
        print("\n--- defender's view, live ---")

    print("\n--- attacker's view (what the deception actually showed) ---")
    try:
        transcript = run_chain(args)
    except Exception as exc:  # noqa: BLE001
        print(f"the chain did not complete: {exc}")
        stop.set()
        return 1
    print(transcript.rstrip())

    stop.set()
    if watcher is not None:
        watcher.join(timeout=3)
    time.sleep(args.settle)

    try:
        payload = snapshot(args)
    except Exception as exc:  # noqa: BLE001
        print(f"\ncould not read the dashboard: {exc}")
        return 1

    print("\n--- defender's view, tabulated ---")
    print_defender_table(payload)
    print(f"\nverdicts   : {payload.get('verdict_counts')}")
    print(f"actions    : {payload.get('action_counts')}")
    print(f"tactics    : {payload.get('tactic_counts')}")
    print(f"deceptions : {payload.get('deception_count')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
