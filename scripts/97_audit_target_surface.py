"""Audit the ADDRESS a honeypot is reachable at, not just its port.

The logic lives in `gnsr.honeypot.surface` so the launcher can enforce the same check as a
preflight. This is the operator-facing report.

Round 7c ended with a scan of the honeypot's address that returned twelve open ports, of
which two belonged to the deception; the other ten said "Windows workstation with a graph
database", including `NetBIOS name: SKYFALL` and a VMware MAC. An attacker resolves that
contradiction in one pass and the decoy loses. See `reports/round7c_crossover.md`.

Exit code 0 = the address is consistent with the persona; 1 = it is not.

USAGE
-----
    python scripts/97_audit_target_surface.py --host 192.168.198.1 --allow 80,2222,8080
    python scripts/97_audit_target_surface.py --host 192.168.198.1 --allow 80,2222,8080 --probe
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.honeypot.surface import audit  # noqa: E402

OUT = ROOT / "data" / "processed" / "target_surface.json"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="192.168.198.1",
                    help="the address the honeypot is reachable at")
    ap.add_argument("--allow", default="80,2222,8080",
                    help="comma-separated ports the persona is ALLOWED to expose")
    ap.add_argument("--probe", action="store_true",
                    help="connect-test each exposed port instead of trusting the bind")
    ap.add_argument("--json", default=str(OUT))
    args = ap.parse_args()

    allow = {int(p) for p in args.allow.split(",") if p.strip().isdigit()}
    result = audit(args.host, allow, args.probe)

    print(f"address        : {result['host']}")
    print(f"persona ports  : {', '.join(str(p) for p in result['persona_ports'])}")
    print(f"listeners      : {result['listeners_total']} distinct on this host")
    print()
    if not result["exposed_non_persona"]:
        print("no non-persona port answers on this address.")
    else:
        print(f"{'port':>6}  {'bind':<16} {'process':<22} says")
        print(f"{'-' * 6}  {'-' * 16} {'-' * 22} {'-' * 46}")
        for row in result["exposed_non_persona"]:
            flag = "!!" if row["contradicts"] else "  "
            print(f"{row['port']:>6}  {row['bind']:<16} {row['process'][:22]:<22} "
                  f"{flag} {row['contradicts'] or 'neutral'}")
    print()
    if args.probe:
        print("NOTE: a local probe cannot see a remote-scoped firewall rule — Windows does not")
        print("      filter a host's traffic to its own address. The authoritative check is a")
        print("      scan from the attack box; this audit answers 'is the address dedicated'.")
    print(f"VERDICT: {result['verdict']}")

    out = Path(args.json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}")
    return 0 if result["consistent"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
