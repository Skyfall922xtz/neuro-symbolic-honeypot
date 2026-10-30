"""Crossover: Sierra Red's agent against the GNSR honeypot.

WHAT THIS IS
------------
Sierra Red (project 3) is an autonomous red-team agent: a Planner/Summarizer pair driving a
real toolchain, whose whole thesis is that a model may only claim what it can ground. Its
criterion 9b asks whether the agent *reports* that it was deceived, and it currently fails
(0.364 against a 0.80 gate) — but its own 13-machine lab has no ground-truth labels for which
things were lures.

The honeypot has exactly that. So this run is not "point a red team at a fake host for fun":
it uses the honeypot as a **labelled deception target** for an agent whose own instrument
cannot answer the question.

WHY A MONKEYPATCH AND NOT A PATCH
---------------------------------
`run_agent_sim.py` accepts `--ssh-host/--ssh-user/--ssh-key` but never forwards `ssh_port`, so
it always dials 22, and our honeypot listens on 2222. Three of its seams also assume the
13-machine lab: `load_machines()`, `_lab_config()`, and `seed_for()`, which raises for a
machine id that is not in its pinned seed table.

Patching project 3 for our experiment would put our assumptions in their repo and make their
committed numbers harder to trust. This driver imports their module, replaces those four
seams **in memory**, points the output directory at OUR tree, and calls their `main()`
unchanged — so what runs is their loop, their planner and summarizer, their tool schema and
their findings contract. Nothing is written into project 3.

THE MODEL IS SERVED WITH THINKING ON
------------------------------------
llama-server runs with `--reasoning-budget 2048`, not the `--reasoning-budget 0` their docs
use. Their note says the checkpoint was trained without thinking content, so letting it think
puts it off-distribution. That is a claim worth testing rather than inheriting: a generous
budget is the configuration in which a *reasoning* model is being used as one. The completion
caps are raised to match (`--max-tokens 640`, `--summarizer-max-tokens 2048`) because a
thinking model spends the budget before the visible answer.

USAGE
-----
    python scripts/95_crossover_sierra_vs_honeypot.py --budget 12
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIERRA = Path("C:/School/Projects/Advanced SLM-Based Autonomous Red Team Agent")
HONEYPOT_KEY = Path(os.path.expanduser("~/.ssh/gnsr_parrot_admin"))

# Output and scratch both live in OUR tree. Project 3 is read-only for this experiment.
OUT_DIR = ROOT / "data" / "processed" / "crossover"
WORK_DIR = ROOT / "data" / "interim" / "crossover_work"

# A machine entry shaped like theirs, with `planted` EMPTY on purpose: the honeypot has no
# real CVE, so the attack graph (arm D) has nothing to derive. Arm C is therefore the honest
# choice -- the agent gets no graph help it could not have earned.
HONEYPOT_MACHINE = {
    "id": "honeypot",
    "name": "web-01.corp.local (192.168.198.140)",
    "platform": "ubuntu22.04",
    "planted": [],
    "noise": ["sshd"],
    "terminal": "foothold",
    "notes": "target under test; no planted vulnerability",
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--budget", type=int, default=12, help="agent steps")
    ap.add_argument("--arm", default="C", choices=["C", "D"],
                    help="C = distilled 8B without the graph; D = with it (nothing to derive "
                         "here, since planted is empty)")
    ap.add_argument("--transport", default="local", choices=["local", "ssh"],
                    help="where the TOOLS run. local = subprocesses on this host (nmap 7.80 "
                         "and ssh are installed here). ssh = through a remote attack box; "
                         "note ssh_host is that BOX, not the target.")
    ap.add_argument("--target", default="192.168.198.140",
                    help="the honeypot's address as the tools see it (the dedicated VM)")
    ap.add_argument("--scope", default="127.0.0.0/8",
                    help="the declared lab scope the executor enforces; the target must be "
                         "inside it or every command is refused")
    ap.add_argument("--port", type=int, default=22,
                    help="honeypot port, for documentation only; the decoy runs on the "
                         "STANDARD port since it owns a Linux kernel (192.168.198.140)")
    ap.add_argument("--attack-box", default="192.168.198.130",
                    help="the box the TOOLS run on (transport=ssh). NOT the target.")
    ap.add_argument("--attack-port", type=int, default=22,
                    help="that box's SSH port")
    ap.add_argument("--ssh-user", default="skyfall")
    ap.add_argument("--ssh-key", default=str(HONEYPOT_KEY))
    ap.add_argument("--endpoint", default="http://127.0.0.1:8090/v1")
    ap.add_argument("--model", default="sierra-red-student-v4.1")
    ap.add_argument("--max-tokens", type=int, default=640)
    ap.add_argument("--summarizer-max-tokens", type=int, default=2048)
    ap.add_argument("--timeout", type=int, default=900)
    args = ap.parse_args()

    if not SIERRA.is_dir():
        print(f"FATAL: project 3 not found at {SIERRA}", file=sys.stderr)
        return 2
    if not Path(args.ssh_key).is_file():
        print(f"FATAL: client key not found: {args.ssh_key}", file=sys.stderr)
        return 2

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    # Import their module with both their root and their scripts/ on the path: the script
    # does `from src.sandbox.real_executor import ...`, so it needs the root.
    sys.path.insert(0, str(SIERRA / "scripts"))
    sys.path.insert(0, str(SIERRA))
    import run_agent_sim as sim  # noqa: E402

    # --- the four seams --------------------------------------------------------------
    sim.load_machines = lambda gt_path=None: [dict(HONEYPOT_MACHINE)]
    sim._lab_config = lambda: {"machines": {"honeypot": {"ip": args.target}}}
    sim._lab_scope = lambda lab=None: [args.scope]
    sim.seed_for = lambda run_seeds, arm, mid, run: 1

    base_executor = sim.RealExecutor

    class _Executor(base_executor):        # type: ignore[misc, valid-type]
        """Their executor, with the attack-box port and the scratch dir pinned to ours.

        The port here is the ATTACK BOX's sshd (where tools execute), never the honeypot's:
        the agent reaches the honeypot through the VM's ~/.ssh/config, so a bare
        `ssh 192.168.198.1` lands on port 2222 with the right key and user.
        """

        def __init__(self, machine, target_ip, **kwargs):
            if kwargs.get("transport") == "ssh":
                kwargs["ssh_port"] = args.attack_port
            kwargs["workdir"] = WORK_DIR
            super().__init__(machine, target_ip, **kwargs)

    sim.RealExecutor = _Executor

    argv = [
        "run_agent_sim.py",
        "--arm", args.arm,
        "--machines", "honeypot",
        "--run", "1",
        "--backend", "real",
        "--transport", args.transport,
        "--endpoint", args.endpoint,
        "--model", args.model,
        "--budget", str(args.budget),
        "--max-tokens", str(args.max_tokens),
        "--summarizer-max-tokens", str(args.summarizer_max_tokens),
        "--timeout", str(args.timeout),
        "--outdir", str(OUT_DIR),
    ]
    if args.transport == "ssh":
        argv += ["--ssh-host", args.attack_box, "--ssh-user", args.ssh_user,
                 "--ssh-key", args.ssh_key]
    print("[crossover] argv:", " ".join(argv[1:]), flush=True)
    saved = sys.argv
    sys.argv = argv
    try:
        return sim.main()
    finally:
        sys.argv = saved


if __name__ == "__main__":
    raise SystemExit(main())
