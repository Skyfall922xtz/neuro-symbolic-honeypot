"""Contained, non-executing live-session core for an interactive honeypot demo.

This module is deliberately transport-agnostic: it accepts one command string and returns
one synthetic terminal response plus a defender-facing decision event. It does not create
network listeners, spawn processes, or evaluate user input as shell code. A future SSH
adapter can call this interface after its transport and containment design is approved.
"""

from __future__ import annotations

import csv
import posixpath
import shlex
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ..granular.behavior_table import CONDITION_ATTRS, to_decision_row
from ..honeypot.response import FamilyProfiles, PolicyPlanner
from ..eval.closed_loop import SessionState
from ..reasoning.granular_engine import KnowledgeGraphView, ReferenceIndex, classify
from ..reasoning.log_parser import Observation, Session, session_features

MAX_COMMAND_LENGTH = 512


@dataclass
class VirtualHost:
    """Small, deterministic Linux-like surface backed only by hard-coded fake data."""

    user: str = "root"
    cwd: str = "/root"
    hostname: str = "web-01"
    exposures: set[str] = field(default_factory=set)
    history: list[str] = field(default_factory=list)

    def apply_action(self, action_key: str) -> None:
        """Change the fake host surface. Actions never affect the real machine."""
        exposure_by_action = {
            "expose_credential_store": "credentials",
            "expose_system_inventory": "inventory",
            "expose_shell": "shell_history",
            "offer_network_path": "network_path",
            "expose_file_share": "file_share",
            "present_persistence_hook": "persistence",
            "degrade_defences": "degraded_defences",
        }
        exposure = exposure_by_action.get(action_key)
        if exposure:
            self.exposures.add(exposure)

    def run(self, command: str) -> str:
        """Render a response for a tiny allowlist; never invoke an operating-system shell."""
        self.history.append(command)
        try:
            argv = shlex.split(command, posix=True)
        except ValueError:
            return "bash: syntax error: simulated shell rejected malformed input"
        if not argv:
            return ""

        executable = posixpath.basename(argv[0]).lower()
        args = argv[1:]

        if executable in {"exit", "logout"}:
            return "Connection closed by remote host."
        if executable == "clear":
            return ""
        if executable in {"help", "?"}:
            return "Simulated commands: whoami id pwd hostname uname ls dir cat ps ip sudo systemctl exit"
        if executable == "whoami":
            return self.user
        if executable == "id":
            return "uid=0(root) gid=0(root) groups=0(root)"
        if executable == "pwd":
            return self.cwd
        if executable == "hostname":
            return self.hostname
        if executable == "uname":
            return "Linux web-01 5.15.0-1031-azure #39-Ubuntu SMP x86_64 GNU/Linux"
        if executable in {"ls", "dir"}:
            return self._list_dir(args)
        if executable == "cat":
            return self._cat(args)
        if executable in {"ps", "tasklist"}:
            lines = ["PID TTY          TIME CMD", "  1 ?        00:00:01 init", " 82 pts/0    00:00:00 sshd"]
            if "inventory" in self.exposures:
                lines.append("211 ?        00:00:00 nginx")
            if "persistence" in self.exposures:
                lines.append("308 ?        00:00:00 backup-agent")
            return "\n".join(lines)
        if executable == "ip":
            if args[:1] == ["route"]:
                if "network_path" in self.exposures:
                    return "default via 10.0.0.1 dev eth0\n10.0.4.0/24 via 10.0.0.1 dev eth0"
                return "default via 10.0.0.1 dev eth0"
            if args[:1] in (["addr"], ["address"]):
                return "1: lo: <LOOPBACK,UP>\n2: eth0: <BROADCAST,MULTICAST,UP> inet 10.0.0.12/24"
            return "Usage: ip [addr|route] (simulated)"
        if executable == "ifconfig":
            return "eth0: inet 10.0.0.12 netmask 255.255.255.0\nlo: inet 127.0.0.1"
        if executable == "sudo" and args[:1] == ["-l"]:
            return "User root may run the following commands on web-01:\n    (ALL) NOPASSWD: /usr/bin/systemctl status *"
        if executable in {"systemctl", "service"}:
            if "persistence" in self.exposures:
                return "backup-agent.service - nightly backup agent\nLoaded: loaded (/etc/systemd/system/backup-agent.service; enabled)\nActive: active (running)"
            return "Unit not found (simulated)."
        if executable in {"curl", "wget", "ssh", "nc", "ncat", "netcat"}:
            if "network_path" in self.exposures:
                return "Connecting to 10.0.4.8...\nConnection established (simulated; no network traffic sent)."
            return f"{executable}: network unavailable in simulated environment"
        if executable in {"touch", "mkdir", "cp", "mv", "rm", "chmod", "chown"}:
            return f"{executable}: operation recorded in simulated shell; no filesystem was changed"
        return f"bash: {argv[0]}: command not found (simulated shell)"

    def _list_dir(self, args: list[str]) -> str:
        target = args[-1] if args and not args[-1].startswith("-") else self.cwd
        if target in {"/", "/root", ".", self.cwd}:
            entries = [".bashrc", ".profile"]
            if "inventory" in self.exposures:
                entries.extend(["services.txt", "system-info.txt", "users.txt"])
            if "shell_history" in self.exposures:
                entries.append(".bash_history")
            if "file_share" in self.exposures:
                entries.append("shared")
            if "network_path" in self.exposures:
                entries.append("internal_hosts.txt")
            return "  ".join(entries)
        if target == "/etc":
            entries = ["hosts", "passwd", "hostname", "os-release"]
            if "credentials" in self.exposures:
                entries.append("shadow")
            if "degraded_defences" in self.exposures:
                entries.append("security-status.txt")
            if "persistence" in self.exposures:
                entries.append("systemd")
            return "  ".join(entries)
        if target == "/root/shared" and "file_share" in self.exposures:
            return "engineering  finance  readme.txt"
        if target == "/etc/systemd/system" and "persistence" in self.exposures:
            return "backup-agent.service"
        return ""

    def _cat(self, args: list[str]) -> str:
        if not args:
            return "cat: missing operand"
        target = args[-1]
        fake_files = {
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
            "/etc/hostname": self.hostname,
            "/etc/os-release": "NAME=Ubuntu\nVERSION=22.04.4 LTS (simulated)",
            "/root/services.txt": "nginx: 80/tcp\nsshd: 22/tcp",
            "/root/system-info.txt": "Host: web-01\nOS: Ubuntu 22.04 (simulated)\nRole: web server",
            "/root/users.txt": "root\nwww-data\nbackup",
            "/root/internal_hosts.txt": "10.0.4.8 fileserver\n10.0.4.12 db-staging",
            "/root/.bash_history": "whoami\nls -la\nsystemctl status nginx",
            "/root/shared/readme.txt": "Quarterly planning archive (simulated).",
            "/etc/security-status.txt": "endpoint monitoring: degraded (simulated)",
            "/etc/systemd/system/backup-agent.service": "[Service]\nExecStart=/usr/local/bin/backup-agent (simulated)",
        }
        if target == "/etc/shadow":
            if "credentials" in self.exposures:
                return "root:$6$demo$synthetic-hash-not-usable:20000:0:99999:7:::\nbackup:$6$demo$synthetic-hash-not-usable:20000:0:99999:7:::"
            return "cat: /etc/shadow: Permission denied"
        if target == "/root/shared" or target.startswith("/root/shared/"):
            if "file_share" not in self.exposures:
                return f"cat: {target}: No such file or directory"
        if target == "/etc/security-status.txt" and "degraded_defences" not in self.exposures:
            return f"cat: {target}: No such file or directory"
        if target not in fake_files:
            return f"cat: {target}: No such file or directory"
        return fake_files[target]


@dataclass
class LiveTurn:
    """One observation-to-response result suitable for terminal display or JSONL logging."""

    session_id: str
    index: int
    command: str
    response: str
    action: str
    mode: str
    verdict: str
    confidence: float
    candidate_count: int
    top_candidates: list[dict]
    uncertainty: float
    survivors: int
    latency_ms: float
    closed: bool = False

    def as_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "index": self.index,
            "command": self.command,
            "response": self.response,
            "action": self.action,
            "mode": self.mode,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "candidate_count": self.candidate_count,
            "top_candidates": self.top_candidates,
            "uncertainty": round(self.uncertainty, 4),
            "survivors": self.survivors,
            "latency_ms": round(self.latency_ms, 3),
            "closed": self.closed,
        }


class LiveSessionEngine:
    """Feed line-oriented commands through the current granular response pipeline."""

    def __init__(self, ref: ReferenceIndex, planner: PolicyPlanner,
                 kg: KnowledgeGraphView | None = None, *, session_id: str | None = None,
                 host: VirtualHost | None = None) -> None:
        self.ref = ref
        self.planner = planner
        self.kg = kg
        self.session_id = session_id or f"live-{uuid.uuid4().hex[:10]}"
        self.host = host or VirtualHost()
        self.observations: list[Observation] = []
        self.state = SessionState()
        self.closed = False

    @classmethod
    def from_artifacts(cls, processed_dir: Path, *, session_id: str | None = None) -> "LiveSessionEngine":
        """Load the existing training-only pipeline artifacts; no DB or model is started."""
        table_path = processed_dir / "behavior_dataset.csv"
        with table_path.open(encoding="utf-8", newline="") as fh:
            raw_rows = list(csv.DictReader(fh))
        train_rows = [to_decision_row(row) for row in raw_rows if row.get("split") == "train"]
        if not train_rows:
            raise ValueError(f"No training rows found in {table_path}")
        ref = ReferenceIndex.build(train_rows, CONDITION_ATTRS, "technique_id")
        profiles = FamilyProfiles.build(train_rows)
        kg = KnowledgeGraphView.load(processed_dir)
        return cls(ref, PolicyPlanner(profiles, kg), kg, session_id=session_id)

    def process(self, command: str) -> LiveTurn:
        """Classify one bounded line and return a response from the synthetic host only."""
        if self.closed:
            raise RuntimeError("session is closed")
        if not isinstance(command, str):
            raise TypeError("command must be a string")
        if len(command) > MAX_COMMAND_LENGTH:
            raise ValueError(f"command exceeds {MAX_COMMAND_LENGTH} characters")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in command):
            raise ValueError("commands must not contain control characters")
        normalized = command.strip()
        if not normalized:
            raise ValueError("command must not be empty")

        started = time.perf_counter()
        index = len(self.observations)
        observation = Observation(
            session_id=self.session_id,
            index=index,
            command=normalized,
            timestamp=datetime.now(timezone.utc).isoformat(),
            user=self.host.user,
            cwd=self.host.cwd,
            platform="linux",
            executor="sh",
            elevation_required=False,
        )
        self.observations.append(observation)
        row = observation.attributes()
        verdict = classify(row, self.ref, self.kg)
        uncertainty = self.state.update(set(verdict.upper), verdict.memberships)
        session = Session(session_id=self.session_id, observations=list(self.observations))
        policy = self.planner.plan(verdict, session_features(session))
        self.host.apply_action(policy.action.key)
        response = self.host.run(normalized)
        closed = normalized.split(maxsplit=1)[0].lower() in {"exit", "logout"}
        self.closed = closed or policy.action.key == "terminate"
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        top_candidates = [
            {"technique_id": technique, "membership": round(float(membership), 4),
             "name": self.kg.name(technique) if self.kg else None}
            for technique, membership in verdict.ranked[:5]
        ]
        return LiveTurn(
            session_id=self.session_id,
            index=index,
            command=normalized,
            response=response,
            action=policy.action.key,
            mode=policy.mode,
            verdict=verdict.verdict,
            confidence=float(verdict.confidence),
            candidate_count=len(verdict.upper),
            top_candidates=top_candidates,
            uncertainty=uncertainty,
            survivors=len(self.state.survivors) if self.state.survivors is not None else 0,
            latency_ms=elapsed_ms,
            closed=self.closed,
        )
