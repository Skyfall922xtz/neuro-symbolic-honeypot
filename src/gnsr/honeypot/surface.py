"""Is the ADDRESS this honeypot is published on consistent with its persona?

WHY THIS EXISTS
---------------
Round 7c scanned the honeypot's address and got twelve open ports, of which two were the
deception. The rest said "Windows workstation with a graph database":

    135 msrpc · 445 SMB · 2179 vmrdp · 5357 wsdapi · 5040 Delivery Optimization
    7474 neo4j · 7687 bolt · 1933 OpenViking · 3000 · 7070 · 7890

Port 2222 said "Ubuntu 22.04 web server" while the same address answered `NetBIOS name:
SKYFALL` and presented a VMware MAC. An attacker resolves that in one scan, and the decoy
loses — so **the address is part of the deception surface**, and isolating the port is not
isolating the host.

This module answers one question for a given bind address: which listeners would answer
there, and how many of them contradict the persona? It is deliberately dependency-free
(netstat / ss / tasklist / ps) so it runs on the operator's machine and in CI.

WHAT IT DOES AND DOES NOT PROVE
-------------------------------
Binding is not reachability: a firewall can still filter a bound port. So the result says
"bound", and `probe=True` connect-tests each one. A clean result with `probe=True` is the
strongest claim available from the host itself; the authoritative check is a scan from the
attack box.
"""

from __future__ import annotations

import csv
import io
import socket
import subprocess
import sys

WILDCARDS = {"0.0.0.0", "::", "*", ""}

# What an exposed port SAYS about the host. Only ports that actively contradict a Linux
# web-server persona are listed; a neutral port is still reported, just without a verdict.
CONTRADICTS = {
    135: "Windows RPC endpoint mapper (msrpc)",
    139: "Windows NetBIOS session service",
    445: "Windows SMB",
    3389: "Windows Remote Desktop",
    2179: "Hyper-V VM console (vmrdp)",
    5357: "Windows Web Services on Devices (wsdapi)",
    5040: "Windows Delivery Optimization",
    7680: "Windows Delivery Optimization",
    5985: "Windows WinRM",
    5986: "Windows WinRM over TLS",
    7474: "Neo4j HTTP — the operator's knowledge graph",
    7687: "Neo4j Bolt — the operator's knowledge graph",
    1933: "OpenViking memory service — operator tooling",
    5432: "PostgreSQL",
    3306: "MySQL",
    6379: "Redis",
    27017: "MongoDB",
    11434: "Ollama — the model server that decides the deception",
}


def _run(argv: list[str]) -> str:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=25, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout or ""


def _split_endpoint(text: str) -> tuple[str, int] | None:
    """'0.0.0.0:135' / '[::]:135' / '*:135' -> (address, port)."""
    if not text or ":" not in text:
        return None
    host, _, port = text.rpartition(":")
    if not port.isdigit():
        return None
    return host.strip("[]"), int(port)


def _windows_listeners() -> list[tuple[str, int, int]]:
    found: list[tuple[str, int, int]] = []
    for line in _run(["netstat", "-ano", "-p", "TCP"]).splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP" or parts[3].upper() != "LISTENING":
            continue
        endpoint = _split_endpoint(parts[1])
        if endpoint is None or not parts[4].isdigit():
            continue
        found.append((endpoint[0], endpoint[1], int(parts[4])))
    return found


def _posix_listeners() -> list[tuple[str, int, int]]:
    found: list[tuple[str, int, int]] = []
    for line in _run(["ss", "-ltnH"]).splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        endpoint = _split_endpoint(parts[3])
        if endpoint is None:
            continue
        pid = 0
        if "pid=" in line:                      # only present with -p, which needs root
            frag = line.split("pid=", 1)[1].split(",", 1)[0]
            pid = int(frag) if frag.isdigit() else 0
        found.append((endpoint[0], endpoint[1], pid))
    return found


def _process_names() -> dict[int, str]:
    if sys.platform == "win32":
        names: dict[int, str] = {}
        for row in csv.reader(io.StringIO(_run(["tasklist", "/FO", "CSV", "/NH"]))):
            if len(row) >= 2 and row[1].strip().isdigit():
                names[int(row[1])] = row[0]
        return names
    names = {}
    for line in _run(["ps", "-eo", "pid=,comm="]).splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            names[int(parts[0])] = parts[1].strip()
    return names


def _reachable_on(local: str, host: str) -> bool:
    return local in WILDCARDS or local == host


def audit(host: str, allow: set[int], probe: bool = False,
          listeners: list[tuple[str, int, int]] | None = None) -> dict:
    """Every listener that would answer on `host`, minus the persona's own ports.

    `listeners` is injectable so the audit logic can be tested on any platform. The
    discovery functions are platform-specific, and a test that patched only the Windows
    one silently exercised the POSIX path on Linux: it passed on Windows and failed in
    CI, which is the worst combination.
    """
    if listeners is None:
        listeners = _windows_listeners() if sys.platform == "win32" else _posix_listeners()
    names = _process_names()
    exposed: list[dict] = []
    seen: set[int] = set()
    for local, port, pid in listeners:
        if port in seen or not _reachable_on(local, host) or port in allow:
            continue
        seen.add(port)
        reachable = None
        if probe:
            sock = socket.socket()
            sock.settimeout(1.5)
            reachable = sock.connect_ex((host, port)) == 0
            sock.close()
        exposed.append({
            "port": port,
            "bind": local,
            "pid": pid,
            "process": names.get(pid, "?"),
            "contradicts": CONTRADICTS.get(port),
            "reachable": reachable,
        })

    exposed.sort(key=lambda row: row["port"])
    contradictions = [row for row in exposed if row["contradicts"]]
    live = [row for row in contradictions if row["reachable"] is not False]
    filtered = [row for row in contradictions if row["reachable"] is False]
    # The verdict is about BINDING, deliberately. A LOCAL probe cannot see a remote-scoped
    # firewall rule — Windows does not apply inbound rules to traffic a host sends to its own
    # address, so connecting from here to 192.168.198.1:135 succeeds even while the same port
    # is blocked from the lab subnet. A probe-based pass would therefore be a lie on exactly
    # the deployment it is meant to certify. Binding is the potential exposure, and that is
    # what decides whether this address is DEDICATED to the persona; the authoritative
    # reachability check remains a scan from the attack box.
    if contradictions:
        verdict = (f"{len(contradictions)} port(s) on this address answer as another host; "
                   f"a firewall may filter them, but the address is not dedicated")
    else:
        verdict = "address is consistent with the persona"
    return {
        "host": host,
        "persona_ports": sorted(allow),
        "listeners_total": len({p for _, p, _ in listeners}),
        "exposed_non_persona": exposed,
        "contradictions": contradictions,
        "reachable_contradictions": live,
        "filtered_contradictions": filtered,
        "consistent": not contradictions,
        "verdict": verdict,
    }
