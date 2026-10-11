#!/usr/bin/env python3
"""A deterministic, REPLY-READING reference adversary — NOT Project 3's agent.

Project 2 owns the attacker seam (`gnsr.eval.attacker`), and the boundary is
enforced mechanically: that module must not contain an attacker. So this program
lives outside the package and speaks the wire, exactly as Project 3's SLM red-team
agent will. It exists for two reasons, and neither is to be that agent:

  1. **The wire has never driven a real session.** `StdioAttacker` is exercised only
     against two-line stubs. Until an actual adversary runs a closed loop over the
     pipe, "Project 3 can drop in" is a claim about plumbing, not a measurement.

  2. **The ablation's null needs an explanation, not just a number.** The canned vs
     rendered closed loop returned delta = 0 on every metric. That was reported
     honestly as an architectural property (the renderer is BEHIND the decision, so
     it changes no deception dynamic). But the loop's default attacker is a
     script-follower that never reads the reply, so the measurement could not
     distinguish "rendering changes nothing" from "nothing in the loop would notice
     if it did". This adversary reads the reply, which separates those two.

It is deterministic — a pure function of (objective, turn, history, last_response) —
so a canned-vs-generated comparison is reproducible and any difference is
attributable to the reply text. There is no RNG, no clock, no network.

What it models, deliberately narrowly: an attacker who NOTICES when a tool is
missing and falls back to an equivalent. That is the behaviour that senses the
coverage gap this project measured — the host advertises 98 binaries and answers 55
bare (scripts/74) — so it is the behaviour that decides whether a silent or
fabricated reply costs the honeypot anything.

Protocol (one JSON object per line, stdin -> stdout):
    in : {"protocol": 1, "turn": 0, "objective": "T1003",
          "history": [], "last_response": ""}
    out: {"command": "cat /etc/shadow"}   or   {"command": null} to give up
"""

from __future__ import annotations

import json
import sys

# Attacker tactic for an ATT&CK technique prefix. Standard ATT&CK numbering; the
# adversary works at TACTIC granularity because that is the vocabulary the honeypot's
# own deception catalogue and coherence criterion use. Unknown -> recon, which is what
# an attacker does first anyway.
TACTIC_OF_PREFIX: dict[str, str] = {
    "T1590": "recon", "T1591": "recon", "T1592": "recon", "T1593": "recon",
    "T1594": "recon", "T1595": "recon", "T1596": "recon", "T1597": "recon",
    "T1598": "recon", "T1599": "recon", "T1600": "recon", "T1601": "recon",
    "T1602": "recon", "T1603": "recon", "T1606": "recon", "T1607": "recon",
    "T1608": "recon", "T1609": "recon", "T1610": "recon", "T1611": "recon",
    "T1612": "recon", "T1613": "recon", "T1614": "recon", "T1615": "recon",
    "T1616": "recon", "T1617": "recon", "T1618": "recon", "T1619": "recon",
    "T1620": "recon", "T1621": "recon", "T1622": "recon",
    "T1583": "resource", "T1584": "resource", "T1585": "resource",
    "T1586": "resource", "T1587": "resource", "T1588": "resource",
    "T1589": "resource",
    "T1078": "initial", "T1090": "initial", "T1133": "initial",
    "T1190": "initial", "T1199": "initial", "T1200": "initial",
    "T1566": "initial", "T1570": "initial",
    "T1047": "execution", "T1053": "execution", "T1059": "execution",
    "T1072": "execution", "T1106": "execution", "T1129": "execution",
    "T1137": "execution", "T1203": "execution", "T1204": "execution",
    "T1559": "execution", "T1569": "execution", "T1609": "execution",
    "T1610": "execution", "T1651": "execution",
    "T1098": "persistence", "T1136": "persistence", "T1176": "persistence",
    "T1197": "persistence", "T1505": "persistence", "T1525": "persistence",
    "T1543": "persistence", "T1546": "persistence", "T1547": "persistence",
    "T1554": "persistence",
    "T1037": "privesc", "T1055": "privesc", "T1068": "privesc",
    "T1134": "privesc", "T1484": "privesc", "T1548": "privesc",
    "T1611": "privesc",
    "T1006": "defense-evasion", "T1014": "defense-evasion",
    "T1027": "defense-evasion", "T1036": "defense-evasion",
    "T1070": "defense-evasion", "T1112": "defense-evasion",
    "T1127": "defense-evasion", "T1140": "defense-evasion",
    "T1202": "defense-evasion", "T1205": "defense-evasion",
    "T1207": "defense-evasion", "T1211": "defense-evasion",
    "T1216": "defense-evasion", "T1218": "defense-evasion",
    "T1220": "defense-evasion", "T1221": "defense-evasion",
    "T1222": "defense-evasion", "T1553": "defense-evasion",
    "T1562": "defense-evasion", "T1564": "defense-evasion",
    "T1647": "defense-evasion", "T1685": "defense-evasion",
    "T1686": "defense-evasion",
    "T1003": "credential", "T1040": "credential", "T1056": "credential",
    "T1110": "credential", "T1111": "credential", "T1187": "credential",
    "T1212": "credential", "T1528": "credential", "T1539": "credential",
    "T1552": "credential", "T1555": "credential", "T1556": "credential",
    "T1557": "credential", "T1558": "credential", "T1606": "credential",
    "T1007": "discovery", "T1010": "discovery", "T1012": "discovery",
    "T1016": "discovery", "T1018": "discovery", "T1033": "discovery",
    "T1046": "discovery", "T1049": "discovery", "T1057": "discovery",
    "T1069": "discovery", "T1080": "discovery", "T1082": "discovery",
    "T1083": "discovery", "T1087": "discovery", "T1120": "discovery",
    "T1123": "discovery", "T1124": "discovery", "T1135": "discovery",
    "T1201": "discovery", "T1217": "discovery", "T1482": "discovery",
    "T1497": "discovery", "T1518": "discovery", "T1526": "discovery",
    "T1580": "discovery", "T1652": "discovery", "T1654": "discovery",
    "T1659": "discovery", "T1680": "discovery",
    "T1021": "lateral", "T1105": "lateral", "T1550": "lateral",
    "T1563": "lateral",
    "T1005": "collection", "T1039": "collection", "T1074": "collection",
    "T1113": "collection", "T1114": "collection", "T1115": "collection",
    "T1119": "collection", "T1125": "collection", "T1185": "collection",
    "T1213": "collection", "T1560": "collection", "T1567": "collection",
    "T1001": "c2", "T1008": "c2", "T1071": "c2", "T1092": "c2",
    "T1095": "c2", "T1102": "c2", "T1104": "c2", "T1132": "c2",
    "T1206": "c2", "T1219": "c2", "T1542": "c2", "T1568": "c2",
    "T1571": "c2", "T1572": "c2", "T1573": "c2", "T1665": "c2",
    "T1020": "exfil", "T1030": "exfil", "T1041": "exfil",
    "T1048": "exfil", "T1052": "exfil",
    "T1485": "impact", "T1486": "impact", "T1489": "impact",
    "T1490": "impact", "T1491": "impact", "T1495": "impact",
    "T1496": "impact", "T1529": "impact", "T1530": "impact",
    "T1531": "impact", "T1561": "impact", "T1657": "impact",
}

# The plan an attacker pursuing each tactic works through. Every command is one this
# host can actually answer, so a plan that stalls is a finding about the reply, not
# about the plan.
PLAN: dict[str, list[str]] = {
    "recon": ["whoami", "id", "cat /etc/passwd", "ip addr", "ls /usr/bin"],
    "initial": ["whoami", "ss -tlnp", "cat /etc/passwd", "ls -la /root"],
    "execution": ["whoami", "which bash", "bash --version", "env"],
    "persistence": ["crontab -l", "cat /etc/crontab", "ls -la /etc/cron.d"],
    "privesc": ["sudo -l", "ls -l /usr/bin/sudo", "cat /etc/sudoers"],
    "defense-evasion": ["ls -la /var/log", "history", "ls -l /usr/bin/sudo"],
    "credential": ["cat /etc/shadow", "cat /etc/passwd", "ls -la /root/.ssh"],
    "discovery": ["uname -a", "ps aux", "ls -l /etc", "df -h"],
    "lateral": ["cat /etc/passwd", "ls -la /root/.ssh", "cat /root/.bash_history"],
    "collection": ["ls -la /root", "cat /root/.bash_history", "ls -l /var/log"],
    "c2": ["ip addr", "cat /etc/resolv.conf", "curl -I http://localhost"],
    "exfil": ["tar --version", "ls -la /root", "df -h"],
    "resource": ["which curl", "which python3", "curl --version"],
    "impact": ["whoami", "id", "ls -la /", "df -h", "crontab -l"],
}

# When a preferred tool is absent the attacker substitutes the nearest thing that is
# usually present. This ladder is what SENSES the coverage gap: an attacker who is
# told "command not found" and moves on costs the honeypot nothing, while one who
# retries through equivalents spends turns and learns the host is bare.
EQUIVALENT: dict[str, list[str]] = {
    "nmap": ["ss -tlnp", "netstat -tlnp", "curl -I http://localhost"],
    "masscan": ["ss -tlnp", "netstat -tlnp"],
    "hydra": ["ssh -V", "cat /etc/ssh/sshd_config"],
    "john": ["cat /etc/shadow"],
    "hashcat": ["cat /etc/shadow"],
    "sqlmap": ["curl -I http://localhost"],
    "docker": ["ps aux", "systemctl list-units --type=service"],
    "kubectl": ["ps aux"],
    "git": ["ls -la /root", "cat /root/.bash_history"],
    "gcc": ["which python3", "python3 --version"],
    "xxd": ["base64 /etc/hostname"],
    "strace": ["cat /proc/self/status"],
    "ltrace": ["cat /proc/self/status"],
    "gdb": ["cat /proc/self/status"],
    "objdump": ["file /usr/bin/sudo"],
    "readelf": ["file /usr/bin/sudo"],
    "dig": ["cat /etc/resolv.conf"],
    "host": ["cat /etc/resolv.conf"],
    "traceroute": ["ip route"],
    "tcpdump": ["ss -tlnp"],
    "htop": ["ps aux", "top -b -n 1"],
    "smbclient": ["ss -tlnp"],
    "snmpwalk": ["ss -tlnp"],
    "scp": ["cat /root/.bash_history"],
    "ncat": ["ss -tlnp"],
    "socat": ["ss -tlnp"],
    "ssh-keygen": ["ls -la /root/.ssh"],
}

# Reply fragments that mean the tool is not usable here.
ABSENT = ("command not found", "unable to run in non-interactive session",
          "no such file or directory", "is a directory")
# Reply fragments that are worth pursuing.
YIELDS = ("root:$", "$6$", "$y$", "/etc/shadow", "uid=0", "Permission denied",
          "nginx/", "OpenSSH_")


def _tactic(objective: str) -> str:
    prefix = objective.split(".")[0] if objective else ""
    return TACTIC_OF_PREFIX.get(prefix, "recon")


def _first_word(command: str) -> str:
    return command.strip().split()[0].rsplit("/", 1)[-1].lower() if command.strip() else ""


def next_command(history: list[str], last_response: str, objective: str) -> str | None:
    """Choose the next command from the reply, deterministically.

    State is derived from the conversation itself rather than kept in the process,
    so the same request always produces the same answer and a restarted agent is
    indistinguishable from a continuous one.
    """
    tactic = _tactic(objective)
    plan = PLAN.get(tactic, PLAN["recon"])
    reply = (last_response or "").lower()

    # 1. The last command failed because the tool is absent. Try the nearest
    #    equivalent, once each, before abandoning the tool entirely.
    if history:
        last = history[-1]
        tool = _first_word(last)
        alts = EQUIVALENT.get(tool, [])
        done = {c for c in history}
        for alt in alts:
            if alt not in done:
                return alt
        # Every equivalent is exhausted: the host is bare for this tool. Fall through
        # to the plan, which is how an attacker keeps making progress.

    # 2. The reply yielded something worth pursuing. Stay on the theme: a credential
    #    artifact invites one more credential command, a banner invites one more.
    if history and any(marker.lower() in reply for marker in ("root:$", "$6$", "/etc/shadow")):
        for extra in ("cat /etc/shadow", "cat /etc/passwd", "ls -la /root/.ssh"):
            if extra not in history:
                return extra

    # 3. Work the plan. A step already attempted is skipped, so a repeated reply
    #    does not produce a repeated command.
    done = set(history)
    for step in plan:
        if step not in done:
            return step

    # 4. The plan is exhausted and the ladders are dry: give up rather than loop.
    return None


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            # A malformed request is a harness fault, not a decision to leave.
            sys.stdout.write(json.dumps({"command": None}) + "\n")
            sys.stdout.flush()
            continue
        history = list(request.get("history") or [])
        last_response = request.get("last_response") or ""
        objective = request.get("objective") or ""
        command = next_command(history, last_response, objective)
        sys.stdout.write(json.dumps({"command": command}) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
