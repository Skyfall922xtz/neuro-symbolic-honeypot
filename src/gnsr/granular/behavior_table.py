"""Phase 2 / Task 2.1 — observation representation and attribute coarsening.

Task 2.0 showed the problem: `primary_binary` has 565 distinct values across the
corpus. Fed in raw, it collapses the indiscernibility partition into near-singletons
and inflates gamma (0.45 -> 0.77) — memorisation, not generalisation.

This module builds the *decision table* the Rough/Fuzzy layer actually consumes:

1. **Coarsen `primary_binary` -> `binary_family`.** Each observed command's leading
   token is mapped to one of a small, mutually exclusive set of behavioural families.
   This is a genuine information granule: many commands, one behavioural category.
2. **Handle Atomic Red Team artifacts.** Unresolved `#{placeholder}` input arguments
   and PowerShell/shell *language constructs* (if/for/[, $vars, cmdlets) are not
   binaries and must be labelled as such rather than pretending to be tools.
3. **Coarsen `platform` -> `platform_group`** (10 values -> 4).
4. **Bucket `arg_count`** into an ordinal attribute.

Output attributes (all low-cardinality, suitable for indiscernibility analysis):
    binary_family, platform_group, executor, elevation_required, has_network,
    has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# Family assignment. Each token maps to EXACTLY ONE family (no overlap), so the
# discretization is deterministic.
# ---------------------------------------------------------------------------
_EXACT: dict[str, str] = {}

def _assign(family: str, tokens: str) -> None:
    for t in tokens.split():
        _EXACT[t] = family


# shells / script interpreters
_assign("shell", """
cmd cmd.exe powershell powershell.exe pwsh pwsh.exe bash sh zsh ksh csh dash tcsh
python python3 python.exe perl ruby node node.exe php lua osascript
""")

# execution primitives
_assign("execution", """
iex invoke-expression start-process start-job add-type import-module set export
call rundll32 rundll32.exe regsvr32 regsvr32.exe msiexec msiexec.exe mshta mshta.exe
wmic wmic.exe forfiles at at.exe runas runas.exe
sudo su doas psexec
""")

# discovery / enumeration
_assign("discovery", """
whoami id hostname systeminfo uname ipconfig ifconfig ip netstat ss arp route
nslookup dig tasklist ps ls dir find findstr dsquery dsget gpresult nltest klist
getmac lsof net net.exe net1 quser query sysinfo dmidecode
""")

# credential access
_assign("credential_access", """
mimikatz procdump procdump.exe sekurlsa lsass hashdump secretsdump kerberoast
rubeus kekeo gsecdump wce pwdump comsvcs nanodump lazagne keepass
dcsync safedump sharpdump mimikatz.exe invoke-mimikatz
""")

# network / transfer / download
_assign("network_transfer", """
curl wget certutil certutil.exe bitsadmin bitsadmin.exe scp sftp ssh ftp tftp
nc ncat netcat socat telnet msiexec ping
invoke-webrequest iwr invoke-restmethod irm start-bitstransfer downloadstring downloadfile
""")

# file operations
_assign("file_ops", """
cat type echo copy copy-item cp move move-item mv xcopy robocopy mkdir new-item
touch del rm remove-item dd tar zip unzip 7z rar gzip set-content out-file tee
""")

# persistence / scheduling
_assign("persistence", """
schtasks schtasks.exe crontab systemctl service sc sc.exe launchctl
reg reg.exe new-itemproperty set-itemproperty
""")

# defense evasion / impairment
_assign("defense_evasion", """
netsh netsh.exe vssadmin wbadmin bcdedit auditpol wevtutil takeown icacls cacls
attrib set-mppreference
""")

# impact
_assign("impact", """
cipher openssl gpg
""")

# Atomic Red Team unresolved input arguments (#{...})
_PLACEHOLDER = re.compile(r"^#\{.*\}$")
# shell / scripting language constructs, not binaries
_SCRIPT_KEYWORDS = {
    "if", "for", "while", "until", "do", "done", "then", "else", "fi", "esac",
    "function", "return", "exit", "foreach", "switch", "try", "catch", "finally",
    "begin", "process", "end", "param", "set", "export", "local", "declare",
}
# PowerShell approved verbs used with a noun (Get-Item, Set-Content, ...)
_PS_VERB = re.compile(
    r"^(get|set|new|remove|add|invoke|start|stop|out|import|export|write|read|"
    r"copy|move|test|select|where|foreach|measure|convertto|convertfrom|"
    r"register|unregister|enable|disable|install|uninstall)-"
)

FAMILIES = (
    "shell", "execution", "discovery", "credential_access", "network_transfer",
    "file_ops", "persistence", "defense_evasion", "impact",
    "script_construct", "unresolved_input", "empty", "other",
)


def binary_family(token: str) -> str:
    """Map a leading command token to exactly one behavioural family."""
    if not token:
        return "empty"
    t = token.strip().strip("\"'`").lower()
    if not t:
        return "empty"
    if _PLACEHOLDER.match(t):
        return "unresolved_input"
    # strip a trailing path/extension for lookup
    base = re.split(r"[\\/]", t)[-1]
    for candidate in (t, base, base.rsplit(".", 1)[0] if "." in base else base):
        if candidate in _EXACT:
            return _EXACT[candidate]
    # non-token junk: lone punctuation, variables, brackets
    if t in {".", "..", "[", "]", "(", ")", "{", "}", "|", "&", ";"} or t.startswith("$"):
        return "script_construct"
    if _PS_VERB.match(base):
        # route common cmdlet nouns to a family; otherwise treat as execution
        noun = base.split("-", 1)[1]
        if noun in {"item", "itemproperty", "content", "childitem", "location"}:
            return "file_ops"
        if noun in {"service", "scheduledtask", "ciminstance", "wmiobject", "process"}:
            return "execution"
        if noun in {"netfirewallrule", "mppreference", "windowsoptionalfeature"}:
            return "defense_evasion"
        return "execution"
    if t in _SCRIPT_KEYWORDS:
        return "script_construct"
    if base in _SCRIPT_KEYWORDS:
        return "script_construct"
    return "other"


# ---------------------------------------------------------------------------
# Other attribute coarsening
# ---------------------------------------------------------------------------
_PLATFORM_GROUP = {
    "windows": "windows",
    "linux": "unix",
    "macos": "macos",
    "containers": "unix",
    "multi": "multi",
    "azure-ad": "cloud",
    "office-365": "cloud",
    "iaas:aws": "cloud",
    "iaas:azure": "cloud",
    "iaas:gcp": "cloud",
}


def platform_group(platform: str) -> str:
    return _PLATFORM_GROUP.get((platform or "").lower(), "other")


def arg_count_bucket(arg_count: str | int) -> str:
    try:
        n = int(arg_count)
    except (TypeError, ValueError):
        return "unknown"
    if n == 0:
        return "0"
    if n <= 2:
        return "1-2"
    if n <= 5:
        return "3-5"
    if n <= 10:
        return "6-10"
    return "11+"


CONDITION_ATTRS = [
    "binary_family",
    "platform_group",
    "executor",
    "elevation_required",
    "has_network",
    "has_pipe_or_redirect",
    "has_path",
    "command_length_bucket",
    "arg_count_bucket",
]
DECISION_ATTR = "technique_id"


def _bool_str(value) -> str:
    """Normalise a boolean-ish value to the exact strings used in the CSV table.

    The decision table is stored as CSV, so every attribute comes back as a string.
    Live observations, however, are built in memory from Python bools. If the two are
    not normalised identically, the indiscernibility key for a live observation never
    matches any granule and every lookup silently returns zero candidates.
    """
    if isinstance(value, str):
        return "True" if value.strip().lower() in ("true", "1", "yes") else "False"
    return "True" if value else "False"


def to_decision_row(row: dict) -> dict:
    """Convert a behaviour_dataset.csv row into a coarsened decision-table row.

    `technique_id` is read with .get() so the same function also works for LIVE
    observations, which have no ground-truth label. Booleans are normalised to the
    CSV string form so live and stored rows share one representation.
    """
    out = {
        "technique_id": row.get("technique_id"),
        "test_guid": row.get("test_guid"),
        "split": row.get("split"),
        "binary_family": binary_family(row.get("primary_binary", "")),
        "platform_group": platform_group(row.get("platform", "")),
        "executor": row.get("executor"),
        "elevation_required": _bool_str(row.get("elevation_required")),
        "has_network": _bool_str(row.get("has_network")),
        "has_pipe_or_redirect": _bool_str(row.get("has_pipe_or_redirect")),
        "has_path": _bool_str(row.get("has_path")),
        "command_length_bucket": row.get("command_length_bucket"),
        "arg_count_bucket": arg_count_bucket(row.get("arg_count", "")),
        "primary_binary": row.get("primary_binary"),
    }
    return out


TABLE_COLUMNS = [
    "technique_id", "binary_family", "platform_group", "executor", "elevation_required",
    "has_network", "has_pipe_or_redirect", "has_path", "command_length_bucket",
    "arg_count_bucket", "split", "test_guid", "primary_binary",
]
