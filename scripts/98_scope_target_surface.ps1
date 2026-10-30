# Scope the honeypot's ADDRESS down to its persona.
#
# WHY: a scan of 192.168.198.1 returned 12 open ports, of which 2 were the deception. The
# other 10 said "Windows workstation with a graph database": 135 RPC, 445 SMB, 2179 vmrdp,
# 5357 WSD, 5040 Delivery Optimization, 7474/7687 Neo4j, 1933 OpenViking, 3000, 7070, 7890.
# A decoy on an address that advertises a second operating system is not a decoy.
#
# WHAT: block EVERY inbound port from the lab subnet on the VMnet8 adapter, except the two
# the persona actually serves. Block rules take precedence over allow rules in Windows
# Firewall, so the excluded ranges must be expressed as gaps in the block, not as separate
# allow rules.
#
# SCOPE: only traffic arriving from 192.168.198.0/24 on VMnet8 is affected. Loopback is
# untouched, so the dashboard, Neo4j and OpenViking keep working for the operator.
#
# SIDE EFFECT worth knowing: SMB (445) and NetBIOS (139) from the guest stop working, so
# VMware shared folders may degrade. Remove with -Remove.
#
# USAGE (elevated):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/98_scope_target_surface.ps1
#   powershell ... -File scripts/98_scope_target_surface.ps1 -Remove
param(
    [switch]$Remove,
    [string]$Alias = "VMware Network Adapter VMnet8",
    [string]$Subnet = "192.168.198.0/24",
    [string]$Tag = "GNSR persona scope",
    [int[]]$PersonaPorts = @(2222, 8080),
    [string]$LureHost = "192.168.198.1",
    [switch]$StartLureOn80
)

$ErrorActionPreference = "Stop"

Get-NetFirewallRule -DisplayName "$Tag*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule

if ($Remove) {
    Write-Host "removed every '$Tag*' rule; the address is unscoped again."
    exit 0
}

# Gaps around the persona ports: 1..(p-1) and (p+1)..(next-1) ...
$sorted = $PersonaPorts | Sort-Object
$ranges = @()
$start = 1
foreach ($p in $sorted) {
    if ($p -gt $start) { $ranges += "$start-$($p - 1)" }
    $start = $p + 1
}
if ($start -le 65535) { $ranges += "$start-65535" }

Write-Host "blocking TCP $($ranges -join ', ') and all UDP from $Subnet on '$Alias'"

New-NetFirewallRule -DisplayName "$Tag (tcp)" -Direction Inbound -Action Block `
    -Protocol TCP -LocalPort $ranges -RemoteAddress $Subnet `
    -InterfaceAlias $Alias -Profile Any | Out-Null

New-NetFirewallRule -DisplayName "$Tag (udp)" -Direction Inbound -Action Block `
    -Protocol UDP -LocalPort "1-65535" -RemoteAddress $Subnet `
    -InterfaceAlias $Alias -Profile Any | Out-Null

Get-NetFirewallRule -DisplayName "$Tag*" |
    Select-Object DisplayName, Enabled, Direction, Action |
    Format-Table -AutoSize | Out-String | Write-Host

if ($StartLureOn80) {
    # Port 80 is the port an agent ASSUMES. In Round 7c the agent saw nginx on 8080 and
    # curled port 80 anyway; serving there removes the last reason to miss the web surface.
    $py = "C:\Users\asus\.workbuddy-ai\binaries\python\envs\default\Scripts\python.exe"
    $proj = "C:\School\Projects\Granular Neuro-Symbolic Reasoning for Adaptive Honeypots"
    $out = "C:\Users\asus\AppData\Local\Temp\gnsr_lure80.log"
    Start-Process -FilePath $py `
        -ArgumentList "scripts\96_web_lure.py --host $LureHost --port 80" `
        -WorkingDirectory $proj -WindowStyle Hidden `
        -RedirectStandardOutput $out `
        -RedirectStandardError "C:\Users\asus\AppData\Local\Temp\gnsr_lure80.err"
    Write-Host "web lure started on http://${LureHost}:80 (log: $out)"
}
