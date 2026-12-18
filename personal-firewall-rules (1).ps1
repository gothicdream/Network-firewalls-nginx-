# Personal Windows Firewall Rules
# Run PowerShell as Administrator.
# Review the rules before applying them. These rules block INBOUND traffic only.
# They do not block outbound connections.
#
# To apply:
#   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
#   .\personal-firewall-rules.ps1
#
# To remove only the rules created by this script:
#   .\personal-firewall-rules.ps1 -Remove

[CmdletBinding()]
param(
    [switch]$Remove
)

$ErrorActionPreference = "Stop"
$Group = "Personal Firewall Baseline"

# Require an elevated PowerShell session.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Open PowerShell as Administrator, then run this script again."
}

# Rules are scoped to all profiles. Explicit block rules are intentionally
# limited to inbound traffic; outbound traffic remains allowed by default.
$rules = @(
    @{ Name = "Block Telnet inbound";        Protocol = "TCP"; Ports = "23" },
    @{ Name = "Block FTP inbound";           Protocol = "TCP"; Ports = "21" },
    @{ Name = "Block SMB inbound";           Protocol = "TCP"; Ports = "445" },
    @{ Name = "Block RDP inbound";            Protocol = "TCP"; Ports = "3389" },
    @{ Name = "Block NetBIOS Session inbound";Protocol = "TCP"; Ports = "139" },
    @{ Name = "Block WinRM inbound";           Protocol = "TCP"; Ports = "5985,5986" },
    @{ Name = "Block Redis inbound";           Protocol = "TCP"; Ports = "6379" },
    @{ Name = "Block MongoDB inbound";         Protocol = "TCP"; Ports = "27017" },
    @{ Name = "Block PostgreSQL inbound";      Protocol = "TCP"; Ports = "5432" },
    @{ Name = "Block MySQL inbound";           Protocol = "TCP"; Ports = "3306" },
    @{ Name = "Block Elasticsearch inbound";   Protocol = "TCP"; Ports = "9200" },
    @{ Name = "Block common dev servers inbound"; Protocol = "TCP"; Ports = "3000,5000,8000,8080,8501" }
)

if ($Remove) {
    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule
    Write-Host "Removed rules in group '$Group'." -ForegroundColor Yellow
    return
}

# Enable Windows Firewall and use a sensible personal-computer baseline.
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
Set-NetFirewallProfile -Profile Domain,Private,Public `
    -DefaultInboundAction Block `
    -DefaultOutboundAction Allow

# Create or refresh this script's rules without duplicating them on each run.
Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule

foreach ($rule in $rules) {
    New-NetFirewallRule `
        -DisplayName $rule.Name `
        -Group $Group `
        -Direction Inbound `
        -Protocol $rule.Protocol `
        -LocalPort $rule.Ports `
        -Action Block `
        -Profile Any `
        -Enabled True | Out-Null
}

Write-Host "`nFirewall baseline applied." -ForegroundColor Green
Write-Host "Created rules:"
Get-NetFirewallRule -Group $Group |
    Select-Object DisplayName, Enabled, Direction, Action |
    Format-Table -AutoSize

Write-Host "`nTo remove these custom rules later, run:"
Write-Host ".\personal-firewall-rules.ps1 -Remove"

Write-Warning @"
Review before use:
- These rules block inbound access to the listed ports, even on trusted networks.
- If you use SMB file sharing, Remote Desktop, WinRM, databases, Redis, or local
  development servers from another device, remove or narrow the relevant rule.
- The default inbound-block policy is already the main protection; the extra
  port rules make the intent explicit.
- Do not expose development databases or admin services directly to the internet.
"@
