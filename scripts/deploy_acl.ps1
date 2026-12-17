[CmdletBinding()]
param(
    [string]$Policy,
    [string[]]$Asn = @(),
    [ValidateSet("allow", "deny")]
    [string]$AsnAction = "allow",
    [ValidateSet("", "allow", "deny")]
    [string]$DefaultAction = "",
    [string]$Output,
    [string]$NginxBin = "nginx",
    [string]$PythonBin = "python",
    [switch]$CheckShadows,
    [switch]$DryRun,
    [switch]$NoReload,
    [switch]$RequireNginx
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

if (-not $Policy -and $Asn.Count -eq 0) {
    Write-Error "Specify at least -Policy or -Asn."
    exit 2
}

if (-not $DryRun -and -not $Output) {
    Write-Error "-Output is required unless -DryRun is set."
    exit 2
}

$TempAcl = [System.IO.Path]::GetTempFileName()
$TempBackup = $null
$HadExisting = $false

try {
    $ArgsList = @("-m", "netshield", "generate", "--asn-action", $AsnAction, "--output", $TempAcl)
    if ($Policy) {
        $ArgsList += @("--policy", $Policy)
    }
    foreach ($Item in $Asn) {
        $ArgsList += @("--asn", $Item)
    }
    if ($DefaultAction) {
        $ArgsList += @("--default", $DefaultAction)
    }
    if ($CheckShadows) {
        $ArgsList += "--check-shadows"
    }

    $PrevPythonPath = $env:PYTHONPATH
    try {
        if ($PrevPythonPath) {
            $env:PYTHONPATH = "$RepoRoot;$PrevPythonPath"
        } else {
            $env:PYTHONPATH = $RepoRoot
        }
        & $PythonBin @ArgsList
        if ($LASTEXITCODE -ne 0) {
            exit $LASTEXITCODE
        }
    } finally {
        $env:PYTHONPATH = $PrevPythonPath
    }

    if ($DryRun) {
        Get-Content -Raw -Path $TempAcl
        exit 0
    }

    if (Test-Path -LiteralPath $Output) {
        $NewHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $TempAcl).Hash
        $OldHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Output).Hash
        if ($NewHash -eq $OldHash) {
            Write-Output "ACL unchanged at $Output; skipping deploy and reload."
            exit 0
        }
        $HadExisting = $true
        $TempBackup = [System.IO.Path]::GetTempFileName()
        Copy-Item -LiteralPath $Output -Destination $TempBackup -Force
    } else {
        $ParentDir = Split-Path -Parent $Output
        if ($ParentDir -and -not (Test-Path -LiteralPath $ParentDir)) {
            New-Item -ItemType Directory -Path $ParentDir -Force | Out-Null
        }
    }

    Copy-Item -LiteralPath $TempAcl -Destination $Output -Force
    Write-Output "Wrote ACL to $Output"

    $NginxCmd = Get-Command $NginxBin -ErrorAction SilentlyContinue
    if ($NginxCmd) {
        & $NginxCmd.Source -t
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "nginx -t failed; rolling back $Output"
            if ($HadExisting -and $TempBackup) {
                Copy-Item -LiteralPath $TempBackup -Destination $Output -Force
            } else {
                Remove-Item -LiteralPath $Output -Force -ErrorAction SilentlyContinue
            }
            exit 1
        }

        if (-not $NoReload) {
            & $NginxCmd.Source -s reload
            if ($LASTEXITCODE -ne 0) {
                exit $LASTEXITCODE
            }
            Write-Output "Reloaded NGINX."
        }
    } else {
        if ($RequireNginx) {
            Write-Warning "nginx binary '$NginxBin' not found; rolling back $Output"
            if ($HadExisting -and $TempBackup) {
                Copy-Item -LiteralPath $TempBackup -Destination $Output -Force
            } else {
                Remove-Item -LiteralPath $Output -Force -ErrorAction SilentlyContinue
            }
            exit 1
        }
        Write-Warning "'$NginxBin' not found; skipped syntax check and reload."
    }
} finally {
    Remove-Item -LiteralPath $TempAcl -Force -ErrorAction SilentlyContinue
    if ($TempBackup) {
        Remove-Item -LiteralPath $TempBackup -Force -ErrorAction SilentlyContinue
    }
}
