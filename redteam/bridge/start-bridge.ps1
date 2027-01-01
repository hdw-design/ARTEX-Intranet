[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Scopes,
    [string]$Token = "",
    [string]$BindAddress = "",
    [switch]$ExposeToDocker,
    [switch]$AllowDisruptive,
    [int]$Port = 8791,
    [string]$AllowedTiers = "safe-auto",
    [int]$MaxTargets = 64,
    [string]$ScopePorts = "",
    [string]$NucleiImage = "artex-worker-intranet:0.7.3",
    [string]$NmapExe = "",
    [string]$L2Isolations = "",
    [string]$NpingExe = ""
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$python = Join-Path $root "redteam\.venv\Scripts\python.exe"
$server = Join-Path $root "redteam\bridge\server.py"
$stateDir = Join-Path $root "redteam\bridge\state"
$tokenFile = Join-Path $stateDir "bridge-token.txt"

if (-not (Test-Path -LiteralPath $python)) {
    throw "Python venv not found at $python"
}
if (-not (Test-Path -LiteralPath $server)) {
    throw "Bridge server not found at $server"
}
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null

if (-not $Token) {
    if (Test-Path -LiteralPath $tokenFile) {
        $Token = (Get-Content -LiteralPath $tokenFile -Raw).Trim()
    } else {
        $bytes = New-Object byte[] 32
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        $Token = ([Convert]::ToHexString($bytes)).ToLowerInvariant()
        Set-Content -LiteralPath $tokenFile -Value $Token -Encoding ascii -NoNewline
    }
}
if ($Token.Length -lt 24) {
    throw "Bridge token must be at least 24 characters."
}

if ($env:OS -eq "Windows_NT" -and (Test-Path -LiteralPath $tokenFile)) {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    try {
        & icacls $tokenFile /inheritance:r /grant:r "${identity}:(F)" *> $null
        Write-Host "Token file permissions restricted to $identity."
    } catch {
        Write-Warning "Could not tighten token file ACL: $($_.Exception.Message)"
    }
}

if (-not $BindAddress) {
    if ($ExposeToDocker) {
        $BindAddress = "0.0.0.0"
    } else {
        $BindAddress = "127.0.0.1"
    }
}
if (-not $ExposeToDocker -and $BindAddress -notin @("127.0.0.1", "localhost", "::1")) {
    throw "Refusing non-loopback bind '$BindAddress' without -ExposeToDocker. Use -ExposeToDocker only for a container-reachable deployment and restrict the firewall source."
}
if ($ExposeToDocker) {
    Write-Host "WARNING: -ExposeToDocker is set; bind address is $BindAddress. Restrict TCP $Port to the Docker host/panel source and keep the Bearer token secret."
} else {
    Write-Host "Bridge bind address: $BindAddress (loopback only)."
}

# Operator policy is read only from the environment / command line, never from the model.
$env:REDTEAM_WORKSPACE = $root
$env:REDTEAM_BRIDGE_TOKEN = $Token
$env:REDTEAM_ALLOWED_SCOPES = $Scopes
$env:REDTEAM_ALLOWED_TIERS = $AllowedTiers
if ($AllowDisruptive) {
    $env:REDTEAM_ALLOW_DISRUPTIVE = "1"
} else {
    $env:REDTEAM_ALLOW_DISRUPTIVE = "0"
}
$env:REDTEAM_BRIDGE_HOST = $BindAddress
$env:REDTEAM_BRIDGE_PORT = [string]$Port
$env:REDTEAM_MAX_TARGETS = [string]$MaxTargets
if ($ScopePorts) {
    $env:REDTEAM_SCOPE_PORTS = $ScopePorts
}
$env:REDTEAM_NUCLEI_IMAGE = $NucleiImage
if ($NmapExe) {
    $env:REDTEAM_NMAP_EXE = $NmapExe
}
if ($L2Isolations) {
    $env:REDTEAM_L2_ISOLATIONS = $L2Isolations
}
if ($NpingExe) {
    $env:REDTEAM_NPING_EXE = $NpingExe
}

Write-Host "Starting ARTEX red-team MCP bridge on http://${BindAddress}:${Port}/mcp"
Write-Host "Scope policy: $Scopes | allowed tiers: $AllowedTiers | max targets: $MaxTargets"
Write-Host "Disruptive tools (L2 isolate/restore): $([bool]$AllowDisruptive)"
if (Test-Path -LiteralPath $tokenFile) {
    Write-Host "Bridge token file: $tokenFile (do not paste its value into prompts or logs)"
} else {
    Write-Host "Bridge token supplied via -Token (not written to disk)"
}

Push-Location $root
try {
    & $python $server
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
