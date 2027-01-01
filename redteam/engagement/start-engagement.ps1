[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$EngagementId,
    [switch]$SkipPreflight,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$python = Join-Path $root "redteam\.venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    throw "venv Python not found: $python"
}
$argsList = @("$PSScriptRoot\start_engagement.py", "start", "--engagement-id", $EngagementId)
if ($SkipPreflight) { $argsList += "--skip-preflight" }
if ($DryRun) { $argsList += "--dry-run" }
& $python @argsList
exit $LASTEXITCODE
