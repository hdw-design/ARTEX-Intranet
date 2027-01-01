[CmdletBinding()]
param(
    [string]$ArtexUrl = "http://127.0.0.1:8787",
    [string]$Username = "ARTEX",
    [string]$Password = $env:ARTEX_PASSWORD,
    [string]$McpName = "redteam-intranet",
    [string]$McpUrl = "http://127.0.0.1:8791/mcp",
    [string]$BridgeTokenFile = "",
    [string]$SkillName = "redteam-intranet",
    [string[]]$Agents = @("planner", "worker"),
    [int]$TimeoutSeconds = 600
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not $BridgeTokenFile) {
    $BridgeTokenFile = Join-Path $PSScriptRoot "state\bridge-token.txt"
}
if (-not $Password) {
    throw "Pass -Password or set ARTEX_PASSWORD for the ARTEX login."
}
if (-not (Test-Path -LiteralPath $BridgeTokenFile)) {
    throw "Bridge token file not found: $BridgeTokenFile (start the bridge first)"
}
$bridgeToken = (Get-Content -LiteralPath $BridgeTokenFile -Raw).Trim()

$base = $ArtexUrl.TrimEnd("/")
$login = Invoke-RestMethod -Method Post -Uri "$base/api/auth/login" -ContentType "application/json" `
    -Body (@{ username = $Username; password = $Password } | ConvertTo-Json)
if (-not $login.token) { throw "ARTEX login did not return a token." }
$headers = @{ Authorization = "Bearer $($login.token)" }

$servers = Invoke-RestMethod -Uri "$base/api/mcp" -Headers $headers -TimeoutSec 30
$existing = @($servers.servers) | Where-Object { $_.name -eq $McpName } | Select-Object -First 1
$payload = @{
    name = $McpName
    transport = "http"
    url = $McpUrl
    env = @{ Authorization = "Bearer $bridgeToken" }
    enabled = $true
    insecure = $false
    timeout_seconds = $TimeoutSeconds
}
if ($existing) {
    $payload.id = [int64]$existing.id
}
$saved = Invoke-RestMethod -Method Post -Uri "$base/api/mcp" -Headers $headers -ContentType "application/json" `
    -Body ($payload | ConvertTo-Json -Depth 6) -TimeoutSec 90
$mcpId = [int64]$saved.id
$discovered = Invoke-RestMethod -Method Post -Uri "$base/api/mcp/$mcpId/refresh" -Headers $headers -TimeoutSec 90
$toolCount = @($discovered.tools).Count
if ($toolCount -eq 0) { throw "MCP registered but no tools were discovered. Check bridge URL/token and ARTEX_MCP_ALLOW_LOCAL." }

$agentKeys = @($Agents | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($agentKey in $agentKeys) {
    $vis = Invoke-RestMethod -Uri "$base/api/agents/$agentKey/visibility" -Headers $headers -TimeoutSec 30
    $mcpIds = @($vis.mcp | ForEach-Object { [int64]$_ })
    if ($mcpIds -notcontains $mcpId) { $mcpIds += $mcpId }
    $skills = @($vis.skill)
    if ($skills -notcontains $SkillName) { $skills += $SkillName }
    $body = @{ mcp = $mcpIds; skill = $skills } | ConvertTo-Json -Depth 5
    Invoke-RestMethod -Method Put -Uri "$base/api/agents/$agentKey/visibility" -Headers $headers `
        -ContentType "application/json" -Body $body -TimeoutSec 30 | Out-Null
    Write-Host "Bound skill '$SkillName' and MCP '$McpName' (#$mcpId) to agent '$agentKey'."
}

Write-Host "MCP '$McpName' (#$mcpId) connected to $McpUrl; $toolCount tools discovered."
