param(
    [string]$Tag = "artex-redteam-worker:0.2.0",
    [string]$BaseImage = "debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"
)

$ErrorActionPreference = "Stop"
$context = $PSScriptRoot
$docker = (Get-Command docker -ErrorAction SilentlyContinue).Source
if (-not $docker) {
    $candidates = @(
        "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin\docker.exe",
        "C:\Program Files\Docker\Docker\resources\bin\docker.exe"
    )
    $docker = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $docker) {
    Write-Error "docker CLI not found; start Docker Desktop or add it to PATH"
    exit 1
}

& $docker build `
    -f (Join-Path $context "Dockerfile.worker") `
    --build-arg "BASE_IMAGE=$BaseImage" `
    -t $Tag `
    $context
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$workerId = (& $docker image inspect $Tag --format '{{.Id}}' 2>$null | Out-String).Trim()
$baseId = (& $docker image inspect $BaseImage --format '{{.Id}}' 2>$null | Out-String).Trim()
Write-Output "built=$Tag"
Write-Output "worker_image_id=$workerId"
Write-Output "base_image=$BaseImage"
Write-Output "base_image_id=$baseId"
