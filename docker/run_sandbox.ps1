<#
.SYNOPSIS
    Build or run commands inside the Phase 2 sandboxed Docker container
    with strict CPU (2), memory (4 GB), PID (256), and timeout (120s) limits.

.EXAMPLE
    .\docker\run_sandbox.ps1 -Build
    .\docker\run_sandbox.ps1 -Command "osv-scanner --version && trivy --version"
    .\docker\run_sandbox.ps1 -Offline -Command "trivy fs --format cyclonedx --output /workspace/data/phase2_sboms/test.cdx.json /workspace/repos/test"
#>
param(
    [switch]$Build,
    [switch]$Offline,
    [int]$TimeoutSeconds = 120,
    [string]$Command = "bash"
)

$ErrorActionPreference = "Stop"
$ImageName = "sca-phase2-sandbox:latest"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ($Build) {
    Write-Host "Building $ImageName ..."
    docker build -t $ImageName -f (Join-Path $PSScriptRoot "Dockerfile") $PSScriptRoot
    exit $LASTEXITCODE
}

$DockerArgs = @(
    "run", "--rm",
    "--cpus=2",
    "--memory=4g",
    "--memory-swap=4g",
    "--pids-limit=256",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    "-v", "${RepoRoot}:/workspace"
)

if ($Offline) {
    $DockerArgs += "--network=none"
}

$DockerArgs += @($ImageName, "timeout", "${TimeoutSeconds}s", "bash", "-lc", $Command)

& docker @DockerArgs
exit $LASTEXITCODE
