# Phase 2 Sandboxed Docker Environment

This directory provides an isolated, resource-capped Docker environment for Phase 2 (SBOM generation and baseline `OSV-Scanner` / `Trivy` scans).

## Resource & Security Guardrails

- **CPU limit:** `2` cores (`--cpus=2`)
- **Memory limit:** `4 GB` hard cap, no swap (`--memory=4g --memory-swap=4g`)
- **Process limit:** `256` PIDs (`--pids-limit=256`)
- **Timeout:** `120s` per command (`timeout 120s ...`)
- **Privilege isolation:** Non-root `scanner` user, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`
- **Optional offline mode:** `-Offline` passes `--network=none`

## Usage

1. Start **Docker Desktop** on Windows.
2. Build the sandbox image:
   ```powershell
   .\docker\run_sandbox.ps1 -Build
   ```
3. Verify installed tools inside the sandbox:
   ```powershell
   .\docker\run_sandbox.ps1 -Command "python --version && osv-scanner --version && trivy --version"
   ```
4. Run an offline scan/SBOM command with the 120s / 4 GB limits:
   ```powershell
   .\docker\run_sandbox.ps1 -Offline -Command "osv-scanner --help"
   ```
