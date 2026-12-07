# Deploy and Operate Aspis with Jamf Pro and osquery

Jamf Pro distributes the forced `AspisPolicy` configuration profile, signed stock toolchain package, signed service package (including `aspis-policy-reader` and the Linux ARM64 `aspis-authz` binary), and scheduled VM rotation policy. Endpoint monitoring (EDR and osquery) provides file-integrity alerting, unmanaged-runtime detection, and fleet health inventory.

## 1. Configure and Sign the Forced Policy Profile

Edit [aspis-policy.mobileconfig](aspis-policy.mobileconfig) under domain `org.example.colima.aspis` → `AspisPolicy`:

| Key | Type | Description |
| --- | --- | --- |
| `Version` | Integer | Schema version (`1`). |
| `AllowedPullRegistries` | Array of String | Approved private corporate registry hosts or `host/prefix` values (e.g., `123456789012.dkr.ecr.eu-west-1.amazonaws.com`). |
| `AllowedPushRegistries` | Array of String | Optional private push prefixes. Leave empty (`[]`) to block all `docker push`. Public Docker Hub hosts are always rejected. |
| `DaemonProxyHosts` | Array of String | Required exact HTTPS hostnames the Docker daemon / BuildKit may reach for image & layer pulls (include regional blob/S3 redirect hosts for ECR). Leaves container networking untouched. |
| `WorkspaceSubpath` | String | Relative directory under the developer's home mounted into the VM (default `workspace`, never `$HOME`). |
| `DeniedMountSubpaths` | Array of String | Path segments blocked from bind mounting even if copied inside the workspace (defaults include `.aws`, `.ssh`, `.kube`, `.gnupg`, `.docker`). |
| `DeniedEnvPatterns` | Array of String | Case-insensitive variable names or glob patterns blocked on container create, `exec`, and legacy `--build-arg`. |
| `MinVMGeneration` | Integer | Minimum required VM generation. Increment to trigger immediate fleet-wide VM recreation on CVE advisories. |
| `MaxVMAgeDays` | Integer | Maximum VM age in days before scheduled rotation (e.g., `30`). |
| `VMCpus` | Integer | Optional VM vCPU allocation (default `4`, policy bounds `2–16`; host-clamped to `host_cpus - 2`). |
| `VMMemoryGiB` | Integer | Optional VM RAM in GiB (default `8`, policy bounds `2–64`; host-clamped to 60% of physical Mac RAM). |
| `VMDiskGiB` | Integer | Optional VM disk in GiB (default `60`, policy bounds `20–256`). |
| `AllowImageLoad` | Boolean | Whether `docker load` is permitted (default `false`). |
| `AllowLegacyBuild` | Boolean | Whether legacy `DOCKER_BUILDKIT=0` builds (`POST /build`) are permitted (default `false`). |
| `AllowBuildSecrets` | Boolean | Whether `docker build --secret` streaming from the macOS host is permitted (default `false`; `--ssh` is always blocked). |

Validate the profile locally before signing and uploading to **Jamf Pro → Computers → Configuration Profiles**:

```sh
plutil -lint jamf/aspis-policy.mobileconfig
swift policy-reader.swift --validate-profile jamf/aspis-policy.mobileconfig
```

Sign the `.mobileconfig` profile and scope it to the target macOS fleet.

## 2. Build Signed Packages

Build on an Apple Silicon Mac with Xcode Command Line Tools and Go 1.22+:

```sh
sh jamf/build-toolchain-pkg.sh /tmp/AspisToolchain.pkg \
    --sign 'Developer ID Installer: Your Organization (TEAMID)'
sh jamf/build-service-pkg.sh /tmp/AspisService.pkg \
    --sign 'Developer ID Installer: Your Organization (TEAMID)' \
    --app-sign 'Developer ID Application: Your Organization (TEAMID)'
```

- `AspisToolchain.pkg` installs checksum-verified **stock** Colima, **stock** Lima (verifying `arm64`, signature, and Apple Virtualization entitlement), Docker CLI, Python, a pre-staged `sysbox-ce` `.deb` for offline/proxied VM provisioning, and `share/toolchain-manifest.json` under `/Library/Application Support/Aspis/toolchain`.
- `AspisService.pkg` compiles `aspis-policy-reader` (macOS ARM64, hardened runtime when `--app-sign` is passed), enforces zero third-party Go modules, runs `go vet` and `go test -race`, cross-compiles a reproducible static Linux ARM64 `aspis-authz-linux-arm64` binary (`-mod=readonly -buildvcs=false -trimpath`), writes `service/checksums.sha256` (verified by `prepare-vm.sh` before provisioning), and verifies the final `.pkg` payload manifest.

## 3. Activate the Managed Service

1. Provision the local unprivileged `_aspis` service account (non-admin) and local `aspis-docker` group containing `_aspis` and authorized developers.
2. Deploy the signed profile, `AspisToolchain.pkg`, and `AspisService.pkg` to the pilot group.
3. Run [activate-service.sh](activate-service.sh) via a Jamf policy (optionally passing the target developer username in Jamf parameter `$4`; defaults to the current console user). The script:
   - Verifies root ownership, permissions, and absence of symlinks/ACLs across `/Library/Application Support/Aspis`.
   - Creates/configures `~/workspace` (or configured `WorkspaceSubpath`) with `aspis-docker` group access without exposing `$HOME`.
   - Installs `/etc/newsyslog.d/org.example.colima.aspis.conf` for audit log rotation.
   - Verifies `_aspis` reads a valid forced `AspisPolicy`.
   - Installs and bootstraps `/Library/LaunchDaemons/org.example.colima.aspis.plist`.
4. Point developer Docker clients at the managed socket (e.g., via default context or `DOCKER_HOST=unix:///private/var/db/aspis-gateway/docker.sock`).

## 4. Pair with Endpoint Monitoring (EDR) & Optional Binary Controls

Monitor for tampering and runtime bypass alongside the Jamf configuration profile:

- **File integrity monitoring (EDR)**: Alert SecOps on non-Jamf modifications to:
  - `/Library/Application Support/Aspis/**`
  - `/Library/LaunchDaemons/org.example.colima.aspis.plist`
  - `/private/var/db/aspis/**`
  - `/etc/newsyslog.d/org.example.colima.aspis.conf`
- **Unmanaged runtime monitoring & optional blocking**: Configure EDR process monitoring (and the `aspis_unmanaged_runtimes` osquery check) to alert when unmanaged container runtimes (`colima`, `limactl`, `dockerd`, `podman`, Docker Desktop, OrbStack, Rancher Desktop) execute outside `/Library/Application Support/Aspis/toolchain/bin`. For preventive execution blocking, pair with Jamf Restricted Software / Blueprints or Santa.
- **Fail-closed policy withdrawal**: If the Jamf configuration profile is removed or corrupted, `aspis-service.py` detects the forced-preference loss within 5 seconds, closes `/private/var/db/aspis-gateway/docker.sock`, stops the VM, updates `status.plist` to `policy_unavailable`, and logs an error event.

## 5. Automated VM Patching & Rotation

- **Routine monthly rotation**: Schedule [check-vm-freshness.sh](check-vm-freshness.sh) in Jamf Pro (e.g., weekly check against `MaxVMAgeDays: 30`). When the VM exceeds `MaxVMAgeDays`, the script writes `/private/var/db/aspis/force-recreate`, causing the supervisor to delete and rebuild the VM cleanly from current stock binaries and base images.
- **Urgent CVE advisory**: Increment `MinVMGeneration` in the Jamf `AspisPolicy` profile (or run `check-vm-freshness.sh` with Jamf parameter `$4=--force`). Supervisors detect the change automatically and recreate the VM.
- **Toolchain upgrades**: Stop the daemon (`launchctl bootout system/org.example.colima.aspis`), install the updated `AspisToolchain.pkg` or `AspisService.pkg`, and bootstrap the daemon again. Because `toolchainFingerprint` changes, the supervisor automatically recreates the VM on startup so guest packages and binaries stay aligned.

## 6. Fleet Health, Inventory & SIEM Alerting (osquery)

Health and inventory are collected through **osquery** (standalone or via an EDR osquery integration) rather than Jamf Extension Attributes:

- **Supervisor status snapshot**: `aspis-service.py` atomically writes `/private/var/db/aspis-status/status.plist` (and `status.json`, mode `0644`, no secrets) on every state change and every 60 seconds while healthy.
- **osquery pack**: Import the queries in [../osquery/aspis-health.conf](../osquery/aspis-health.conf) into your scheduled osquery packs or EDR live-query platform:
  - `aspis_service_health` — full inventory from `status.plist` (`status`, `vmGeneration`, `vmAgeDays`, `vmStale`, `vmCpus`, `vmMemoryGiB`, `policySha256`, `colimaVersion`, `limaVersion`, `dockerVersion`, `sysboxVersion`)
  - `aspis_health_alert` — alerts when `status != 'healthy'`, `vmStale = 1`, or `updatedAtEpoch` is older than 5 minutes
  - `aspis_mdm_policy` — confirms forced `org.example.colima.aspis` / `AspisPolicy` via macOS `managed_policies`
  - `aspis_launchd_integrity` — checks `org.example.colima.aspis` in `launchd`
  - `aspis_binary_integrity` — checks ownership, permissions, symlink status, and SHA-256 hashes of installed binaries and scripts
  - `aspis_unmanaged_runtimes` — detects any container runtime running outside `/Library/Application Support/Aspis/toolchain`
- **Audit logs**:
  - Structured JSONL records from the supervisor, socket relay, AuthZ plugin, and daemon proxy are written to `/private/var/log/aspis-audit.jsonl` (never containing environment variable values or secrets).
  - Events with `"decision": "deny"` or `"decision": "error"` are also mirrored to macOS Unified Logging (`aspis-audit`, `daemon.notice`).
  - Forward `/private/var/log/aspis-audit.jsonl`, Unified Logging `aspis-audit` events, EDR file-integrity/process monitoring alerts, and osquery alert results to your SIEM for SecOps alerting.
