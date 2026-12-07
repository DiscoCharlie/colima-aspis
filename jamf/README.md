# Deploy and Operate Aspis with Jamf Pro and osquery

Jamf Pro distributes the forced `AspisPolicy` configuration profile, signed stock toolchain package, and signed service package (including `aspis-policy-reader` and the Linux ARM64 `aspis-authz` binary). Endpoint monitoring (EDR and osquery) provides file-integrity alerting, unmanaged-runtime detection, and fleet health inventory.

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
| `MaxVMAgeDays` | Integer | Optional maximum VM age in days before the supervisor enforces an automatic rebuild backstop (default `30`, bounds `1–365`). |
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

## 5. Automated VM Lifecycle & Patching (Jamf Self Service)

- **Jamf Self Service rebuild & deferral countdown**: Publish [self-service-rebuild.sh](self-service-rebuild.sh) (optionally paired with updated `AspisToolchain.pkg` / `AspisService.pkg`) as a Jamf Pro Self Service policy (e.g., **"Rebuild & Update Aspis VM"**) and enable Jamf Pro's native **User Interaction → Allow Deferral** countdown before forced execution. Developers can run it at a convenient time during the Jamf countdown, and Jamf enforces execution once the deferral deadline expires.
- **What the rebuild does**: [self-service-rebuild.sh](self-service-rebuild.sh) signals `_aspis` to delete the VM, purge Lima's base-image cache, download a fresh guest OS image, apply `apt-get upgrade`, reprovision Sysbox CE + `aspis-authz`, and wait until `status.json` reports `healthy`. Source files in `~/workspace` live on the host and are never touched.
- **LaunchDaemon age backstop**: Configure `MaxVMAgeDays` in [aspis-policy.mobileconfig](aspis-policy.mobileconfig) (default `30` days). If a VM exceeds `MaxVMAgeDays` without a Self Service rebuild, `aspis-service.py` automatically rebuilds it as a backstop.
- **Automated upstream toolchain PRs**: `.github/workflows/update-toolchain.yml` runs `scripts/update-toolchain.py` weekly to check new releases of `colima`, `lima`, `docker-cli`, and `sysbox-ce`, verifies SHA-256 digests and `AspisToolchain.pkg` packaging on Apple Silicon, and opens a PR against `toolchain-versions.json`.
- **Toolchain upgrades**: After merging a toolchain update PR, build and sign the new `AspisToolchain.pkg` and deploy via Jamf Self Service (with deferral countdown) or policy. Because `toolchain-manifest.json` is included in `toolchainFingerprint`, updating any component (including `sysbox-ce` or `docker-cli`) automatically triggers a cache-purged VM rebuild on daemon restart.

## 6. Fleet Health, Inventory & SIEM Alerting (osquery)

Health and inventory are collected through **osquery** (standalone or via an EDR osquery integration) rather than Jamf Extension Attributes:

- **Supervisor status snapshot**: `aspis-service.py` atomically writes `/private/var/db/aspis-status/status.plist` (and `status.json`, mode `0644`, no secrets) on every state change and every 60 seconds while healthy.
- **osquery pack**: Import the queries in [../osquery/aspis-health.conf](../osquery/aspis-health.conf) into your scheduled osquery packs or EDR live-query platform:
  - `aspis_service_health` — full inventory from `status.plist` (`status`, `vmAgeDays`, `vmStale`, `vmCpus`, `vmMemoryGiB`, `policySha256`, `colimaVersion`, `limaVersion`, `dockerVersion`, `sysboxVersion`)
  - `aspis_health_alert` — alerts when `status != 'healthy'`, `vmStale = 1`, or `updatedAtEpoch` is older than 5 minutes
  - `aspis_mdm_policy` — confirms forced `org.example.colima.aspis` / `AspisPolicy` via macOS `managed_policies`
  - `aspis_launchd_integrity` — checks `org.example.colima.aspis` in `launchd`
  - `aspis_binary_integrity` — checks ownership, permissions, symlink status, and SHA-256 hashes of installed binaries and scripts
  - `aspis_unmanaged_runtimes` — detects any container runtime running outside `/Library/Application Support/Aspis/toolchain`
- **Audit logs**:
  - Structured JSONL records from the supervisor, socket relay, AuthZ plugin, and daemon proxy are written to `/private/var/log/aspis-audit.jsonl` (never containing environment variable values or secrets).
  - Events with `"decision": "deny"` or `"decision": "error"` are also mirrored to macOS Unified Logging (`aspis-audit`, `daemon.notice`).
  - Forward `/private/var/log/aspis-audit.jsonl`, Unified Logging `aspis-audit` events, EDR file-integrity/process monitoring alerts, and osquery alert results to your SIEM for SecOps alerting.
