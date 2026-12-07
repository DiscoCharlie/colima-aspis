# Aspis for Colima

Aspis is a centrally managed, developer-usable container runtime wrapper for Colima on Apple Silicon macOS. It pairs stock Colima, stock Lima, Sysbox Community Edition, a Go Docker Engine Authorization (AuthZ) plugin, and Jamf Pro forced preferences to enforce corporate container controls while keeping everyday engineering workflows (`docker build`, `docker compose`, `docker exec`, container networking, and scoped workspace mounts) working natively.

## Architecture Overview

```text
Developer CLI (docker, compose, buildx, IDE)
   │
   ▼  /private/var/db/aspis-gateway/docker.sock (_aspis:aspis-docker, 0660)
Transparent Peer-Checked Socket Relay (service/socket-relay.py)
   │
   ▼  Private _aspis state (/private/var/db/aspis, 0700 — no colima ssh)
Stock Colima / Lima VM (Apple Virtualization Framework, ~/workspace virtiofs mount ONLY)
   ├── Docker Engine (default-runtime: sysbox-runc, BuildKit enabled, no insecure entitlements)
   └── aspis-authz (single static Go binary, zero third-party deps)
         ├── /run/docker/plugins/aspis-authz.sock   (Docker Engine AuthZ plugin)
         └── 127.0.0.1:3128                         (optional daemon-only CONNECT proxy for BuildKit FROM pulls)
```

### Design Principles

- **Stock upstream virtualization**: Uses checksum-verified stock Colima and stock Lima binaries—no forked Lima or `gvisor-tap-vsock` builds—so upstream security patches apply cleanly.
- **Native Docker Engine AuthZ enforcement**: Replaces custom HTTP API proxying with a Docker Engine AuthZ plugin (`authz/main.go`) running inside the VM. Standard workflows (`docker build`, `docker compose`, `docker exec`, bridge networking, named volumes, port publishing) pass natively while escape flags, unauthorized mounts, sensitive credentials, unapproved pulls, and public pushes are hard-blocked.
- **Managed lifecycle & patching**: Tracks VM generation, toolchain fingerprint, and age in `vm-state.json` and automatically deletes and recreates stale VMs on a monthly schedule or immediately upon CVE advisories.
- **Explicit security boundaries**: Documents clearly what the container runtime enforces and which companion endpoint, identity, registry, and SIEM controls complete the model.

## Security Controls & Boundaries

### 1. Managed Runtime & Isolation

- **Admin-owned LaunchDaemon (`_aspis`)**: Colima runs under an unprivileged, non-admin service account (`_aspis`) managed by `/Library/LaunchDaemons/org.example.colima.aspis.plist`. State, SSH keys, and `colima.yaml` live in `0700` `_aspis`-owned storage (`/private/var/db/aspis`), preventing developers from running `colima ssh` or altering profiles.
- **Forced MDM policy**: `policy-reader.swift` reads `AspisPolicy` strictly via `CFPreferencesAppValueIsForced`. If policy is withdrawn or invalid, the supervisor closes the socket and stops the VM.
- **Scoped workspace mount only**: `$HOME` is never mounted into the VM. Only a validated workspace directory (default `~/workspace`) is shared via `virtiofs`, with `forwardAgent: false` and `sshConfig: false`.
- **Sysbox CE + Fail-Closed AuthZ guardrails**: Sysbox CE (`sysbox-runc`) is enforced as the default runtime. Inside the VM, `aspis-authz` runs under an unprivileged `aspis-authz` account (with only `CAP_DAC_READ_SEARCH` so it can read-only inspect `0700` developer directories inside `~/workspace`) using a **default-deny Docker Engine API route allowlist** (blocking `/plugins/*`, `/swarm/*`, `/services/*`, `/secrets/*`, `/configs/*`, `/containers/*/commit`, `/containers/*/update`, and unknown routes). Sanitized container create payloads (env keys only, no values) are persisted so `POST /containers/{id}/start` and `/restart` re-validate bind mounts and current policy at start time, closing the create-to-start TOCTOU window. `aspis-authz` hard-blocks:
  - `--privileged` containers and privileged `docker exec`
  - Alternate runtimes (`--runtime=runc` or any runtime other than `sysbox-runc`)
  - Host namespaces (`--pid=host`, `--ipc=host`, `--uts=host`, `--net=host`, `--userns=host`, `--cgroupns=host`) and non-bridge network drivers (`host`, `macvlan`, `ipvlan`, `overlay`)
  - Host devices (`Devices`, `DeviceRequests`, `DeviceCgroupRules`)
  - Added Linux capabilities (`CapAdd`) and unconfined `SecurityOpt` overrides
  - Mounting `docker.sock`, any host path outside the configured workspace root, or any symlink inside `~/workspace` resolving into the Linux guest (`os.Lstat` component walk + `filepath.EvalSymlinks`)
  - Named-volume bind escapes (`POST /volumes/create` with non-empty `DriverOpts` or non-`local` drivers, and inline `VolumeOptions.DriverConfig` on `Mounts`)
- **Guest `nftables` Mac localhost & LAN egress guard**: `service/prepare-vm.sh` installs `aspis-egress-guard.service` (priority `-10`, ahead of Docker's filter chains) blocking containers (`forward`) and guest workloads including BuildKit `RUN` steps (`output`) from reaching the Mac host gateway (`localhost` services), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), and private Mac/corporate LAN subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`), while preserving container-to-container bridge networking (`docker0`, `br-*`), DNS, inbound published ports, and `aspis-authz` registry pulls.
- **BuildKit hardening**:
  - `POST /session` hard-blocks SSH agent forwarding into builds (`moby.sshforward.v1.SSH` / `docker build --ssh`) and blocks host secret streaming (`moby.buildkit.secrets.v1.Secrets` / `docker build --secret`) by default (`AllowBuildSecrets: false`).
  - Legacy non-BuildKit builds (`DOCKER_BUILDKIT=0` / `POST /build`) are disabled by default (`AllowLegacyBuild: false`); when enabled, `aspis-authz` blocks remote URL contexts, `--network=host`, unconfined `SecurityOpt`, and `--build-arg` keys matching `DeniedEnvPatterns`.
  - Docker daemon configuration enables BuildKit without `security.insecure` or `network.host` entitlements, and requires `DaemonProxyHosts` so BuildKit `FROM` pulls are always gated through `aspis-authz`'s daemon-only loopback `CONNECT` proxy (`127.0.0.1:3128`) without affecting container networking.
- **Known runtime boundary**: Sysbox CE shares a single subordinate UID/GID range across containers (blocking host-root escalation while not assigning distinct UID ranges per container). Docker's embedded BuildKit worker runs `RUN` steps inside the VM without Sysbox user-namespace isolation; pair BuildKit hardening above with trusted corporate base images and VM rotation.
- **Required companion control**: Pair Aspis with endpoint monitoring and/or binary controls — EDR / osquery monitoring (for detective alerting on unmanaged runtime launches) and optionally Jamf Restricted Software / Blueprints or Santa (for preventive blocking) — covering unmanaged container runtimes (`colima`, `limactl`, `dockerd`, Podman, OrbStack, Rancher Desktop, Docker Desktop) outside `/Library/Application Support/Aspis`.

### 2. Credential & Secret Boundary

- **Runtime layer**: Aspis strips `SSH_AUTH_SOCK` (`forwardAgent: false`), never mounts `$HOME`, and rejects container/exec requests that attempt to bind-mount sensitive credential paths (`.aws`, `.ssh`, `.kube`, `.gnupg`, `.docker`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`) or pass configured high-risk environment variables (`DeniedEnvPatterns`).
- **Workstation & identity layer (required companion control)**: Any networked container running Compose stacks, local integration tests, or API calls can use credentials handed to it without escaping the container. Pair Aspis with:
  - Short-lived, non-production-scoped credentials on developer workstations.
  - Separate brokered or browser-bound authentication for production access.

### 3. Private Registry Governance & Push Prevention

- **Private registry pulls only**: `aspis-authz` restricts `docker pull` (`/images/create`) and explicit-registry container starts to `AllowedPullRegistries` (e.g., corporate private ECR prefixes) and disables `docker load` and `docker import` by default.
- **BuildKit `FROM` pull enforcement**: `DaemonProxyHosts` is mandatory in policy. `aspis-authz` runs a minimal loopback `HTTP CONNECT` proxy (`127.0.0.1:3128`) wired only into `docker.service` (`HTTP_PROXY`/`HTTPS_PROXY`). BuildKit honors this proxy for `FROM` pulls while containers retain full unrestricted networking. Because TLS `CONNECT` inspection operates at the **hostname** level, configure `DaemonProxyHosts` with private corporate registries (such as private ECR, where IAM and registry policies enforce repository-prefix scoping) rather than adding broad public registries like `docker.io`.
- **Public `docker push` hard-blocked**: `aspis-authz` always denies pushing to Docker Hub (`docker.io`, `index.docker.io`, `registry-1.docker.io`) and denies all pushes by default unless an explicit private prefix is configured in `AllowedPushRegistries`.
- **Required companion control**: Harden the upstream private registry itself with continuous vulnerability scanning and curated, policy-gated upstream pull-through mirrors so the client-side registry gate provides genuine supply-chain assurance.

### 4. Automated VM Lifecycle & Patching

- `service/prepare-vm.sh` stamps `/private/var/db/aspis/vm-state.json` with `vmGeneration`, `toolchainFingerprint`, `workspaceRoot`, `createdAt`, and guest/host component versions.
- Both the LaunchDaemon supervisor (`service/aspis-service.py`) and the scheduled Jamf maintenance script (`jamf/check-vm-freshness.sh`) evaluate VM freshness against `MinVMGeneration` and `MaxVMAgeDays`.
- On scheduled monthly rotation, toolchain upgrade, or an immediate CVE advisory (bumping `MinVMGeneration` in Jamf or passing `--force`), Aspis cleanly deletes and recreates the VM from current stock binaries and base images. Developer source code in `~/workspace` lives on the host and is unaffected.

### 5. MDM Distribution, EDR / osquery Inventory & SIEM Alerting

- **Configuration & tamper monitoring**: Distribute `jamf/aspis-policy.mobileconfig` via Jamf Pro forced preferences and monitor `/Library/Application Support/Aspis`, `/Library/LaunchDaemons/org.example.colima.aspis.plist`, and `/private/var/db/aspis` with EDR file-integrity and process-monitoring rules (alerting SecOps on unauthorized edits or unmanaged runtime execution).
- **Health & inventory via osquery**: `service/aspis-service.py` publishes an atomic, secret-free health snapshot to `/private/var/db/aspis-status/status.plist` (and `status.json`), refreshed on every state transition and every 60 seconds while healthy. Run [osquery/aspis-health.conf](osquery/aspis-health.conf) through scheduled osquery packs or EDR live-query integrations to monitor:
  - Service status, heartbeat freshness (`updatedAtEpoch`), VM generation, VM age, sizing, and guest/host versions (`plist` table)
  - Forced Jamf `AspisPolicy` presence (`managed_policies` table)
  - LaunchDaemon integrity (`launchd` table) and binary SHA-256 integrity (`file` + `hash` tables)
  - Unmanaged container runtimes running outside `/Library/Application Support/Aspis/toolchain` (`processes` table)
- **Audit telemetry**: Both `aspis-service.py` and `aspis-authz` emit structured JSONL audit records (without logging environment variable values or secrets) to `/private/var/log/aspis-audit.jsonl` (rotated via `newsyslog`) and mirror `deny`/`error` events to macOS Unified Logging (`aspis-audit`) for SIEM ingestion and SecOps alerting.

## Repository Layout

| Path | Purpose |
| --- | --- |
| `policy-reader.swift` | macOS forced-preferences reader (`CFPreferencesAppValueIsForced`) validating `AspisPolicy`. |
| `authz/main.go` | Zero-dependency Go Docker Engine AuthZ plugin and optional daemon-only `CONNECT` proxy. |
| `authz/main_test.go` | Unit tests covering allowed developer workflows and denied escape/registry/credential cases. |
| `service/aspis-service.py` | `_aspis` LaunchDaemon supervisor, workspace validator, VM freshness manager, and audit streamer. |
| `service/socket-relay.py` | Thin peer-authenticated Unix socket relay exposing `/private/var/db/aspis-gateway/docker.sock`. |
| `service/prepare-vm.sh` | Provisions stock Colima VM with Sysbox CE, `aspis-authz`, BuildKit hardening, and `vm-state.json`. |
| `jamf/` | Configuration profile, LaunchDaemon plist, activation, VM freshness script, and `.pkg` builders. |
| `osquery/aspis-health.conf` | osquery pack for service health, VM age/generation, MDM policy, binary hashes, and unmanaged runtime detection. |
| `tests/` | Python unit tests for the policy reader, supervisor lifecycle/workspace checks, and socket relay. |
| `verify.sh` | Local developer & security verification harness (unit tests + optional disposable VM check). |

## Quick Verification

Run the offline test suite (policy reader, Go AuthZ plugin, supervisor lifecycle, and socket relay):

```sh
sh verify.sh
```

See [Jamf Pro Deployment & Operations Guide](jamf/README.md) for packaging, MDM rollout, EDR/osquery monitoring, VM rotation scheduling, and SIEM integration.
