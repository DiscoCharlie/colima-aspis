# Aspis for Colima

Aspis is a container isolation prototype for Colima on Apple Silicon. It runs Docker with Sysbox Community Edition as the default OCI runtime. Use it with trusted test fixtures. It leaves the ordinary Docker context alone and destroys its own VM and container data when it finishes. The log directory printed at startup is retained.

Run `sh verify.sh` with Colima, Lima and the Docker CLI installed. The lab downloads a Colima guest image as needed, a checksum-pinned Sysbox 0.7.2 package, and a digest-pinned Alpine image. The profile disables macOS filesystem shares, SSH agent forwarding and automatic guest port forwarding. The test containers have no network. The guest itself retains networking for provisioning.

## Observed with Colima 0.10.3, Lima 2.2.1 and Docker Engine 29.5.2

| Check | Result |
| --- | --- |
| Default container runtime | Sysbox starts ordinary ARM64 containers on the `overlayfs` image store. |
| Guest UID of container root | UID 100000 in both containers. Sysbox CE shares one subordinate ID range. |
| Guest PID namespace | Sysbox rejects host PID sharing. |
| Explicit runtime selection | Docker accepts `runc`, which maps container root to guest UID 0. |
| Docker socket bind mount | Docker accepts the mount. The probe checks only that the socket is present. |
| Default Docker BuildKit worker | A build step running as root maps to guest UID 0. |
| Profile restart | Colima preserves the configured Sysbox default. |

## Registry policy wrapper

The wrapper uses the installed Colima binary and its profile configuration. Run `sh verify.sh --registry-policy` to exercise the sample policy in a disposable VM. It checks Docker Hub and GitHub Container Registry with `docker pull` and the default BuildKit worker, then checks that a direct HTTPS connection is rejected. The wrapper uses a loopback Squid proxy with an exact hostname allowlist and guest `nftables` rules that block direct outbound HTTPS and forwarding. Registry authentication and blob redirect hosts also belong in the allowlist. [Docker Registry Access Management](https://docs.docker.com/desktop/enterprise/hardened-desktop/registry-access-management/)

For central management, `colima-registry.mobileconfig` is a device-scoped example for MDM. It forces `AllowedRegistryHosts` under `org.example.colima.registry-policy`. `sh verify.sh --managed-registry-policy` reads the effective macOS setting, requires macOS to report it as forced, and applies it in a disposable VM. The sample mode parses the same profile without installing it. Apple Declarative Device Management can distribute the same profile using a legacy profile declaration. [Apple managed preferences](https://developer.apple.com/documentation/devicemanagement/managedpreferences?changes=l_5) · [Apple declarative profile delivery](https://developer.apple.com/documentation/devicemanagement/legacyprofile)

The [Jamf Pro service profile](jamf/aspis-service.mobileconfig) forces a single versioned policy that includes the registry allowlist and the approved image digest. The system service uses that policy for provisioning and every new gateway request. A policy change closes the endpoint and stops the VM. The supervisor applies the next valid policy when it restarts. See the [Jamf deployment guide](jamf/README.md) for delivery and inventory.

The registry lab covers the managed guest and its default builder. Pushes, remote builders, imported or pre-existing images, and live MDM installation are outside the checks. Fleet rollout needs a pilot that verifies the administrator-owned service, developer socket permissions and effective profile. Host-wide controls must also cover other engines and unmanaged Colima instances, with egress policy outside the guest if guest administrators are in scope.

## Restricted Docker endpoint lab

Run `sh verify.sh --gateway`. The wrapper seeds one approved image by digest, then exposes a separate Unix socket for the Docker CLI. The gateway rebuilds approved container requests with Sysbox, disabled networking and local rotating logs. It permits detached create and run, list, inspect, bounded logs, stop and remove. Object operations take the full ID returned by create or run. Images declaring anonymous volumes are rejected during setup. [Docker Engine API](https://docs.docker.com/reference/api/engine/) · [Docker logging configuration](https://docs.docker.com/engine/logging/configure/)

Add `--registry-policy` after `--gateway` to test both layers in the same VM. The registry policy is applied before the approved image is seeded. The restricted endpoint still accepts only the seeded digest. `--gateway --managed-registry-policy` uses the forced preferences instead and requires a policy that permits the lab image and its supporting endpoints.

The lab uses one VM and keeps the stock socket available to the trusted lab operator. The [Jamf-managed service](jamf/README.md) runs Colima under a separate account and authenticates the restricted socket's callers using macOS peer credentials and group membership. Each account can list and control only the containers it created through the gateway. The VM and its kernel are shared. On policy withdrawal or change, the service closes the endpoint, stops the VM and preserves its data. Builds, interactive sessions, Compose and image transfers are outside this endpoint's command set.

## Mac host access

Run `sh verify.sh --host-access` for the same gateway and registry restrictions plus a synthetic Mac localhost service. The check looks for a canary file and SSH agent socket in the guest, compares guest connectivity before and after the firewall, and probes the same service from a managed container. The Mac listener binds to loopback and serves only a test token. Its process ends with the lab.

In the live check, the guest reached the canary before the firewall and was blocked after it. The managed container reported that the network was unreachable. The canary file and forwarded SSH agent socket were absent in the guest.

The profile disables macOS filesystem shares, SSH agent forwarding, automatic TCP port forwarding and workload networking. The combined guest firewall rejects guest-initiated connections to the IPv4 host gateway after permitting the resolver's DNS traffic. The Mac CLI can use the gateway's Unix socket. For an approved local dependency, expose only its specific endpoint through a broker or run it in the project's VM. For files, share a dedicated project path with the minimum access needed.

The firewall lives inside the guest, so it depends on guest privilege separation. The canary covers the Mac localhost path, with macOS LAN addresses and hypervisor breakout outside the check. Stock Colima 0.10.3 uses Lima's `user-v2` network. Lima 2.3 supports a host-side loopback setting on built-in VZ networking, and excludes `user-v2`. Fleet protection against guest root needs a host-side policy that covers both loopback and the Mac's other addresses. [Colima network configuration](https://github.com/abiosoft/colima/blob/v0.10.3/environment/vm/lima/yaml.go#L137-L141) · [Lima loopback setting](https://github.com/lima-vm/lima/blob/v2.3.0/templates/default.yaml#L697-L708)

## Path to a managed Colima wrapper

1. **Control the Docker endpoint.** Keep the raw Docker and containerd sockets private. Mediate supported Docker API operations and reject alternate runtimes, privileged execution, host namespace sharing, device passthrough and unapproved mounts. Cover volume drivers and build entry points before broadening compatibility. Docker's authorization plugin has inspection gaps for gRPC and non-JSON requests. [Docker authorization plugin](https://docs.docker.com/engine/extend/plugins_authorization/)
2. **Contain untrusted projects and builds.** Give them disposable VMs with a separate Docker store, a scoped workspace, no host credentials and host-enforced egress. Give the managed BuildKit worker its own credentials and cache, require build-input policy, and deny privileged entitlements. Allow outbound connections for dependencies explicitly. Lab Sysbox CE shares one UID/GID mapping across containers. [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/security/isolation/) · [Build policies](https://docs.docker.com/build/policies/usage/) · [Sysbox mapping design](https://github.com/nestybox/sysbox/blob/v0.7.2/docs/user-guide/security.md#common-vs-exclusive-userns-id-mappings)
3. **Approve images by repository and digest.** Use an internal registry with pull-only developer credentials and separate publishing permissions. At run time, verify the digest and trusted signer or build provenance, including for cached, loaded and locally built images. Gate promotion on scan results and attestations. Check revocations before execution. [Image Access Management](https://docs.docker.com/desktop/enterprise/hardened-desktop/image-access-management/) · [Namespace access](https://docs.docker.com/desktop/enterprise/hardened-desktop/namespace-access/) · [Hardened image verification](https://docs.docker.com/dhi/how-to/verify/)
4. **Record and maintain the policy.** Log the active policy version, image digest and allow or deny decision without credentials. Track supported Colima, Lima, guest kernel, Docker and runtime versions. Recheck the approved workflow and each denied operation on upgrades. [Docker Settings Management](https://docs.docker.com/desktop/enterprise/hardened-desktop/settings-management/)
