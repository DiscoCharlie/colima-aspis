# Aspis for Colima

Aspis is a container isolation prototype for Colima on Apple Silicon. The goal is to deliver comparable, centrally enforced developer-container controls using stock Colima and Jamf, without a Docker Desktop dependency. It runs Docker with Sysbox Community Edition as the default OCI runtime. Use the lab with trusted test fixtures. It leaves the ordinary Docker context alone, destroys its own VM and container data when it finishes, and retains its logs.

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

The Jamf Pro signed repository policy fixes the registry hosts and approved repository prefixes, the CI signer public key and the signature service URL. CI signs each promoted repository and digest. Aspis checks the signature on the Mac before pulling the image and rechecks it before starting a managed container, even when the image is cached. A Jamf policy change closes the endpoint and stops the VM. [Jamf deployment guide](jamf/README.md)

The registry lab covers the managed guest and its default builder. Pushes, remote builders, imported or pre-existing images, and live MDM installation are outside the checks. Fleet rollout needs a pilot that verifies the administrator-owned service, developer socket permissions and effective profile. Host-wide controls must also cover other engines and unmanaged Colima instances, with egress policy outside the guest if guest administrators are in scope.

## Restricted Docker endpoint lab

Run `sh verify.sh --gateway`. The wrapper seeds one approved image by digest, then exposes a separate Unix socket for the Docker CLI. The gateway rebuilds approved container requests with Sysbox, disabled networking and local rotating logs. It permits detached create and run, list, inspect, bounded logs, stop and remove. Object operations take the full ID returned by create or run. Images declaring anonymous volumes are rejected during setup. [Docker Engine API](https://docs.docker.com/reference/api/engine/) · [Docker logging configuration](https://docs.docker.com/engine/logging/configure/)

Add `--registry-policy` after `--gateway` to test both layers in the same VM. The registry policy is applied before the approved image is seeded. The restricted endpoint still accepts only the seeded digest. `--gateway --managed-registry-policy` uses the forced preferences instead and requires a policy that permits the lab image and its supporting endpoints.

The lab uses one VM and keeps the stock socket available to the trusted lab operator. The [Jamf-managed service](jamf/README.md) runs Colima under a separate account and authenticates the restricted socket's callers using macOS peer credentials and group membership. Each account can list and control only the containers it created through the gateway. The VM and its kernel are shared. On policy withdrawal or change, the service closes the endpoint, stops the VM and preserves its data. Builds, interactive sessions, Compose and image transfers are outside this endpoint's command set.

## Mac host access

Run `sh verify.sh --host-access` for the same gateway and registry restrictions plus a synthetic Mac localhost service. The check looks for a canary file and SSH agent socket in the guest, compares guest connectivity before and after the firewall, and probes the same service from a managed container. The Mac listener binds to loopback and serves only a test token. Its process ends with the lab.

In the live check, the guest reached the canary before the firewall and was blocked after it. The managed container reported that the network was unreachable. The canary file and forwarded SSH agent socket were absent in the guest.

The profile disables macOS filesystem shares, SSH agent forwarding, automatic TCP port forwarding and workload networking. The combined guest firewall rejects guest-initiated connections to the IPv4 host gateway after permitting the resolver's DNS traffic. The Mac CLI can use the gateway's Unix socket. For an approved local dependency, expose only its specific endpoint through a broker or run it in the project's VM. For files, share a dedicated project path with the minimum access needed.

The managed service uses stock Colima with a pinned Aspis build of Lima. The VM attaches one `user-v2` network. The Mac-side broker sends guest TCP only to a private Unix socket for a restricted HTTPS proxy. It provides virtual DHCP and local DNS. The proxy resolves approved hostnames on the Mac and requires a public IPv4 destination reached through the default gateway. The guest firewall adds a second layer. The managed test checks live Mac loopback and LAN-address canaries from the root account with the guest firewall removed. [Colima network configuration](https://github.com/abiosoft/colima/blob/v0.10.3/environment/vm/lima/yaml.go#L137-L141)

## Control parity milestones

Use the Docker Desktop Business controls as the benchmark for the tests below. Aspis implements its own enforcement around Colima. Test ordinary developer workflows alongside the denied operations before broadening deployment.

| Control | Aspis acceptance check | Remaining work |
| --- | --- | --- |
| **Registry and image access** | The signed repository profile requires an approved repository, a pinned digest and a matching signature from the Jamf-managed CI signer at create and start time. | Connect the organisation's CI signing key and signature publisher. Run the enrolled pilot with its private registry. [Registry controls](https://docs.docker.com/desktop/enterprise/hardened-desktop/registry-access-management/) |
| **Runtime and socket isolation** | The gateway rejects privileged operations, alternate runtimes, device and Docker socket mounts, and host namespace sharing. It also caps CPU, memory and tasks on each container. On an enrolled Mac, a standard developer cannot reach the raw sockets or another user's gateway objects. | Confirm the enrolled boundary and add isolation between trust groups. Sysbox CE shares one UID/GID range across containers. [Docker ECI](https://docs.docker.com/desktop/enterprise/hardened-desktop/enhanced-container-isolation/) · [Sysbox mapping design](https://github.com/nestybox/sysbox/blob/v0.7.2/docs/user-guide/security.md#common-vs-exclusive-userns-id-mappings) |
| **Mac access and egress** | Managed containers start without networking or host mounts. The Mac-side broker restricts guest egress to approved public HTTPS. | Pilot on the corporate VPN, verify the real registry and signature service, and assess the VM and network broker as trusted components. [Container egress controls](https://docs.docker.com/desktop/enterprise/hardened-desktop/air-gapped-containers/) |
| **Build and Compose** | A representative build and Compose workflow can run without raw socket access, unrestricted mounts, or an unapproved image or build input. | Add a dedicated, restricted BuildKit worker and mediated Compose operations. Keep those routes closed until the controls work. [Docker build protection](https://docs.docker.com/desktop/enterprise/hardened-desktop/enhanced-container-isolation/limitations/#docker-build-protection-varies) |
| **Fleet management** | On an enrolled Mac, Jamf applies and withdraws the policy, developers cannot change enforcement or launch around it, and rollback preserves data. | Sign the release, run the enrolled pilot, and assign owners for patching and support. [Settings Management](https://docs.docker.com/desktop/enterprise/hardened-desktop/settings-management/) |
