# Deploy Aspis with Jamf Pro

Jamf Pro distributes the device policy and the policy reader. The service reads the forced registry allowlist and approved image digests from a single `AspisServicePolicy` dictionary. It applies those settings before it opens the Docker endpoint and rechecks the effective policy on every request. If the policy changes or becomes unavailable, Aspis closes the endpoint and stops the VM. A valid update takes effect on the next service start.

## Deploy to a pilot group

1. Edit the device-scoped [service profile](aspis-service.mobileconfig) in `org.example.colima.registry-policy`. Version `2` accepts 1–16 distinct, fully qualified `registry/repository@sha256:…` references in `ApprovedImages`. Version `1` still accepts a single `ApprovedImage`. Set `RegistryHosts` to the approved registry, authentication and blob redirect hosts. For `docker.io` references, include `registry-1.docker.io` in the allowlist. Sign the profile before uploading it under **Computers → Configuration Profiles → Upload** and scope it to a pilot group. Jamf preserves signed payloads during import and deployment. [Jamf profile upload](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Uploading_a_Configuration_Profile_macOS)
2. Build the Apple Silicon policy-reader installer on a Mac with Xcode Command Line Tools. For distribution, pass the organization's installer signing identity. The package installs the compiled reader under `/Library/Application Support/Aspis/bin` so pilot Macs can read the profile without a Swift compiler. Upload the package to Jamf and deploy it to the same group using a scoped computer policy. [Jamf package deployment](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Package_Deployment)

   ```sh
   sh jamf/build-policy-reader-pkg.sh /tmp/AspisPolicyReader.pkg 'Developer ID Installer: Your Organization (TEAMID)'
   ```

3. Add a String computer Extension Attribute using [the inventory script](registry-policy-inventory.sh). Use `forced-policy-valid` for pilot reporting, and treat `forced-registry-policy-only` as a Mac with only the earlier registry lab profile. Aspis checks the effective policy independently of inventory. [Jamf Extension Attributes](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Computer_Extension_Attributes)
4. On the pilot Mac, verify the reader using the identity intended to run the service. Keep its output local to the device. [Apple forced preferences API](https://developer.apple.com/documentation/corefoundation/cfpreferencesappvalueisforced%28_%3A_%3A%29)

   ```sh
   '/Library/Application Support/Aspis/bin/aspis-managed-registry' --read-service
   ```

## Stage the managed service

1. Prepare a standard service account named `_aspis`, with a private home at `/private/var/db/aspis/home`. Put the service account and approved developers in the local `aspis-docker` group. Give the developers access to the frontend directory through that group. The launcher stores its Colima home, raw sockets, Docker config and container ownership records in a separate mode `0700` directory owned by `_aspis`.
2. Build both installers with the organization's signing identity. The toolchain installer uses pinned arm64 builds of Colima, Lima, the Docker CLI and Python. The service installer stages the launchd blueprint, supervisor and reader. Move any image pin from an earlier package's `approved-image` file into the signed service profile before upgrading. Future digest rotations use Jamf profile updates. [Apple package signing](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)

   ```sh
   sh jamf/build-toolchain-pkg.sh /tmp/AspisToolchain.pkg --sign 'Developer ID Installer: Your Organization (TEAMID)'
   sh jamf/build-service-pkg.sh /tmp/AspisService.pkg --sign 'Developer ID Installer: Your Organization (TEAMID)'
   ```

3. Stage the signed profile and both packages on the same enrolled pilot group. Use [the activation script](activate-service.sh) as a Jamf Pro policy script after deployment. It checks the service identity, directory ownership, group, and forced policy before loading the system LaunchDaemon. The supervisor provisions the private VM and applies its registry policy before exposing `/private/var/db/aspis-gateway/docker.sock`.
4. From a standard developer account, run `docker --host unix:///private/var/db/aspis-gateway/docker.sock ps`. Check raw socket denial, boot before login and restart with preserved data. Remove one digest while keeping the registry list fixed. The old endpoint should close and its VM should stop. On restart, the gateway should list and run containers only for images still approved. The removed image's data and ownership records stay available to the administrator for recovery. Maintain rotation for `/private/var/log/aspis-service.log`.

## Endpoint isolation and usage review

Use two standard developer accounts in the pilot. Confirm each can create a container with the same requested name, see only its own containers, and cannot inspect or start the other account's full container ID. Confirm an account outside `aspis-docker` cannot connect. Aspis checks the kernel-reported peer and macOS group membership on each connection. The private ownership database keys containers to the account's directory UUID. Docker names are namespaced per account. Use the full ID returned by the gateway for lifecycle commands.

The endpoint allows 32 concurrent connections, with up to eight per account. Wait streams have their own limits of eight globally and four per account. Review the rate-limited JSON decisions in `/private/var/log/aspis-service.log` to see which operations need support before changing defaults. Audit entries record the peer UID, status and a fixed reason code. They omit request paths, commands, environment variables and credentials.

Drain any shared-ownership containers before upgrading to the per-account service. Older records have no creator identity. Aspis keeps those records and their data for administrator recovery, and hides them from the per-account endpoint. If the pilot rolls back, shut down the service first and restore the prior signed package and matching policy through Jamf. Review group membership before reopening an earlier shared endpoint. Containers created under per-account ownership require administrator recovery after rolling back to a shared-ownership release.

Jamf Blueprints App Settings can complement the dedicated service with binary controls on supported supervised Macs. Test both the developer and service identities. Host-enforced egress remains a separate requirement if guest root is in scope. [Jamf Blueprints](https://learn.jamf.com/r/en-US/jamf-pro-blueprints-configuration-guide/Blueprints_Components) · [Apple launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)

Scope rollout and rollback to the pilot group. Stop the job with `launchctl bootout system/org.example.colima.aspis` before replacing the service package or the toolchain. Preserve the private VM and ownership database during upgrades. Jamf profile updates can temporarily remove the old profile during replacement, so check the effective setting after delivery or removal. [Jamf profile edits and scoping](https://learn.jamf.com/r/en-US/jamf-pro-documentation-11.30.0/Editing_the_Settings_or_Scope_of_a_Configuration_Profile_macOS)

Run `python3 -m unittest discover -s tests -q` and `sh tests/verify-service-integration.sh` from the checkout before signing a release. The integration check uses a disposable Colima VM. The enrolled pilot covers the system launchd domain, MDM delivery and developer isolation under separate macOS accounts.
