# Deploy Aspis with Jamf Pro

Jamf Pro distributes the device policy and the policy reader. The service reads the forced GitHub URL and registry hosts from a single `AspisServicePolicy` dictionary. It applies those settings before it opens the Docker endpoint and rechecks the effective policy on every request. If the policy changes or becomes unavailable, Aspis closes the endpoint and stops the VM. A valid update takes effect on the next service start.

## Deploy to a pilot group

1. Edit the device-scoped [GitHub approvals profile](aspis-github-approvals.mobileconfig) in `org.example.colima.registry-policy`. Set `ApprovedImagesURL` to a Contents API URL such as `https://api.github.com/repos/ORG/REPO/contents/approved-images.txt?ref=main`. Set `RegistryHosts` to the registry, authentication and blob redirect hosts. For Docker Hub, include `registry-1.docker.io`. Sign the profile before uploading it under **Computers → Configuration Profiles → Upload** and scope it to a pilot group. Install one service policy per device. [GitHub Contents API](https://docs.github.com/en/rest/repos/contents#get-repository-content) · [Jamf profile upload](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Uploading_a_Configuration_Profile_macOS)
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
2. Build both installers with the organisation's signing identity. The Apple Silicon toolchain installer uses stock Colima and builds Aspis's host network broker from pinned Lima and gvisor-tap-vsock sources. It requires an Apple SDK and Xcode toolchain. The service installer stages the launchd blueprint, supervisor and reader. [Apple package signing](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)

   ```sh
   sh jamf/build-toolchain-pkg.sh /tmp/AspisToolchain.pkg --sign 'Developer ID Installer: Your Organization (TEAMID)'
   sh jamf/build-service-pkg.sh /tmp/AspisService.pkg --sign 'Developer ID Installer: Your Organization (TEAMID)'
   ```

3. Stage the signed profile and both packages on the same enrolled pilot group. Use [the activation script](activate-service.sh) as a Jamf Pro policy script after deployment. It checks the service identity, directory ownership, group, and forced policy before loading the system LaunchDaemon. The supervisor provisions the private VM and applies its registry policy before exposing `/private/var/db/aspis-gateway/docker.sock`.
4. From a standard developer account, run `docker --host unix:///private/var/db/aspis-gateway/docker.sock ps`. Check raw socket denial, boot before login and restart with preserved data. Add and remove test references in GitHub with the same Jamf profile. After refresh, check that creates and starts using a removed digest fail even if the image is cached. Maintain rotation for `/private/var/log/aspis-service.log`.

## Publish and withdraw images

Maintain a [plain-text file](../approved-images.txt) with one fully qualified `registry/repository@sha256:…` per line. Blank lines and lines beginning with `#` are allowed. Use pull request review and limit write access to the branch that Jamf trusts. The protected branch controls image approval. Images can stay in their existing registries.

For a private GitHub repository, provision a GitHub token with read-only **Contents** access to that repository. Store it in `/private/var/db/aspis/github-contents-token`, owned by `_aspis` with mode `0600`. The Mac uses it to fetch the file directly from `api.github.com`. Public repositories can use anonymous reads, subject to GitHub's rate limits. Put any private registry pull credentials in `_aspis`'s protected Docker config at `/private/var/db/aspis/docker`. [GitHub Contents API](https://docs.github.com/en/rest/repos/contents#get-repository-content)

Developers use `docker run -d` or `docker create` with the full digest-pinned reference. Aspis can use a verified local copy, and pulls through the private VM when the image is missing. It checks the GitHub file before either creating or starting a managed container. The Mac revalidates the file after 60 seconds on the next request. An unavailable or invalid update blocks new creates and starts once the cached approvals expire.

Remove an entry to withdraw approval. Running containers continue until stopped. For immediate fleet containment, withdraw the Jamf policy or stop the service.

Versions `1`–`4` remain available for lab use and rollback. Version `5` can reuse the ownership records from versions `3` and `4`. For containers created under versions `1` and `2`, plan to drain or recreate them when changing modes. [Version 4 signing guide](https://github.com/DiscoCharlie/colima-aspis/blob/56b87fb/jamf/README.md#publish-and-withdraw-images)

## Endpoint isolation and usage review

Use two standard developer accounts in the pilot. Confirm each can create a container with the same requested name, see only its own containers, and cannot inspect or start the other account's full container ID. Confirm an account outside `aspis-docker` cannot connect. Aspis checks the kernel-reported peer and macOS group membership on each connection. The private ownership database keys containers to the account's directory UUID. Docker names are namespaced per account. Use the full ID returned by the gateway for lifecycle commands.

The endpoint allows 32 concurrent connections, with up to eight per account. Wait streams have their own limits of eight globally and four per account. Review the rate-limited JSON decisions in `/private/var/log/aspis-service.log` to see which operations need support before changing defaults. Audit entries record the peer UID, status and a fixed reason code. They omit request paths, commands, environment variables and credentials.

Aspis limits each container to one CPU, 1 GiB of RAM, no swap and 256 processes or threads. It reapplies these limits at start, including for existing managed containers. The service requires the guest to support all four limits. Check representative workloads during the pilot. These limits apply per container. [Docker resource constraints](https://docs.docker.com/engine/containers/resource_constraints/)

Drain any shared-ownership containers before upgrading to the per-account service. Older records have no creator identity. Aspis keeps those records and their data for administrator recovery, and hides them from the per-account endpoint. If the pilot rolls back, shut down the service first and restore the prior signed package and matching policy through Jamf. Review group membership before reopening an earlier shared endpoint. Containers created under per-account ownership require administrator recovery after rolling back to a shared-ownership release.

The Mac-side broker requires a public IPv4 route through the default gateway and blocks direct guest flows. Check that the registry works through that boundary and that the Mac can reach GitHub, including with the VPN active. LAN-only registries require a separate relay outside the protected LAN. Jamf Blueprints can complement the dedicated service with binary controls on supported supervised Macs. [Jamf Blueprints](https://learn.jamf.com/r/en-US/jamf-pro-blueprints-configuration-guide/Blueprints_Components)

Scope rollout and rollback to the pilot group. Stop the job with `launchctl bootout system/org.example.colima.aspis` before replacing the service package or the toolchain. Preserve the private VM and ownership database during upgrades. Jamf profile updates can temporarily remove the old profile during replacement, so check the effective setting after delivery or removal. [Jamf profile edits and scoping](https://learn.jamf.com/r/en-US/jamf-pro-documentation-11.30.0/Editing_the_Settings_or_Scope_of_a_Configuration_Profile_macOS)

Run `python3 -m unittest discover -s tests -q` and `ASPIS_TEST_HOST_ISOLATION=1 sh tests/verify-service-integration.sh` with the built toolchain on `PATH`. Run `python3 tests/verify-signatures.py /path/to/aspis-managed-registry` with the compiled reader. These checks use a disposable VM, live Mac canaries and a throwaway signer over TLS. The enrolled pilot covers system launchd, Jamf delivery and developer isolation under separate macOS accounts.
