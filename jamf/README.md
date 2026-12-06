# Deploy Aspis with Jamf Pro

Jamf Pro distributes the device policy and the policy reader. The service reads the forced registry and repository settings from a single `AspisServicePolicy` dictionary. It applies those settings before it opens the Docker endpoint and rechecks the effective policy on every request. If the policy changes or becomes unavailable, Aspis closes the endpoint and stops the VM. A valid update takes effect on the next service start.

## Deploy to a pilot group

1. Edit the device-scoped [signed repository profile](aspis-signed-repository.mobileconfig) in `org.example.colima.registry-policy`. Version `4` accepts 1–16 distinct `ApprovedRepositoryPrefixes`, such as `registry.example.com/developer-approved`. A prefix covers the named repository and descendants separated by `/`. Replace the fixture values with your repository and signing configuration. Set `RegistryHosts` to the registry, authentication, blob redirect and signature service hosts. For Docker Hub, include `registry-1.docker.io`. Sign the profile before uploading it under **Computers → Configuration Profiles → Upload** and scope it to a pilot group. Install one service policy per device. [Jamf profile upload](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Uploading_a_Configuration_Profile_macOS)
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
4. From a standard developer account, run `docker --host unix:///private/var/db/aspis-gateway/docker.sock ps`. Check raw socket denial, boot before login and restart with preserved data. Promote a second digest through CI and verify both releases with the same profile. Withdraw one digest at the registry and check that new creates and starts fail even if it is cached. Maintain rotation for `/private/var/log/aspis-service.log`.

## Publish and withdraw images

Give the trusted CI promotion job write access to the approved repositories and signature store. Have it verify provenance and scan results before promotion. Put its P-256 public key in Jamf as a `PUBLIC KEY` PEM block under `TrustedSignerPublicKey`. Use the HTTPS directory of detached signatures as `SignatureBaseURL`. Give the Mac read-only access to signatures over publicly trusted TLS and put private registry pull credentials in `_aspis`'s protected Docker config at `/private/var/db/aspis/docker`.

CI signs the exact digest-pinned reference, including its repository. Publish the binary signature as `<sha256 of the reference without a newline>.sig` in the signature directory. The signer produces a DER ECDSA signature over the SHA-256 hash of the message shown below. For a PEM-backed CI test key, use OpenSSL.

```sh
reference='registry.example.com/developer-approved/app@sha256:<64-hex-digits>'
artifact=$(printf '%s' "$reference" | shasum -a 256 | awk '{print $1}')
printf 'aspis-image-signature-v1\n%s\n' "$reference" \
    | openssl dgst -sha256 -sign "$CI_SIGNING_KEY_FILE" -out "$artifact.sig"
```

Keep the private key under CI control. For key rotation, publish signatures for the new key to a new directory, then update `TrustedSignerPublicKey` and `SignatureBaseURL` together in Jamf. Removing a signature blocks new creates and starts. A registry or signature service outage also blocks both operations.

Developers use `docker run -d` or `docker create` with the full pinned reference. Aspis pulls it through the private VM on create and start. A registry outage blocks those operations, including when local layers are cached. To withdraw approval, make the digest itself unavailable to the service account, including through any registry mirror. Deleting a tag can leave its digest available. Running containers continue until stopped. For immediate fleet containment, withdraw the Jamf policy or stop the service.

Versions `1`–`3` remain available for lab use and rollback. Signature enforcement requires version `4`. Plan to drain or recreate containers when switching between image-list and repository modes. The service preserves the earlier mode's data and ownership records for administrator recovery.

## Endpoint isolation and usage review

Use two standard developer accounts in the pilot. Confirm each can create a container with the same requested name, see only its own containers, and cannot inspect or start the other account's full container ID. Confirm an account outside `aspis-docker` cannot connect. Aspis checks the kernel-reported peer and macOS group membership on each connection. The private ownership database keys containers to the account's directory UUID. Docker names are namespaced per account. Use the full ID returned by the gateway for lifecycle commands.

The endpoint allows 32 concurrent connections, with up to eight per account. Wait streams have their own limits of eight globally and four per account. Review the rate-limited JSON decisions in `/private/var/log/aspis-service.log` to see which operations need support before changing defaults. Audit entries record the peer UID, status and a fixed reason code. They omit request paths, commands, environment variables and credentials.

Aspis limits each container to one CPU, 1 GiB of RAM, no swap and 256 processes or threads. It reapplies these limits at start, including for existing managed containers. The service requires the guest to support all four limits. Check representative workloads during the pilot. These limits apply per container. [Docker resource constraints](https://docs.docker.com/engine/containers/resource_constraints/)

Drain any shared-ownership containers before upgrading to the per-account service. Older records have no creator identity. Aspis keeps those records and their data for administrator recovery, and hides them from the per-account endpoint. If the pilot rolls back, shut down the service first and restore the prior signed package and matching policy through Jamf. Review group membership before reopening an earlier shared endpoint. Containers created under per-account ownership require administrator recovery after rolling back to a shared-ownership release.

The Mac-side broker requires a public IPv4 route through the default gateway and blocks direct guest flows. The pilot must check that the corporate registry and signature service work through that boundary, including with the VPN active. LAN-only registries require a separate relay outside the protected LAN. Jamf Blueprints can complement the dedicated service with binary controls on supported supervised Macs. [Jamf Blueprints](https://learn.jamf.com/r/en-US/jamf-pro-blueprints-configuration-guide/Blueprints_Components)

Scope rollout and rollback to the pilot group. Stop the job with `launchctl bootout system/org.example.colima.aspis` before replacing the service package or the toolchain. Preserve the private VM and ownership database during upgrades. Jamf profile updates can temporarily remove the old profile during replacement, so check the effective setting after delivery or removal. [Jamf profile edits and scoping](https://learn.jamf.com/r/en-US/jamf-pro-documentation-11.30.0/Editing_the_Settings_or_Scope_of_a_Configuration_Profile_macOS)

Run `python3 -m unittest discover -s tests -q` and `ASPIS_TEST_HOST_ISOLATION=1 sh tests/verify-service-integration.sh` with the built toolchain on `PATH`. Run `python3 tests/verify-signatures.py /path/to/aspis-managed-registry` with the compiled reader. These checks use a disposable VM, live Mac canaries and a throwaway signer over TLS. The enrolled pilot covers system launchd, Jamf delivery and developer isolation under separate macOS accounts.
