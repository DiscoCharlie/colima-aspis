# Deploy Aspis with Jamf Pro

Jamf Pro distributes the device policy and the policy reader. Aspis applies the policy locally before it opens the managed Docker endpoint and rechecks the forced value on each request. If the effective policy differs from the applied allowlist or becomes unavailable, the gateway rejects new requests. The managed service below handles shutdown and restart of the VM.

## Deploy to a pilot group

1. Edit the device-scoped [configuration profile](../colima-registry.mobileconfig). Set the forced `AllowedRegistryHosts` array in `org.example.colima.registry-policy` to the approved registry, authentication and blob redirect hosts. Keep this preference domain aligned with the reader. Sign the profile before uploading it under **Computers → Configuration Profiles → Upload** and scope it to a pilot group. Jamf preserves signed payloads during import and deployment. [Jamf profile upload](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Uploading_a_Configuration_Profile_macOS)
2. Build the Apple Silicon policy-reader installer on a Mac with Xcode Command Line Tools. For distribution, pass the organization's installer signing identity. The package installs the compiled reader under `/Library/Application Support/Aspis/bin` so pilot Macs can read the profile without a Swift compiler. Upload the package to Jamf and deploy it to the same group using a scoped computer policy. [Jamf package deployment](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Package_Deployment)

   ```sh
   sh jamf/build-policy-reader-pkg.sh /tmp/AspisPolicyReader.pkg 'Developer ID Installer: Your Organization (TEAMID)'
   ```

3. Add a String computer Extension Attribute using [the inventory script](registry-policy-inventory.sh). Its `forced-policy-valid` value reports that the installed reader accepted the effective device policy in the inventory process. Use that value for pilot reporting or smart-group criteria. Aspis makes its own decision on the device. [Jamf Extension Attributes](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Computer_Extension_Attributes)
4. On a pilot Mac with the lab dependencies, run the following from the project checkout with a profile that permits the pinned Alpine test image. It prints a Docker command to run from a second terminal. Run it before and after the new or withdrawn profile reaches the Mac. The second request should be denied. Press Ctrl-C to stop the lab, then restart with a valid updated policy. Verify the forced profile using the identity intended to run the eventual service. [Apple forced preferences API](https://developer.apple.com/documentation/corefoundation/cfpreferencesappvalueisforced%28_%3A_%3A%29)

   ```sh
   sh verify.sh --hold --gateway --managed-registry-policy
   ```

## Stage the managed service

1. Prepare a standard service account named `_aspis`, with a private home at `/private/var/db/aspis/home`. Put the service account and approved developers in the local `aspis-docker` group. Give the developers access to the frontend directory through that group. The launcher stores its Colima home, raw sockets, Docker config and container ownership records in a separate mode `0700` directory owned by `_aspis`.
2. Put one approved, fully qualified `registry/repository@sha256:…` line in an image file. Its registry and backing endpoints must be allowed by the device profile. Build both installers with the organization's signing identity. The toolchain installer uses pinned arm64 builds of Colima, Lima, the Docker CLI and Python. The service installer stages the launchd blueprint, the supervisor, the policy reader, and the approved image reference. [Apple package signing](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)

   ```sh
   sh jamf/build-toolchain-pkg.sh /tmp/AspisToolchain.pkg --sign 'Developer ID Installer: Your Organization (TEAMID)'
   sh jamf/build-service-pkg.sh /tmp/AspisService.pkg --image-file approved-image.txt --sign 'Developer ID Installer: Your Organization (TEAMID)'
   ```

3. Stage the signed profile and both packages on the same enrolled pilot group. Use [the activation script](activate-service.sh) as a Jamf Pro policy script after deployment. It checks the service identity, directory ownership, group, and forced policy before loading the system LaunchDaemon. The supervisor provisions the private VM and applies its registry policy before exposing `/private/var/db/aspis-gateway/docker.sock`.
4. From a standard developer account, run `docker --host unix:///private/var/db/aspis-gateway/docker.sock ps`. Check that the developer cannot connect to either raw socket. On the pilot, verify boot before login, a digest-pinned run, restart with preserved data, an approved registry pull during administrator provisioning, and denial after withdrawing or changing the policy. Existing managed containers are stopped with the VM when the supervisor detects a change. Maintain rotation for `/private/var/log/aspis-service.log`.

Jamf Blueprints App Settings can complement the dedicated service with binary controls on supported supervised Macs. Test both the developer and service identities. Host-enforced egress remains a separate requirement if guest root is in scope. [Jamf Blueprints](https://learn.jamf.com/r/en-US/jamf-pro-blueprints-configuration-guide/Blueprints_Components) · [Apple launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)

Scope rollout and rollback to the pilot group. Stop the job with `launchctl bootout system/org.example.colima.aspis` before replacing the service package or the toolchain. Preserve the private VM and ownership database during upgrades. Jamf profile updates can temporarily remove the old profile during replacement, so check the effective setting after delivery or removal. [Jamf profile edits and scoping](https://learn.jamf.com/r/en-US/jamf-pro-documentation-11.30.0/Editing_the_Settings_or_Scope_of_a_Configuration_Profile_macOS)

Run `python3 -m unittest discover -s tests -q` and `sh tests/verify-service-integration.sh` from the checkout before signing a release. The integration check uses a disposable Colima VM. The enrolled pilot covers the system launchd domain, MDM delivery and developer isolation under separate macOS accounts.
