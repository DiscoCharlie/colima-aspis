# Aspis Jamf Pro pilot

Jamf Pro distributes the device policy and the policy reader. Aspis applies the policy locally before it opens the managed Docker endpoint and rechecks the forced value on each request. If the effective policy differs from the applied allowlist or becomes unavailable, the gateway rejects new requests. Restart the managed VM to apply a different allowlist. Already-running workloads remain under the VM operator's control.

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

## Fleet deployment boundary

This pilot package installs the policy reader. Fleet enforcement still needs an administrator-owned launcher controlling Colima's VM state, policy snapshots and raw Docker/containerd sockets. Give developers only the restricted endpoint and validate that a standard user cannot reach the engine through another launch path. Jamf Blueprints App Settings can complement that design with binary controls on supported supervised Macs. Test those rules with both the developer and service identities. A host-enforced network policy is required if guest root is in scope. [Jamf Blueprints](https://learn.jamf.com/r/en-US/jamf-pro-blueprints-configuration-guide/Blueprints_Components)

Scope rollout and rollback to the pilot group. Jamf profile updates can temporarily remove the old profile during replacement. Stop managed workloads before withdrawing policy and verify the effective setting on the device after delivery or removal. [Jamf profile edits and scoping](https://learn.jamf.com/r/en-US/jamf-pro-documentation-11.30.0/Editing_the_Settings_or_Scope_of_a_Configuration_Profile_macOS)
