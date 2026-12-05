import CoreFoundation
import Foundation

let domain = "org.example.colima.registry-policy"
let key = "AllowedRegistryHosts"
let serviceKey = "AspisServicePolicy"
let hostname = #"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\z"#

func reject(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

func isHostname(_ value: String) -> Bool {
    value.utf8.count <= 253 && value.range(of: hostname, options: .regularExpression) != nil
}

func normalizedHosts(_ hosts: [String], field: String) -> [String] {
    guard !hosts.isEmpty, hosts.allSatisfy(isHostname) else {
        reject("\(field) must contain lowercase DNS hostnames without wildcards, ports, IP addresses, or URLs.")
    }
    return Set(hosts).sorted()
}

func sampleSettings(_ sample: String, key: String) -> [String: Any] {
    do {
        let data = try Data(contentsOf: URL(fileURLWithPath: sample))
        let profile = try PropertyListSerialization.propertyList(from: data, format: nil)
        guard let settings = profile as? [String: Any],
              settings["PayloadScope"] as? String == "System",
              let payloads = settings["PayloadContent"] as? [[String: Any]],
              let preferences = payloads.first(where: { $0["PayloadType"] as? String == "com.apple.ManagedClient.preferences" }),
              let domains = preferences["PayloadContent"] as? [String: Any],
              let policy = domains[domain] as? [String: Any],
              let forced = policy["Forced"] as? [[String: Any]], forced.count == 1,
              let forcedSettings = forced[0]["mcx_preference_settings"] as? [String: Any],
              forcedSettings[key] != nil else {
            reject("The sample needs a device-scoped managed preferences payload that forces \(key).")
        }
        return forcedSettings
    } catch {
        reject("Could not read the sample profile.")
    }
}

func writeServicePolicy(_ value: Any?) {
    guard let policy = value as? [String: Any],
          Set(policy.keys) == ["Version", "RegistryHosts", "ApprovedImage"],
          let version = policy["Version"] as? NSNumber,
          CFGetTypeID(version) == CFNumberGetTypeID(),
          ["c", "s", "i", "l", "q", "C", "S", "I", "L", "Q"].contains(String(cString: version.objCType)),
          version == 1 else {
        reject("AspisServicePolicy must contain Version 1, RegistryHosts, and ApprovedImage.")
    }
    guard let hosts = policy["RegistryHosts"] as? [String] else {
        reject("RegistryHosts must be an array of strings.")
    }
    let allowedHosts = normalizedHosts(hosts, field: "RegistryHosts")

    let repository = #"\A[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*\z"#
    let digest = #"\Asha256:[a-f0-9]{64}\z"#
    guard let image = policy["ApprovedImage"] as? String else {
        reject("ApprovedImage must be a digest-pinned image reference with a registry hostname.")
    }
    let imageParts = image.components(separatedBy: "@")
    let nameParts = imageParts[0].split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
    guard imageParts.count == 2, nameParts.count == 2,
          isHostname(String(nameParts[0])), nameParts[1].utf8.count <= 255,
          nameParts[1].range(of: repository, options: .regularExpression) != nil,
          imageParts[1].range(of: digest, options: .regularExpression) != nil else {
        reject("ApprovedImage must be a digest-pinned image reference with a registry hostname.")
    }

    let registry = String(nameParts[0])
    let catalogHost = ["docker.io", "index.docker.io"].contains(registry) ? "registry-1.docker.io" : registry
    guard allowedHosts.contains(catalogHost) else {
        reject("The approved image registry must be in RegistryHosts.")
    }

    do {
        let json = try JSONSerialization.data(
            withJSONObject: ["version": 1, "registryHosts": allowedHosts, "approvedImage": image],
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
        FileHandle.standardOutput.write(json + Data([0x0A]))
    } catch {
        reject("Could not encode the managed service policy.")
    }
}

let arguments = Array(CommandLine.arguments.dropFirst())
switch arguments.count {
case 0:
    guard CFPreferencesAppValueIsForced(key as CFString, domain as CFString) else {
        reject("Managed registry policy is missing: \(domain) must force \(key).")
    }
    guard let values = CFPreferencesCopyAppValue(key as CFString, domain as CFString) as? [String] else {
        reject("Managed \(key) must be an array of strings.")
    }
    normalizedHosts(values, field: key).forEach { print($0) }
case 2 where arguments[0] == "--validate-sample":
    guard let values = sampleSettings(arguments[1], key: key)[key] as? [String] else {
        reject("The sample needs a device-scoped managed preferences payload that forces \(key).")
    }
    normalizedHosts(values, field: key).forEach { print($0) }
case 1 where arguments[0] == "--read-service":
    guard CFPreferencesAppValueIsForced(serviceKey as CFString, domain as CFString),
          let policy = CFPreferencesCopyAppValue(serviceKey as CFString, domain as CFString),
          CFPreferencesAppValueIsForced(serviceKey as CFString, domain as CFString) else {
        reject("Managed service policy is missing: \(domain) must force \(serviceKey).")
    }
    writeServicePolicy(policy)
case 2 where arguments[0] == "--validate-service-profile":
    writeServicePolicy(sampleSettings(arguments[1], key: serviceKey)[serviceKey])
default:
    reject("Usage: swift managed-registry.swift [--validate-sample FILE | --read-service | --validate-service-profile FILE]")
}
