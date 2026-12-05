import CoreFoundation
import Foundation

let domain = "org.example.colima.registry-policy"
let key = "AllowedRegistryHosts"
let serviceKey = "AspisServicePolicy"
let hostname = #"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\z"#
let repository = #"\A[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*\z"#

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

func registryHost(for name: String) -> String? {
    let parts = name.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
    guard parts.count == 2, isHostname(String(parts[0])), parts[1].utf8.count <= 255,
          parts[1].range(of: repository, options: .regularExpression) != nil else {
        return nil
    }
    let registry = String(parts[0])
    return ["docker.io", "index.docker.io"].contains(registry) ? "registry-1.docker.io" : registry
}

func validateApprovedImage(_ image: String, allowedHosts: [String], field: String) {
    let digest = #"\Asha256:[a-f0-9]{64}\z"#
    let imageParts = image.components(separatedBy: "@")
    guard imageParts.count == 2, let catalogHost = registryHost(for: imageParts[0]),
          imageParts[1].range(of: digest, options: .regularExpression) != nil else {
        reject("\(field) must be a digest-pinned image reference with a registry hostname.")
    }
    guard allowedHosts.contains(catalogHost) else {
        reject("The approved image registry must be in RegistryHosts.")
    }
}

func writeServicePolicy(_ value: Any?) {
    guard let policy = value as? [String: Any],
          let version = policy["Version"] as? NSNumber,
          CFGetTypeID(version) == CFNumberGetTypeID(),
          ["c", "s", "i", "l", "q", "C", "S", "I", "L", "Q"].contains(String(cString: version.objCType)),
          version == 1 || version == 2 || version == 3 else {
        reject("AspisServicePolicy must specify integer Version 1, 2, or 3.")
    }
    guard let hosts = policy["RegistryHosts"] as? [String] else {
        reject("RegistryHosts must be an array of strings.")
    }
    let allowedHosts = normalizedHosts(hosts, field: "RegistryHosts")
    var output: [String: Any] = ["version": version, "registryHosts": allowedHosts]

    if version == 1 {
        guard Set(policy.keys) == ["Version", "RegistryHosts", "ApprovedImage"] else {
            reject("AspisServicePolicy Version 1 requires exactly Version, RegistryHosts, and ApprovedImage.")
        }
        guard let image = policy["ApprovedImage"] as? String else {
            reject("ApprovedImage must be a digest-pinned image reference with a registry hostname.")
        }
        validateApprovedImage(image, allowedHosts: allowedHosts, field: "ApprovedImage")
        output["approvedImage"] = image
    } else if version == 2 {
        guard Set(policy.keys) == ["Version", "RegistryHosts", "ApprovedImages"] else {
            reject("AspisServicePolicy Version 2 requires exactly Version, RegistryHosts, and ApprovedImages.")
        }
        guard let images = policy["ApprovedImages"] as? [String], (1...16).contains(images.count),
              Set(images).count == images.count else {
            reject("ApprovedImages must be an array of 1 to 16 distinct image references.")
        }
        for (index, image) in images.enumerated() {
            validateApprovedImage(image, allowedHosts: allowedHosts, field: "ApprovedImages[\(index)]")
        }
        output["approvedImages"] = images.sorted()
    } else {
        guard Set(policy.keys) == ["Version", "RegistryHosts", "ApprovedRepositoryPrefixes"] else {
            reject("AspisServicePolicy Version 3 requires exactly Version, RegistryHosts, and ApprovedRepositoryPrefixes.")
        }
        guard let prefixes = policy["ApprovedRepositoryPrefixes"] as? [String], (1...16).contains(prefixes.count),
              Set(prefixes).count == prefixes.count else {
            reject("ApprovedRepositoryPrefixes must be an array of 1 to 16 distinct repository prefixes.")
        }
        for (index, prefix) in prefixes.enumerated() {
            guard let catalogHost = registryHost(for: prefix) else {
                reject("ApprovedRepositoryPrefixes[\(index)] must contain a registry hostname and repository path without a tag or digest.")
            }
            guard allowedHosts.contains(catalogHost) else {
                reject("The registry in ApprovedRepositoryPrefixes[\(index)] must be in RegistryHosts.")
            }
        }
        output["approvedRepositoryPrefixes"] = prefixes.sorted()
    }

    do {
        let json = try JSONSerialization.data(withJSONObject: output, options: [.sortedKeys, .withoutEscapingSlashes])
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
