import CoreFoundation
import CryptoKit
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

func imageRegistryHost(for image: String) -> String? {
    let digest = #"\Asha256:[a-f0-9]{64}\z"#
    let imageParts = image.components(separatedBy: "@")
    guard imageParts.count == 2, let catalogHost = registryHost(for: imageParts[0]),
          imageParts[1].range(of: digest, options: .regularExpression) != nil else {
        return nil
    }
    return catalogHost
}

func validateApprovedImage(_ image: String, allowedHosts: [String], field: String) {
    guard let catalogHost = imageRegistryHost(for: image) else {
        reject("\(field) must be a digest-pinned image reference with a registry hostname.")
    }
    guard allowedHosts.contains(catalogHost) else {
        reject("The approved image registry must be in RegistryHosts.")
    }
}

func signerPublicKey(_ pem: String) -> P256.Signing.PublicKey? {
    guard pem.utf8.count <= 512 else { return nil }
    var lines = pem.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n")
    if lines.last == "" { lines.removeLast() }
    guard lines.count >= 3, lines.first == "-----BEGIN PUBLIC KEY-----",
          lines.last == "-----END PUBLIC KEY-----" else { return nil }
    let body = lines.dropFirst().dropLast()
    guard body.allSatisfy({ !$0.isEmpty }) else { return nil }
    let encoded = body.joined()
    guard let der = Data(base64Encoded: encoded), der.base64EncodedString() == encoded else { return nil }
    return try? P256.Signing.PublicKey(pemRepresentation: lines.joined(separator: "\n"))
}

func signatureBaseURL(_ value: String, allowedHosts: [String]) -> String? {
    guard value.hasPrefix("https://") else { return nil }
    var parts = value.dropFirst("https://".count).components(separatedBy: "/")
    if parts.count > 1, parts.last == "" { parts.removeLast() }
    guard let host = parts.first, isHostname(host), allowedHosts.contains(host) else { return nil }
    let segment = #"\A[a-zA-Z0-9._-]+\z"#
    guard parts.dropFirst().allSatisfy({
        $0 != "." && $0 != ".." && $0.range(of: segment, options: .regularExpression) != nil
    }) else { return nil }
    return "https://" + parts.joined(separator: "/")
}

func isGitHubApprovalsURL(_ value: String) -> Bool {
    let prefix = "https://api.github.com/repos/"
    guard value.utf8.count <= 2048, value.hasPrefix(prefix) else { return false }

    let location = value.dropFirst(prefix.count).components(separatedBy: "?")
    guard location.count <= 2 else { return false }
    let path = location[0].components(separatedBy: "/")
    let owner = #"\A[A-Za-z0-9-]+\z"#
    let segment = #"\A[A-Za-z0-9._-]+\z"#
    guard path.count >= 4, path[0].range(of: owner, options: .regularExpression) != nil,
          path[2] == "contents", ([path[1]] + path.dropFirst(3)).allSatisfy({
              $0 != "." && $0 != ".." && $0.range(of: segment, options: .regularExpression) != nil
          }) else { return false }

    let query = #"\Aref=[A-Za-z0-9._/-]+\z"#
    return location.count == 1 || location[1].range(of: query, options: .regularExpression) != nil
}

func readBounded(_ handle: FileHandle, through limit: Int) throws -> Data {
    var result = Data()
    while result.count < limit, let chunk = try handle.read(upToCount: limit - result.count), !chunk.isEmpty {
        result.append(chunk)
    }
    return result
}

func verifyImageSignature(_ keyPath: String, reference: String) {
    guard imageRegistryHost(for: reference) != nil else {
        reject("The image must be a digest-pinned reference with a registry hostname.")
    }
    guard let handle = try? FileHandle(forReadingFrom: URL(fileURLWithPath: keyPath)),
          let pem = try? readBounded(handle, through: 513),
          let text = String(data: pem, encoding: .utf8), let key = signerPublicKey(text) else {
        reject("The trusted signer key must contain one P-256 PUBLIC KEY PEM block.")
    }
    let message = Data("aspis-image-signature-v1\n\(reference)\n".utf8)
    guard let der = try? readBounded(.standardInput, through: 73), (8...72).contains(der.count),
          let signature = try? P256.Signing.ECDSASignature(derRepresentation: der),
          signature.derRepresentation == der, key.isValidSignature(signature, for: message) else {
        reject("Image signature verification failed.")
    }
}

func writeServicePolicy(_ value: Any?) {
    guard let policy = value as? [String: Any],
          let version = policy["Version"] as? NSNumber,
          CFGetTypeID(version) == CFNumberGetTypeID(),
          ["c", "s", "i", "l", "q", "C", "S", "I", "L", "Q"].contains(String(cString: version.objCType)),
          version == 1 || version == 2 || version == 3 || version == 4 || version == 5 else {
        reject("AspisServicePolicy must specify an integer Version from 1 through 5.")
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
    } else if version == 3 || version == 4 {
        var fields: Set<String> = ["Version", "RegistryHosts", "ApprovedRepositoryPrefixes"]
        if version == 4 { fields.formUnion(["TrustedSignerPublicKey", "SignatureBaseURL"]) }
        guard Set(policy.keys) == fields else {
            reject("AspisServicePolicy has unexpected or missing fields for its version.")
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
        if version == 4 {
            guard let pem = policy["TrustedSignerPublicKey"] as? String, let key = signerPublicKey(pem) else {
                reject("TrustedSignerPublicKey must contain one P-256 PUBLIC KEY PEM block.")
            }
            guard let url = policy["SignatureBaseURL"] as? String, let base = signatureBaseURL(url, allowedHosts: allowedHosts) else {
                reject("SignatureBaseURL must use HTTPS with an allowed DNS hostname and an optional safe path.")
            }
            output["trustedSignerPublicKey"] = key.pemRepresentation
            output["signatureBaseURL"] = base
        }
    } else {
        guard Set(policy.keys) == ["Version", "RegistryHosts", "ApprovedImagesURL"] else {
            reject("AspisServicePolicy Version 5 requires exactly Version, RegistryHosts, and ApprovedImagesURL.")
        }
        guard let url = policy["ApprovedImagesURL"] as? String, isGitHubApprovalsURL(url) else {
            reject("ApprovedImagesURL must be a canonical HTTPS GitHub Contents API file URL.")
        }
        output["approvedImagesURL"] = url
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
case 3 where arguments[0] == "--verify-image-signature":
    verifyImageSignature(arguments[1], reference: arguments[2])
default:
    reject("Usage: swift managed-registry.swift [--validate-sample FILE | --read-service | --validate-service-profile FILE | --verify-image-signature KEY_PATH REFERENCE]")
}
