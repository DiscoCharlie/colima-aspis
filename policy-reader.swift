import CoreFoundation
import Foundation

let domain = "org.example.colima.aspis"
let policyKey = "AspisPolicy"

let hostnameRegex = #"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\z"#
let repoSegmentRegex = #"\A[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*\z"#
let subpathSegmentRegex = #"\A[A-Za-z0-9._-]+\z"#
let envPatternRegex = #"\A[A-Za-z_][A-Za-z0-9_*]*\z"#

let defaultDeniedMountSubpaths = [
    ".aws",
    ".docker",
    ".git-credentials",
    ".gnupg",
    ".kube",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".ssh",
]

let defaultDeniedEnvPatterns = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "DOCKER_AUTH_CONFIG",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
]

let forbiddenWorkspaceSegments: Set<String> = [
    ".", "..", ".aws", ".docker", ".gnupg", ".kube", ".ssh",
]

let allowedPolicyKeys: Set<String> = [
    "Version",
    "AllowedPullRegistries",
    "AllowedPushRegistries",
    "DaemonProxyHosts",
    "WorkspaceSubpath",
    "DeniedMountSubpaths",
    "DeniedEnvPatterns",
    "MinVMGeneration",
    "MaxVMAgeDays",
    "VMCpus",
    "VMMemoryGiB",
    "VMDiskGiB",
    "AllowImageLoad",
    "AllowLegacyBuild",
    "AllowBuildSecrets",
]

func reject(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

func isHostname(_ value: String) -> Bool {
    value.utf8.count <= 253 && value.range(of: hostnameRegex, options: .regularExpression) != nil
}

func isStrictInteger(_ value: Any?) -> Int? {
    guard let number = value as? NSNumber,
          CFGetTypeID(number) == CFNumberGetTypeID() else {
        return nil
    }
    let typeChar = String(cString: number.objCType)
    guard ["c", "s", "i", "l", "q", "C", "S", "I", "L", "Q"].contains(typeChar) else {
        return nil
    }
    return number.intValue
}

func isStrictBool(_ value: Any?) -> Bool? {
    guard let number = value as? NSNumber,
          CFGetTypeID(number) == CFBooleanGetTypeID() else {
        return nil
    }
    return number.boolValue
}

func isPublicRegistryHost(_ host: String) -> Bool {
    let lower = host.lowercased()
    return [
        "docker.io",
        "index.docker.io",
        "registry-1.docker.io",
        "registry.hub.docker.com",
    ].contains(lower)
}

func validateRegistryEntry(_ entry: String, field: String, allowPublic: Bool) -> String {
    guard !entry.isEmpty, entry.utf8.count <= 300,
          !entry.contains("://"), !entry.contains("@"), !entry.contains(":") else {
        reject("\(field) entry must be a lowercase registry hostname or hostname/prefix without scheme, port, tag, or digest.")
    }
    let parts = entry.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
    let host = String(parts[0])
    guard isHostname(host) else {
        reject("\(field) entry must start with a valid lowercase DNS hostname.")
    }
    if !allowPublic && isPublicRegistryHost(host) {
        reject("\(field) cannot permit public Docker Hub hosts (\(host)).")
    }
    if parts.count == 2 {
        let prefix = String(parts[1])
        guard !prefix.isEmpty, prefix.utf8.count <= 255,
              prefix.range(of: repoSegmentRegex, options: .regularExpression) != nil else {
            reject("\(field) repository prefix is invalid: \(entry)")
        }
    }
    return entry
}

func normalizeRegistryList(_ raw: Any?, field: String, required: Bool, allowPublic: Bool) -> [String] {
    guard let raw else {
        if required { reject("\(field) is required.") }
        return []
    }
    guard let items = raw as? [String] else {
        reject("\(field) must be an array of strings.")
    }
    if required && items.isEmpty {
        reject("\(field) must contain at least one entry.")
    }
    guard items.count <= 64 else {
        reject("\(field) cannot exceed 64 entries.")
    }
    let validated = items.map { validateRegistryEntry($0, field: field, allowPublic: allowPublic) }
    guard Set(validated).count == validated.count else {
        reject("\(field) must not contain duplicate entries.")
    }
    return validated.sorted()
}

func normalizeHosts(_ raw: Any?, field: String) -> [String] {
    guard let raw else { return [] }
    guard let items = raw as? [String] else {
        reject("\(field) must be an array of strings.")
    }
    guard items.count <= 64 else {
        reject("\(field) cannot exceed 64 entries.")
    }
    for host in items {
        guard isHostname(host) else {
            reject("\(field) must contain lowercase DNS hostnames without wildcards, ports, or schemes.")
        }
    }
    return Array(Set(items)).sorted()
}

func normalizeWorkspaceSubpath(_ raw: Any?) -> String {
    guard let raw else { return "workspace" }
    guard let path = raw as? String, !path.isEmpty, path.utf8.count <= 128,
          !path.hasPrefix("/"), !path.hasSuffix("/") else {
        reject("WorkspaceSubpath must be a relative path under the user's home directory (e.g. 'workspace').")
    }
    let segments = path.components(separatedBy: "/")
    guard segments.count <= 4 else {
        reject("WorkspaceSubpath may have at most 4 path segments.")
    }
    for segment in segments {
        guard !segment.isEmpty, !forbiddenWorkspaceSegments.contains(segment),
              !segment.hasPrefix("."),
              segment.range(of: subpathSegmentRegex, options: .regularExpression) != nil else {
            reject("WorkspaceSubpath contains an invalid or hidden segment: \(segment)")
        }
    }
    return path
}

func normalizeDeniedSubpaths(_ raw: Any?) -> [String] {
    guard let raw else { return defaultDeniedMountSubpaths }
    guard let items = raw as? [String], items.count <= 64 else {
        reject("DeniedMountSubpaths must be an array of up to 64 strings.")
    }
    for item in items {
        guard !item.isEmpty, item.utf8.count <= 128, !item.hasPrefix("/"), !item.contains(".."),
              item.components(separatedBy: "/").allSatisfy({
                  !$0.isEmpty && $0.range(of: subpathSegmentRegex, options: .regularExpression) != nil
              }) else {
            reject("DeniedMountSubpaths contains an invalid entry: \(item)")
        }
    }
    return Array(Set(items)).sorted()
}

func normalizeDeniedEnvPatterns(_ raw: Any?) -> [String] {
    guard let raw else { return defaultDeniedEnvPatterns }
    guard let items = raw as? [String], items.count <= 128 else {
        reject("DeniedEnvPatterns must be an array of up to 128 strings.")
    }
    for item in items {
        guard !item.isEmpty, item.utf8.count <= 128,
              item.range(of: envPatternRegex, options: .regularExpression) != nil else {
            reject("DeniedEnvPatterns contains an invalid pattern: \(item)")
        }
    }
    return Array(Set(items)).sorted()
}

func samplePolicyDictionary(from profilePath: String) -> Any {
    do {
        let data = try Data(contentsOf: URL(fileURLWithPath: profilePath))
        let plist = try PropertyListSerialization.propertyList(from: data, format: nil)
        guard let root = plist as? [String: Any],
              root["PayloadScope"] as? String == "System",
              let payloads = root["PayloadContent"] as? [[String: Any]],
              let prefs = payloads.first(where: { $0["PayloadType"] as? String == "com.apple.ManagedClient.preferences" }),
              let domains = prefs["PayloadContent"] as? [String: Any],
              let domainDict = domains[domain] as? [String: Any],
              let forced = domainDict["Forced"] as? [[String: Any]], forced.count == 1,
              let settings = forced[0]["mcx_preference_settings"] as? [String: Any],
              let policy = settings[policyKey] else {
            reject("Profile must be System-scoped and force \(domain) -> \(policyKey).")
        }
        return policy
    } catch {
        reject("Could not parse profile: \(error.localizedDescription)")
    }
}

func parseOptionalInt(_ policy: [String: Any], key: String, defaultValue: Int, range: ClosedRange<Int>) -> Int {
    guard let raw = policy[key] else { return defaultValue }
    guard let parsed = isStrictInteger(raw), range.contains(parsed) else {
        reject("\(policyKey).\(key) must be an integer between \(range.lowerBound) and \(range.upperBound).")
    }
    return parsed
}

func parseOptionalBool(_ policy: [String: Any], key: String) -> Bool {
    guard let raw = policy[key] else { return false }
    guard let parsed = isStrictBool(raw) else {
        reject("\(policyKey).\(key) must be a boolean.")
    }
    return parsed
}

func writeNormalizedPolicy(_ value: Any?) {
    guard let policy = value as? [String: Any] else {
        reject("\(policyKey) must be a dictionary.")
    }
    let unknownKeys = Set(policy.keys).subtracting(allowedPolicyKeys)
    if !unknownKeys.isEmpty {
        reject("\(policyKey) contains unsupported keys: \(unknownKeys.sorted().joined(separator: ", ")).")
    }
    guard let version = isStrictInteger(policy["Version"]), version == 1 else {
        reject("\(policyKey).Version must be integer 1.")
    }
    guard let minVMGen = isStrictInteger(policy["MinVMGeneration"]), minVMGen >= 1 else {
        reject("\(policyKey).MinVMGeneration must be an integer >= 1.")
    }
    guard let maxVMAgeDays = isStrictInteger(policy["MaxVMAgeDays"]), (1...365).contains(maxVMAgeDays) else {
        reject("\(policyKey).MaxVMAgeDays must be an integer between 1 and 365.")
    }

    let allowPull = normalizeRegistryList(policy["AllowedPullRegistries"], field: "AllowedPullRegistries", required: true, allowPublic: true)
    let allowPush = normalizeRegistryList(policy["AllowedPushRegistries"], field: "AllowedPushRegistries", required: false, allowPublic: false)
    let proxyHosts = normalizeHosts(policy["DaemonProxyHosts"], field: "DaemonProxyHosts")
    let workspaceSubpath = normalizeWorkspaceSubpath(policy["WorkspaceSubpath"])
    let deniedMounts = normalizeDeniedSubpaths(policy["DeniedMountSubpaths"])
    let deniedEnvs = normalizeDeniedEnvPatterns(policy["DeniedEnvPatterns"])

    let allowImageLoad = parseOptionalBool(policy, key: "AllowImageLoad")
    let allowLegacyBuild = parseOptionalBool(policy, key: "AllowLegacyBuild")
    let allowBuildSecrets = parseOptionalBool(policy, key: "AllowBuildSecrets")
    let vmCpus = parseOptionalInt(policy, key: "VMCpus", defaultValue: 4, range: 2...16)
    let vmMemoryGiB = parseOptionalInt(policy, key: "VMMemoryGiB", defaultValue: 8, range: 2...64)
    let vmDiskGiB = parseOptionalInt(policy, key: "VMDiskGiB", defaultValue: 60, range: 20...256)

    guard !proxyHosts.isEmpty else {
        reject("DaemonProxyHosts is required so BuildKit FROM pulls cannot bypass AllowedPullRegistries.")
    }
    for entry in allowPull {
        let host = String(entry.split(separator: "/", maxSplits: 1)[0])
        let effectiveHost = ["docker.io", "index.docker.io"].contains(host) ? "registry-1.docker.io" : host
        guard proxyHosts.contains(effectiveHost) else {
            reject("DaemonProxyHosts must include the registry host \(effectiveHost) for AllowedPullRegistries entry \(entry).")
        }
    }

    let output: [String: Any] = [
        "version": version,
        "allowedPullRegistries": allowPull,
        "allowedPushRegistries": allowPush,
        "daemonProxyHosts": proxyHosts,
        "workspaceSubpath": workspaceSubpath,
        "deniedMountSubpaths": deniedMounts,
        "deniedEnvPatterns": deniedEnvs,
        "minVMGeneration": minVMGen,
        "maxVMAgeDays": maxVMAgeDays,
        "vmCpus": vmCpus,
        "vmMemoryGiB": vmMemoryGiB,
        "vmDiskGiB": vmDiskGiB,
        "allowImageLoad": allowImageLoad,
        "allowLegacyBuild": allowLegacyBuild,
        "allowBuildSecrets": allowBuildSecrets,
    ]

    do {
        let json = try JSONSerialization.data(withJSONObject: output, options: [.sortedKeys, .withoutEscapingSlashes])
        FileHandle.standardOutput.write(json + Data([0x0A]))
    } catch {
        reject("Could not encode normalized policy JSON.")
    }
}

let args = Array(CommandLine.arguments.dropFirst())
switch args.count {
case 1 where args[0] == "--read":
    guard CFPreferencesAppValueIsForced(policyKey as CFString, domain as CFString),
          let policy = CFPreferencesCopyAppValue(policyKey as CFString, domain as CFString),
          CFPreferencesAppValueIsForced(policyKey as CFString, domain as CFString) else {
        reject("Forced policy is missing: \(domain) must force \(policyKey).")
    }
    writeNormalizedPolicy(policy)
case 2 where args[0] == "--validate-profile":
    writeNormalizedPolicy(samplePolicyDictionary(from: args[1]))
default:
    reject("Usage: aspis-policy-reader [--read | --validate-profile PROFILE.mobileconfig]")
}
