import CoreFoundation
import Foundation

let domain = "org.example.colima.registry-policy"
let key = "AllowedRegistryHosts"

func reject(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

let arguments = Array(CommandLine.arguments.dropFirst())
let hosts: [String]
switch arguments.count {
case 0:
    guard CFPreferencesAppValueIsForced(key as CFString, domain as CFString) else {
        reject("Managed registry policy is missing: \(domain) must force \(key).")
    }
    guard let values = CFPreferencesCopyAppValue(key as CFString, domain as CFString) as? [String] else {
        reject("Managed \(key) must be an array of strings.")
    }
    hosts = values
case 2 where arguments[0] == "--validate-sample":
    do {
        let data = try Data(contentsOf: URL(fileURLWithPath: arguments[1]))
        let profile = try PropertyListSerialization.propertyList(from: data, format: nil)
        guard let settings = profile as? [String: Any],
              settings["PayloadScope"] as? String == "System",
              let payloads = settings["PayloadContent"] as? [[String: Any]],
              let preferences = payloads.first(where: { $0["PayloadType"] as? String == "com.apple.ManagedClient.preferences" }),
              let domains = preferences["PayloadContent"] as? [String: Any],
              let policy = domains[domain] as? [String: Any],
              let forced = policy["Forced"] as? [[String: Any]], forced.count == 1,
              let forcedSettings = forced[0]["mcx_preference_settings"] as? [String: Any],
              let values = forcedSettings[key] as? [String] else {
            reject("The sample needs a device-scoped managed preferences payload that forces \(key).")
        }
        hosts = values
    } catch {
        reject("Could not read the sample profile: \(error.localizedDescription)")
    }
default:
    reject("Usage: swift managed-registry.swift [--validate-sample file.mobileconfig]")
}

let hostname = #"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\z"#
guard !hosts.isEmpty, hosts.allSatisfy({ $0.utf8.count <= 253 && $0.range(of: hostname, options: .regularExpression) != nil }) else {
    reject("\(key) must contain lowercase DNS hostnames without wildcards, ports, IP addresses, or URLs.")
}
for host in Set(hosts).sorted() {
    print(host)
}
