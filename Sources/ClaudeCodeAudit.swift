import AppKit
import Darwin
import Foundation

struct ClaudeCodeAuditReport: Sendable {
    struct ShellOverride: Equatable, Sendable {
        let file: String
        let line: Int
        let key: String
    }

    let cliPath: String?
    let cliVersion: String?
    let configDirectory: String
    let settingsExists: Bool
    let settingsParseError: Bool
    let configuredProxies: [String: String]
    let deadLocalPorts: [Int]
    let proxyMismatch: Bool
    let dangerousNoProxy: [String]
    let customBaseURLPresent: Bool
    let processTZ: String?
    let processLang: String?
    let localSettingsOverrides: [String]
    let shellOverrides: [ShellOverride]
    let processEnvOverrides: [String]
    let desktopVersion: String?
    let desktopFound: Bool
    let desktopRunning: Bool
}

enum ClaudeCodeAudit {
    private static let proxyKeys = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"]
    private static let auditedEnvKeys = Set(proxyKeys + ["NO_PROXY", "no_proxy", "ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR"])

    @MainActor
    static func inspect() async -> ClaudeCodeAuditReport {
        let desktop = inspectDesktop()
        return await Task.detached(priority: .userInitiated) {
            let home = FileManager.default.homeDirectoryForCurrentUser
            let env = ProcessInfo.processInfo.environment
            let customDir = env["CLAUDE_CONFIG_DIR"].flatMap { $0.hasPrefix("/") ? $0 : nil }
            let configDir = customDir ?? home.appendingPathComponent(".claude").path

            let (cliPath, cliVersion) = locateClaudeCLI(home: home, env: env)
            let settingsAudit = inspectSettingsJSON(at: URL(fileURLWithPath: configDir).appendingPathComponent("settings.json"))
            let localOverrides = inspectLocalSettingsOverrides(
                at: URL(fileURLWithPath: configDir).appendingPathComponent("settings.local.json")
            )
            let shellOverrides = scanShellRCFiles(home: home)
            let procOverrides = auditedEnvKeys.filter { key in
                guard let val = env[key]?.trimmingCharacters(in: .whitespacesAndNewlines) else { return false }
                return !val.isEmpty
            }.sorted()

            return ClaudeCodeAuditReport(
                cliPath: cliPath,
                cliVersion: cliVersion,
                configDirectory: configDir,
                settingsExists: settingsAudit.exists,
                settingsParseError: settingsAudit.parseError,
                configuredProxies: settingsAudit.proxies,
                deadLocalPorts: settingsAudit.deadLocalPorts,
                proxyMismatch: settingsAudit.proxyMismatch,
                dangerousNoProxy: settingsAudit.dangerousNoProxy,
                customBaseURLPresent: settingsAudit.customBaseURLPresent,
                processTZ: settingsAudit.processTZ,
                processLang: settingsAudit.processLang,
                localSettingsOverrides: localOverrides,
                shellOverrides: shellOverrides,
                processEnvOverrides: procOverrides,
                desktopVersion: desktop.version,
                desktopFound: desktop.found,
                desktopRunning: desktop.running
            )
        }.value
    }

    @MainActor
    static func inspectDesktop(
        home: URL = FileManager.default.homeDirectoryForCurrentUser,
        appURLOverride: URL? = nil
    ) -> (found: Bool, version: String?, running: Bool) {
        let bundleID = ClaudeDesktopManager.bundleIdentifier
        let running = !NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).isEmpty
        guard let info = ClaudeDesktopManager.locateInstalledApp(home: home, appURLOverride: appURLOverride) else {
            return (false, nil, running)
        }
        return (true, info.version, running)
    }

    static func locateClaudeCLI(
        home: URL,
        env: [String: String],
        systemFallbackPaths: [String] = ["/opt/homebrew/bin/claude", "/usr/local/bin/claude"]
    ) -> (path: String?, version: String?) {
        var candidates: [String] = []
        var seen: Set<String> = []
        func addCandidate(_ rawPath: String) {
            let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }
            let standardized = URL(fileURLWithPath: trimmed).standardizedFileURL.path
            if seen.insert(standardized).inserted {
                candidates.append(standardized)
            }
        }

        // 1. Respect explicit PATH order first.
        if let pathEnv = env["PATH"] {
            for dir in pathEnv.split(separator: ":") {
                let dirStr = String(dir).trimmingCharacters(in: .whitespacesAndNewlines)
                guard !dirStr.isEmpty else { continue }
                addCandidate(URL(fileURLWithPath: dirStr).appendingPathComponent("claude").path)
            }
        }

        // 2. User-local installs ahead of system/Homebrew paths (GUI .app doesn't inherit shell RC PATH).
        let userLocalRelative = [
            ".local/bin/claude",
            ".claude/local/claude",
            ".npm-global/bin/claude",
            ".volta/bin/claude",
            ".bun/bin/claude",
            "Library/pnpm/claude",
        ]
        for rel in userLocalRelative {
            addCandidate(home.appendingPathComponent(rel).path)
        }
        let nvmRoot = home.appendingPathComponent(".nvm/versions/node", isDirectory: true)
        if let entries = try? FileManager.default.contentsOfDirectory(atPath: nvmRoot.path) {
            let sorted = entries.sorted { compareNumericVersion($0, $1) == .orderedDescending }
            for verDir in sorted {
                addCandidate(nvmRoot.appendingPathComponent(verDir).appendingPathComponent("bin/claude").path)
            }
        }

        // 3. System / Homebrew fallbacks last so newer user-local installs aren't shadowed.
        for sysPath in systemFallbackPaths {
            addCandidate(sysPath)
        }

        let fm = FileManager.default
        guard let executable = candidates.first(where: { path in
            var isDir: ObjCBool = false
            return fm.fileExists(atPath: path, isDirectory: &isDir)
                && !isDir.boolValue
                && fm.isExecutableFile(atPath: path)
        }) else {
            return (nil, nil)
        }
        let version = readCLIVersion(executable, env: env)
        return (executable, version)
    }

    private static func compareNumericVersion(_ lhs: String, _ rhs: String) -> ComparisonResult {
        func parts(_ raw: String) -> [Int] {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            let noPrefix = (trimmed.hasPrefix("v") || trimmed.hasPrefix("V")) ? String(trimmed.dropFirst()) : trimmed
            let core = noPrefix.split(separator: "-", maxSplits: 1).first.map(String.init) ?? noPrefix
            return core.split(separator: ".").compactMap { Int($0) }
        }
        let a = parts(lhs)
        let b = parts(rhs)
        let count = max(a.count, b.count)
        for idx in 0..<count {
            let va = idx < a.count ? a[idx] : 0
            let vb = idx < b.count ? b[idx] : 0
            if va != vb {
                return va < vb ? .orderedAscending : .orderedDescending
            }
        }
        return lhs.compare(rhs)
    }

    private static func readCLIVersion(_ path: String, env: [String: String]) -> String? {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = ["--version"]
        var childEnv = env
        let execDir = URL(fileURLWithPath: path).deletingLastPathComponent().path
        var pathParts: [String] = []
        for entry in [execDir] + (env["PATH"]?.split(separator: ":").map(String.init) ?? []) + ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] {
            if !entry.isEmpty && !pathParts.contains(entry) {
                pathParts.append(entry)
            }
        }
        childEnv["PATH"] = pathParts.joined(separator: ":")
        process.environment = childEnv
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
        } catch {
            return nil
        }

        let deadline = Date().addingTimeInterval(2.5)
        while process.isRunning && Date() < deadline {
            usleep(20_000)
        }
        if process.isRunning {
            process.terminate()
            return nil
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard process.terminationStatus == 0,
              let text = String(data: data, encoding: .utf8)?
                .split(whereSeparator: \.isNewline).first
                .map({ $0.trimmingCharacters(in: .whitespacesAndNewlines) }),
              !text.isEmpty else {
            return nil
        }
        return text
    }

    private struct SettingsAudit {
        var exists = false
        var parseError = false
        var proxies: [String: String] = [:]
        var deadLocalPorts: [Int] = []
        var proxyMismatch = false
        var dangerousNoProxy: [String] = []
        var customBaseURLPresent = false
        var processTZ: String?
        var processLang: String?
    }

    private static func inspectSettingsJSON(at url: URL) -> SettingsAudit {
        var result = SettingsAudit()
        guard FileManager.default.fileExists(atPath: url.path) else { return result }
        result.exists = true
        guard let data = try? Data(contentsOf: url),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            result.parseError = true
            return result
        }
        guard let env = root["env"] as? [String: Any] else { return result }

        for key in proxyKeys {
            if let value = env[key] as? String {
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    result.proxies[key] = trimmed
                }
            }
        }

        if let tz = env["TZ"] as? String, !tz.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            result.processTZ = tz.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let lang = (env["LANG"] as? String) ?? (env["LC_ALL"] as? String),
           !lang.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            result.processLang = lang.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        if let base = env["ANTHROPIC_BASE_URL"] as? String,
           !base.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            result.customBaseURLPresent = true
        }

        // Check consistency across configured HTTP/HTTPS proxy keys
        let uniqueValues = Set(result.proxies.values)
        if uniqueValues.count > 1 {
            result.proxyMismatch = true
        }

        // Check whether localhost proxy ports are actually listening
        var checkedPorts: Set<Int> = []
        var deadPorts: [Int] = []
        for value in uniqueValues {
            if let port = extractLocalhostPort(from: value), checkedPorts.insert(port).inserted {
                if !isLocalPortReachable(port: port) {
                    deadPorts.append(port)
                }
            }
        }
        result.deadLocalPorts = deadPorts.sorted()

        // Check NO_PROXY / no_proxy for dangerous Claude bypasses
        var riskyBypass: [String] = []
        for key in ["NO_PROXY", "no_proxy"] {
            guard let raw = env[key] as? String else { continue }
            for entry in raw.split(separator: ",") {
                let token = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if isDangerousNoProxyToken(token), !riskyBypass.contains(token) {
                    riskyBypass.append(token)
                }
            }
        }
        result.dangerousNoProxy = riskyBypass
        return result
    }

    private static func inspectLocalSettingsOverrides(at url: URL) -> [String] {
        guard let data = try? Data(contentsOf: url),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let env = root["env"] as? [String: Any] else {
            return []
        }
        return env.keys.filter { key in
            auditedEnvKeys.contains(key) &&
            (env[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
        }.sorted()
    }

    private static func scanShellRCFiles(home: URL) -> [ClaudeCodeAuditReport.ShellOverride] {
        let rcFiles = [".zshrc", ".zprofile", ".bashrc", ".bash_profile"]
        var findings: [ClaudeCodeAuditReport.ShellOverride] = []
        for name in rcFiles {
            let url = home.appendingPathComponent(name)
            guard let text = try? String(contentsOf: url, encoding: .utf8) else { continue }
            let lines = text.components(separatedBy: .newlines)
            for (idx, rawLine) in lines.enumerated() {
                let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
                if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
                let body = trimmed.hasPrefix("export ")
                    ? String(trimmed.dropFirst(7)).trimmingCharacters(in: .whitespaces)
                    : trimmed
                guard let eq = body.firstIndex(of: "=") else { continue }
                let key = String(body[..<eq]).trimmingCharacters(in: .whitespaces)
                if auditedEnvKeys.contains(key) {
                    findings.append(.init(file: "~\(name.hasPrefix("/") ? name : "/\(name)")", line: idx + 1, key: key))
                }
            }
        }
        return findings
    }

    static func isDangerousNoProxyToken(_ token: String) -> Bool {
        let clean = token.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if clean == "*" { return true }
        let stripped = clean.hasPrefix(".") ? String(clean.dropFirst()) : clean
        return stripped == "anthropic.com"
            || stripped.hasSuffix(".anthropic.com")
            || stripped == "claude.ai"
            || stripped.hasSuffix(".claude.ai")
            || stripped == "claude.com"
            || stripped.hasSuffix(".claude.com")
    }

    static func extractLocalhostPort(from proxyString: String) -> Int? {
        let candidate = proxyString.contains("://") ? proxyString : "http://\(proxyString)"
        guard let url = URL(string: candidate),
              let host = url.host?.lowercased(),
              ["127.0.0.1", "localhost", "::1"].contains(host),
              let port = url.port, (1...65535).contains(port) else {
            return nil
        }
        return port
    }

    private static func isLocalPortReachable(port: Int) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { _ = close(fd) }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        _ = inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if res == 0 { return true }
        guard errno == EINPROGRESS else { return false }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard poll(&pfd, 1, 300) > 0 else { return false }

        var soError: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &len) == 0 else { return false }
        return soError == 0
    }
}
