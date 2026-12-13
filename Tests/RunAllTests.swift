import dnssd
import Foundation
import Network

final class TestOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool {
        lock.withLock {
            if done { return false }
            done = true
            return true
        }
    }
}

final class TripOnNextAdmission: @unchecked Sendable {
    private let lock = NSLock()
    private weak var proxy: CircuitBreakerProxy?

    func arm(_ proxy: CircuitBreakerProxy) {
        lock.withLock { self.proxy = proxy }
    }

    func tunnelCountChanged(_ count: Int) {
        guard count == 1 else { return }
        let armedProxy = lock.withLock {
            let proxy = self.proxy
            self.proxy = nil
            return proxy
        }
        armedProxy?.setGateState(.tripped(reason: "Network changed"))
        armedProxy?.setGateState(.open(exitIP: "192.0.2.1", countryCode: "US"))
    }
}

final class MockUpstreamConnectServer: @unchecked Sendable {
    private let queue = DispatchQueue(label: "tests.mock-upstream")
    private let countLock = NSLock()
    private var listener: NWListener?
    private var acceptedConnections = 0

    var connectionCount: Int {
        countLock.withLock { acceptedConnections }
    }

    func start() async throws -> Int {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
        let l = try NWListener(using: params)
        return try await withCheckedThrowingContinuation { cont in
            let once = TestOnce()
            l.stateUpdateHandler = { [weak self] st in
                switch st {
                case .ready:
                    if once.claim() {
                        self?.listener = l
                        cont.resume(returning: Int(l.port!.rawValue))
                    }
                case .failed(let e):
                    if once.claim() { cont.resume(throwing: e) }
                default: break
                }
            }
            l.newConnectionHandler = { conn in
                self.countLock.withLock { self.acceptedConnections += 1 }
                conn.start(queue: self.queue)
                conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, _ in
                    guard let data, let text = String(data: data, encoding: .utf8), text.hasPrefix("CONNECT ") else {
                        conn.cancel()
                        return
                    }
                    conn.send(content: Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), completion: .contentProcessed { _ in
                        Self.echoLoop(conn)
                    })
                }
            }
            l.start(queue: queue)
        }
    }

    private static func echoLoop(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, err in
            if let data, !data.isEmpty {
                var resp = Data("echo:".utf8)
                resp.append(data)
                conn.send(content: resp, completion: .contentProcessed { sendErr in
                    if sendErr != nil || isComplete || err != nil {
                        conn.cancel()
                    } else {
                        echoLoop(conn)
                    }
                })
            } else {
                conn.cancel()
            }
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }
}

final class MockUpstreamSOCKS5Server: @unchecked Sendable {
    private let queue = DispatchQueue(label: "tests.mock-socks5")
    private var listener: NWListener?

    func start() async throws -> Int {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
        let l = try NWListener(using: params)
        return try await withCheckedThrowingContinuation { cont in
            let once = TestOnce()
            l.stateUpdateHandler = { [weak self] st in
                switch st {
                case .ready:
                    if once.claim() {
                        self?.listener = l
                        cont.resume(returning: Int(l.port!.rawValue))
                    }
                case .failed(let e):
                    if once.claim() { cont.resume(throwing: e) }
                default: break
                }
            }
            l.newConnectionHandler = { conn in
                conn.start(queue: self.queue)
                conn.receive(minimumIncompleteLength: 3, maximumLength: 256) { data, _, _, _ in
                    guard let data, data.count >= 3, data[0] == 0x05 else {
                        conn.cancel()
                        return
                    }
                    conn.send(content: Data([0x05, 0x00]), completion: .contentProcessed { _ in
                        conn.receive(minimumIncompleteLength: 7, maximumLength: 512) { req, _, _, _ in
                            guard let req, req.count >= 7, req[0] == 0x05, req[1] == 0x01 else {
                                conn.cancel()
                                return
                            }
                            let reply = Data([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xBB])
                            conn.send(content: reply, completion: .contentProcessed { _ in
                                Self.echoLoop(conn)
                            })
                        }
                    })
                }
            }
            l.start(queue: queue)
        }
    }

    private static func echoLoop(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, err in
            if let data, !data.isEmpty {
                var resp = Data("socks5-echo:".utf8)
                resp.append(data)
                conn.send(content: resp, completion: .contentProcessed { sendErr in
                    if sendErr != nil || isComplete || err != nil {
                        conn.cancel()
                    } else {
                        echoLoop(conn)
                    }
                })
            } else {
                conn.cancel()
            }
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }
}

func sendRawTCP(port: Int, payload: String, followUp: String? = nil) async throws -> (first: String, second: String?) {
    let conn = NWConnection(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: UInt16(port))!, using: .tcp)
    let q = DispatchQueue(label: "tests.client.\(UUID().uuidString)")

    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
        let once = TestOnce()
        conn.stateUpdateHandler = { st in
            switch st {
            case .ready:
                if once.claim() { cont.resume() }
            case .failed(let e):
                if once.claim() { cont.resume(throwing: e) }
            default: break
            }
        }
        conn.start(queue: q)
    }
    defer { conn.cancel() }

    func sendText(_ s: String) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: Data(s.utf8), completion: .contentProcessed { err in
                if let err { cont.resume(throwing: err) } else { cont.resume() }
            })
        }
    }

    func recvText() async throws -> String {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<String, Error>) in
            let once = TestOnce()
            q.asyncAfter(deadline: .now() + 3) {
                if once.claim() { cont.resume(throwing: URLError(.timedOut)) }
            }
            conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, err in
                guard once.claim() else { return }
                if let err { cont.resume(throwing: err) }
                else { cont.resume(returning: String(decoding: data ?? Data(), as: UTF8.self)) }
            }
        }
    }

    try await sendText(payload)
    let first = try await recvText()
    if let followUp {
        try await sendText(followUp)
        let second = try await recvText()
        return (first, second)
    }
    return (first, nil)
}

@main
struct RunAllTests {
    nonisolated(unsafe) static var passedCount = 0

    static func check(_ cond: Bool, _ msg: String) {
        if !cond {
            fputs("FAIL: \(msg)\n", stderr)
            exit(1)
        }
        passedCount += 1
    }

    static func main() async {
        let liveMode = CommandLine.arguments.contains("--live")
        let tmpRoot = FileManager.default.temporaryDirectory.appendingPathComponent("claude-envcheck-suite-\(UUID().uuidString)")
        try! FileManager.default.createDirectory(at: tmpRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        testPhase1RegionsAndIntelligence(tmpRoot: tmpRoot)
        await testPhase1ExitHistory(tmpRoot: tmpRoot)
        await testPhase2CircuitBreakerAndProtection(tmpRoot: tmpRoot)
        await testPhase3ClashSymbiosisAndLocale(tmpRoot: tmpRoot)
        testPhase4WorkbenchAndUpdateChecker(tmpRoot: tmpRoot)
        testPhase4LazyVergeScriptInstaller(tmpRoot: tmpRoot)
        await testV120Features(tmpRoot: tmpRoot)
        testUnconfirmedProbes()
        testIssueSummary()
        await testTripDuringAdmission()
        await testManagedClientRoutes(tmpRoot: tmpRoot)
        await testFreshBundleVersionAfterInPlaceUpdate(tmpRoot: tmpRoot)
        testClaudeCLIPathPriority(tmpRoot: tmpRoot)

        print("PASS: All \(passedCount) assertions succeeded.")

        if liveMode {
            await runLiveSmokeChecks(tmpRoot: tmpRoot)
        }
    }

    static func testIssueSummary() {
        let sample = Snapshot(
            capturedAt: Date(), online: true, probeRouteDescription: "private route",
            observedExitCountry: "US", observedExitTimeZone: "America/New_York",
            readings: [
                .claudeCLI: Reading("/Users/example/bin/claude", severity: .ok),
                .api: Reading("192.0.2.1", severity: .danger, detail: "private detail"),
                .dnsLeak: .unconfirmed("resolver"),
                .dns: Reading("192.0.2.2", severity: .ok),
                .claudeWeb: .pending,
                .proxy: Reading("local proxy", severity: .caution),
                .locale: Reading("en_US")
            ]
        )
        let expected = """
        claude-env-check v\(UpdateChecker.currentAppVersion) | macOS | online
        danger: api
        caution: proxy
        unconfirmed: dnsLeak
        pending: claudeWeb
        ok: claudeCLI, dns
        neutral: locale
        """
        check(sample.issueSummary() == expected, "Issue summary uses only check names and states")
        check(sample.markdownReport().contains("private detail"), "Detailed local report retains diagnostic context")
        let local = Snapshot(capturedAt: Date(), readings: [:])
        check(local.issueSummary().hasSuffix("| macOS | local"), "Empty local scans do not invent results")
    }

    // MARK: - Phase 1 Tests

    static func testPhase1RegionsAndIntelligence(tmpRoot: URL) {
        check(ClaudeRegions.supportedCodes.count == 185, "Anthropic whitelist must contain 185 codes")
        for okCode in ["US", "JP", "KR", "SG", "TW", "GB", "DE", "FR", "CA", "NL", "AU"] {
            check(ClaudeRegions.support(for: okCode) == .supported, "\(okCode) must be supported")
        }
        for badCode in ["CN", "HK", "MO", "RU", "IR", "KP", "BY"] {
            check(ClaudeRegions.support(for: badCode) == .unsupported, "\(badCode) must be unsupported")
        }
        check(ClaudeRegions.support(for: "??") == .unknown, "Invalid code must be unknown")

        // Unified ASN classifier + Google Fiber residential exception + RIR placeholder filter
        check(ExitClassifier.classify(asn: 16509, org: "Amazon.com") == .hosting, "AWS must be hosting")
        check(ExitClassifier.classify(asn: 36352, org: "ColoCrossing") == .hosting, "AS36352 must be hosting")
        check(ExitClassifier.classify(asn: 13335, org: "Cloudflare") == .hosting, "Cloudflare must be hosting")
        check(ExitClassifier.classify(asn: 16591, org: "Google Fiber Inc.") == .residential, "Google Fiber must be residential")
        check(ExitClassifier.classify(asn: 7922, org: "Comcast Cable") == .residential, "Comcast must be residential")
        check(ExitClassifier.classify(asn: nil, org: "Regional Carrier XYZ") == .unknown, "Unknown org must not guess")
        check(ExitClassifier.isRIRPlaceholder("Asia Pacific Network Information Centre"), "APNIC must be treated as RIR placeholder")

        // Fake-IP, Public IP, and Akamai TXT parsing
        check(ExitProbes.isFakeIP("198.18.0.1"), "198.18.0.1 is Fake-IP")
        check(ExitProbes.isFakeIP("198.19.255.254"), "198.19.255.254 is Fake-IP")
        check(!ExitProbes.isFakeIP("198.20.0.1"), "198.20.0.1 is not Fake-IP")
        check(!ExitProbes.isPublicIP("198.18.0.2"), "Fake-IP is not public")
        check(!ExitProbes.isPublicIP("100.64.0.1"), "CGNAT is not public")
        check(ExitProbes.isPublicIP("1.1.1.1"), "1.1.1.1 is public")
        check(ExitProbes.isPublicIP("2606:4700:4700::1111"), "Public IPv6")
        check(!ExitProbes.isPublicIP("fe80::1"), "Link-local IPv6 is not public")

        let aka = ExitProbes.parseAkamaiWhoami(["ip", "183.47.124.252", "ecs", "14.216.65.0/24/24", "ns", "183.47.124.252"])
        check(aka.ns == "183.47.124.252" && aka.ecsSubnet == "14.216.65.0/24/24", "Akamai whoami parse")

        // NO_PROXY & localhost port extraction
        check(ClaudeCodeAudit.isDangerousNoProxyToken("*"), "* bypasses proxy")
        check(ClaudeCodeAudit.isDangerousNoProxyToken(".anthropic.com"), ".anthropic.com bypasses proxy")
        check(ClaudeCodeAudit.isDangerousNoProxyToken("claude.ai"), "claude.ai bypasses proxy")
        check(!ClaudeCodeAudit.isDangerousNoProxyToken("127.0.0.1"), "127.0.0.1 is safe in NO_PROXY")
        check(ClaudeCodeAudit.extractLocalhostPort(from: "http://127.0.0.1:7897") == 7897, "localhost port parse")
        check(ClaudeCodeAudit.extractLocalhostPort(from: "http://proxy.corp.local:8080") == nil, "remote proxy not localhost")
        _ = tmpRoot
    }

    static func testPhase1ExitHistory(tmpRoot: URL) async {
        let store = ExitHistoryStore(stateDirectory: tmpRoot.appendingPathComponent("history"))
        let now = Date()
        let s1 = await store.record(ExitSample(capturedAt: now.addingTimeInterval(-3600), ip: "1.1.1.1", countryCode: "CN", asn: 4134, org: "ChinaNet", networkKind: .residential, probePath: "系统网络路径"))
        check(s1.sampleCount == 1 && s1.countryChanges == 0 && s1.guardedCountryChanges == 0, "Initial history count")

        // Single switch from direct system path (CN) -> guarded proxy (US) should be caution, not danger
        let s2 = await store.record(ExitSample(capturedAt: now.addingTimeInterval(-1800), ip: "2.2.2.2", countryCode: "US", asn: 7922, org: "Comcast", networkKind: .residential, probePath: "保护代理 127.0.0.1:17899"))
        check(s2.sampleCount == 2 && s2.uniqueIPCount == 2 && s2.ipChanges == 1 && s2.countryChanges == 1 && s2.guardedCountryChanges == 0, "Single direct->proxy switch has 0 guarded changes")
        let r2 = Diagnostics.buildExitDriftReading(summary: s2)
        check(r2.severity == .caution, "Single historical country switch should be caution, not danger")

        // Subsequent country jump while guarded (US -> JP) must escalate to danger
        let s3 = await store.record(ExitSample(capturedAt: now, ip: "3.3.3.3", countryCode: "JP", asn: 4713, org: "NTT", networkKind: .residential, probePath: "熔断守卫 127.0.0.1:17899"))
        check(s3.countryChanges == 2 && s3.guardedCountryChanges == 1, "Guarded cross-country drift must be counted")
        let r3 = Diagnostics.buildExitDriftReading(summary: s3)
        check(r3.severity == .danger, "Guarded country jump must be danger")

        // Timezone reading must honor Claude Code process-level TZ alignment
        let taipei = TimeZone(identifier: "Asia/Taipei")!
        let tzWithoutProcess = Diagnostics.buildTimeZoneReading(
            localTZ: taipei, offsetLabel: "+08:00", exitTZID: "America/New_York", processTZ: nil, capturedAt: now
        )
        check(tzWithoutProcess.severity == .caution, "Unaligned Taipei vs New York must be caution")

        let tzWithProcess = Diagnostics.buildTimeZoneReading(
            localTZ: taipei, offsetLabel: "+08:00", exitTZID: "America/New_York", processTZ: "America/New_York", capturedAt: now
        )
        check(tzWithProcess.severity == .ok, "Aligned process TZ=America/New_York must turn timezone reading ok")
        check(tzWithProcess.value.contains("进程已对齐 America/New_York"), "Timezone reading should display process alignment")
    }

    // MARK: - Phase 2 Tests

    static func testPhase2CircuitBreakerAndProtection(tmpRoot: URL) async {
        let auditLog = ConnectionAuditLog(stateDirectory: tmpRoot.appendingPathComponent("audit"))
        let upstream = MockUpstreamConnectServer()
        do {
            let upPort = try await upstream.start()
            defer { upstream.stop() }

            let proxy = CircuitBreakerProxy(onAudit: { entry in
                Task { _ = await auditLog.append(entry) }
            })
            let guardPort = try await proxy.start(
                preferredPort: 17918,
                upstreamPort: upPort,
                initialState: .open(exitIP: "1.2.3.4", countryCode: "US")
            )
            defer { proxy.stop() }

            // 1. Open gate CONNECT relay
            let okRes = try await sendRawTCP(
                port: guardPort,
                payload: "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
                followUp: "ping-v100"
            )
            check(okRes.first.hasPrefix("HTTP/1.1 200"), "Open CONNECT must return 200")
            check(okRes.second == "echo:ping-v100", "Bidirectional tunnel echo")

            // 2. Loopback SSRF block
            let ssrfRes = try await sendRawTCP(
                port: guardPort,
                payload: "CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n"
            )
            check(ssrfRes.first.hasPrefix("HTTP/1.1 403"), "Loopback target must be blocked with 403")

            // 3. Active in-flight tunnel severed immediately when breaker trips
            let liveConn = NWConnection(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: UInt16(guardPort))!, using: .tcp)
            let q = DispatchQueue(label: "tests.live-tunnel")
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let once = TestOnce()
                liveConn.stateUpdateHandler = { st in
                    if case .ready = st, once.claim() { cont.resume() }
                }
                liveConn.start(queue: q)
            }
            liveConn.send(content: Data("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n".utf8), completion: .contentProcessed { _ in })
            let estab: String = try await withCheckedThrowingContinuation { cont in
                liveConn.receive(minimumIncompleteLength: 1, maximumLength: 1024) { data, _, _, _ in
                    cont.resume(returning: String(decoding: data ?? Data(), as: UTF8.self))
                }
            }
            check(estab.hasPrefix("HTTP/1.1 200"), "Active tunnel established")

            proxy.setGateState(.tripped(reason: "漂移至不支持地区 HK"))
            let severed: Bool = await withCheckedContinuation { cont in
                let once = TestOnce()
                liveConn.receive(minimumIncompleteLength: 1, maximumLength: 1024) { data, _, isComplete, err in
                    if once.claim() { cont.resume(returning: isComplete || err != nil || (data?.isEmpty ?? true)) }
                }
                q.asyncAfter(deadline: .now() + 2.0) {
                    if once.claim() { cont.resume(returning: false) }
                }
            }
            liveConn.cancel()
            check(severed, "Active tunnel must sever immediately on circuit breaker trip")

            // 4. Tripped gate rejects new connections with 503 + header
            let trippedRes = try await sendRawTCP(
                port: guardPort,
                payload: "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"
            )
            check(trippedRes.first.hasPrefix("HTTP/1.1 503") && trippedRes.first.contains("X-Claude-EnvCheck-Breaker: tripped"), "Tripped gate must return 503")

            try? await Task.sleep(nanoseconds: 200_000_000)
            let snap = await auditLog.snapshot()
            check(snap.stats.allowed >= 2 && snap.stats.blocked >= 2, "Audit counters mismatch")
            let csv = await auditLog.exportCSV()
            check(csv.contains("api.anthropic.com") && csv.contains("blocked"), "Audit CSV export")
            check((await auditLog.exportJSON()) != nil, "Audit JSON export")
        } catch {
            check(false, "CircuitBreaker test threw: \(error)")
        }
    }

    // MARK: - Phase 3 Tests

    static func testPhase3ClashSymbiosisAndLocale(tmpRoot: URL) async {
        let yaml = """
        mixed-port: 7897
        external-controller-unix: /var/run/clash-verge-service/users/501/verge-mihomo.sock
        secret: "tok123"
        """
        let parsed = ProxyClientDiscovery.parseSimpleTopLevelYAML(yaml)
        check(parsed["mixed-port"] == "7897" && parsed["secret"] == "tok123", "YAML top-level parser")
        let hp = ProxyClientDiscovery.parseControllerHostPort("0.0.0.0:9097")
        check(hp?.0 == "127.0.0.1" && hp?.1 == 9097, "Controller host normalization")

        let chunked = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n4\r\npong\r\n0\r\n\r\n".utf8)
        let (code, body) = try! ClashControllerClient.parseHTTPResponse(chunked)
        check(code == 200 && String(decoding: body, as: UTF8.self) == "pingpong", "Chunked HTTP decoder")

        let groups: [String: ClashProxyGroupInfo] = [
            "AI": ClashProxyGroupInfo(name: "AI", type: "Selector", current: "Auto", candidates: ["Auto", "US-1"]),
            "Auto": ClashProxyGroupInfo(name: "Auto", type: "URLTest", current: "US-2", candidates: ["US-1", "US-2"]),
        ]
        let rules: [[String: Any]] = [["type": "DOMAIN-SUFFIX", "payload": "anthropic.com", "proxy": "AI"]]
        let resolved = ClashControllerClient.resolveClaudeRoute(mode: "rule", rules: rules, groups: groups)
        check(resolved?.hasDynamicGroupInChain == true && resolved?.leafNode == "US-2", "Dynamic group drift detection")

        for region in ClaudeRegions.supportedCodes {
            let p = ClaudeRegions.recommendedProcessLocale(countryCode: region, geoTimeZone: nil)
            check(!p.timeZone.isEmpty && !p.lang.isEmpty, "Process locale coverage for \(region)")
        }

        // ClashProtection v3 process-level TZ/LANG inject + atomic sync terminate restore
        let settingsURL = tmpRoot.appendingPathComponent(".claude/settings.json")
        let stateDir = tmpRoot.appendingPathComponent("prot-state")
        try! FileManager.default.createDirectory(at: settingsURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try! Data("{\"env\":{\"USER_CUSTOM\":\"stay\",\"TZ\":\"Asia/Taipei\"}}\n".utf8).write(to: settingsURL)

        let prot = ClashProtection(settings: settingsURL, stateDirectory: stateDir)
        try! await prot.start(
            port: 17899,
            mode: .guardProxy,
            upstreamPort: 7897,
            extraEnv: ["TZ": "America/Los_Angeles", "LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8"]
        )
        let restored = ClashProtection.restoreGuardModeOnTerminateSync(stateDirectory: stateDir)
        check(restored, "Guard mode sync termination restore must succeed")
        let afterJSON = (try! JSONSerialization.jsonObject(with: Data(contentsOf: settingsURL))) as! [String: Any]
        let afterEnv = afterJSON["env"] as! [String: String]
        check(afterEnv["TZ"] == "Asia/Taipei" && afterEnv["LANG"] == nil && afterEnv["HTTP_PROXY"] == nil && afterEnv["USER_CUSTOM"] == "stay", "Restore must revert TZ/LANG/Proxy and preserve user keys")

        let jsOverride = ClashOverrideGenerator.generateVergeJavaScript()
        check(jsOverride.contains("Claude-Pin") && jsOverride.contains("nameserver-policy"), "Verge JS override generator")
    }

    // MARK: - Phase 4 Tests

    static func testPhase4WorkbenchAndUpdateChecker(tmpRoot: URL) {
        // 1. Isolated Browser Launch Spec (anti-leak flags, remote DNS, process TZ/LANG, zero bookmark copy)
        let fakeBrowser = DiscoveredBrowser(
            id: "chrome",
            name: "Google Chrome",
            bundleID: "com.google.Chrome",
            appPath: "/Applications/Google Chrome.app",
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            version: "130.0"
        )
        let spec = IsolatedBrowserLauncher.buildLaunchSpec(
            browser: fakeBrowser,
            proxyPort: 17899,
            countryCode: "JP",
            geoTimeZone: "Asia/Tokyo",
            startURL: "https://claude.ai",
            stateDirectory: tmpRoot
        )
        check(spec.arguments.contains("--disable-quic"), "Must disable QUIC")
        check(spec.arguments.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"), "Must enforce native WebRTC policy")
        check(spec.arguments.contains("--proxy-server=http://127.0.0.1:17899"), "Must route via proxy port")
        check(!spec.arguments.contains { $0.hasPrefix("--host-resolver-rules=") }, "Must omit --host-resolver-rules to avoid Chrome unsupported-flag infobar")
        check(spec.arguments.contains("--lang=ja-JP"), "Must pass BCP-47 --lang")
        check(spec.environment["TZ"] == "Asia/Tokyo" && spec.environment["LANG"] == "ja_JP.UTF-8" && spec.environment["LANGUAGE"] == "ja-JP:ja", "Must inject process-level TZ/LANG/LANGUAGE")
        check(!FileManager.default.fileExists(atPath: URL(fileURLWithPath: spec.profileDirectory).appendingPathComponent("Default/Bookmarks").path), "Must NEVER silently copy user bookmarks")

        // 1b. Profile language preference merge preserves existing keys & sets intl.accept_languages
        let profDir = tmpRoot.appendingPathComponent("lang-prof-test", isDirectory: true)
        let defDir = profDir.appendingPathComponent("Default", isDirectory: true)
        try! FileManager.default.createDirectory(at: defDir, withIntermediateDirectories: true)
        try! Data("{\"profile\":{\"name\":\"KeepMe\"}}".utf8).write(to: defDir.appendingPathComponent("Preferences"))
        try! IsolatedBrowserLauncher.applyProfileLanguagePreferences(profileDirectory: profDir, bcp47Language: "en-US")
        let prefObj = (try! JSONSerialization.jsonObject(with: Data(contentsOf: defDir.appendingPathComponent("Preferences")))) as! [String: Any]
        let intlObj = prefObj["intl"] as? [String: Any]
        let profileObj = prefObj["profile"] as? [String: Any]
        check(intlObj?["accept_languages"] as? String == "en-US,en" && intlObj?["selected_languages"] as? String == "en-US,en", "Profile Preferences must set intl.accept_languages")
        check(profileObj?["name"] as? String == "KeepMe", "Profile Preferences merge must preserve existing user keys")

        // 1c. Claude Desktop aligned launch spec locks Chromium renderer + Electron Node to circuit breaker proxy
        let desktopSpec = ClaudeDesktopManager.buildLaunchSpec(
            proxyPort: 17899,
            countryCode: "US",
            geoTimeZone: "America/New_York",
            useIsolatedProfile: true,
            stateDirectory: tmpRoot
        )
        check(desktopSpec.arguments.contains("--proxy-server=http://127.0.0.1:17899"), "Desktop must pass --proxy-server to lock Chromium renderer")
        check(desktopSpec.arguments.contains("--disable-quic"), "Desktop must disable QUIC")
        check(desktopSpec.arguments.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"), "Desktop must block non-proxied WebRTC UDP")
        check(desktopSpec.arguments.contains("--lang=en-US"), "Desktop must pass --lang=en-US")
        check(desktopSpec.environment["TZ"] == "America/New_York" && desktopSpec.environment["LANGUAGE"] == "en-US:en", "Desktop must align TZ and LANGUAGE")
        check(desktopSpec.environment["HTTPS_PROXY"] == "http://127.0.0.1:17899" && desktopSpec.environment["NODE_USE_ENV_PROXY"] == "1", "Desktop must lock Node main process proxy")

        // 2. Anti-symlink path safety verification (reject symlink escape, allow normal path inside home)
        let fakeHome = tmpRoot.appendingPathComponent("fake-home", isDirectory: true)
        let safeDir = fakeHome.appendingPathComponent("Library/Caches/Claude", isDirectory: true)
        try! FileManager.default.createDirectory(at: safeDir, withIntermediateDirectories: true)
        try! Data("test".utf8).write(to: safeDir.appendingPathComponent("sample.bin"))
        var safePassed = false
        do {
            try PathSafety.verifyNoSymlinks(at: safeDir, within: fakeHome)
            safePassed = true
        } catch {}
        check(safePassed, "Normal directory inside home must pass PathSafety")

        let outsideTarget = tmpRoot.appendingPathComponent("outside-secret")
        try! Data("secret".utf8).write(to: outsideTarget)
        let symlinkPath = fakeHome.appendingPathComponent("Library/Caches/EvilLink")
        try! FileManager.default.createSymbolicLink(at: symlinkPath, withDestinationURL: outsideTarget)
        var symlinkBlocked = false
        do {
            try PathSafety.verifyNoSymlinks(at: symlinkPath, within: fakeHome)
        } catch {
            symlinkBlocked = true
        }
        check(symlinkBlocked, "Symlink inside cleanup target MUST be rejected by PathSafety!")

        // 3. SemVer & Passive GitHub Release Parser
        check(SemVer("1.2.0")! > SemVer("1.0.9")!, "SemVer minor comparison")
        check(SemVer("v2.0.0")! > SemVer("1.99.99")!, "SemVer major comparison")
        check(UpdateChecker.isValidRepoSlug("user-name/claude-env-check"), "Valid repo slug")
        check(!UpdateChecker.isValidRepoSlug("https://github.com/a/b"), "Reject URL as repo slug")

        let releaseJSON = Data("""
        {
          "tag_name": "v1.2.0",
          "draft": false,
          "prerelease": false,
          "html_url": "https://github.com/example/claude-env-check/releases/tag/v1.2.0",
          "body": "Release notes",
          "assets": [{"name": "Claude-Environment-Check-1.2.0-arm64.dmg"}]
        }
        """.utf8)
        let parsedRel = try! UpdateChecker.parseReleaseJSON(releaseJSON, repoSlug: "example/claude-env-check", currentVersion: "1.0.0")
        if case let .updateAvailable(ver, url, asset, _) = parsedRel.status {
            check(ver == SemVer("1.2.0")! && url.host == "github.com" && asset == "Claude-Environment-Check-1.2.0-arm64.dmg", "Update available parse")
        } else {
            check(false, "Expected updateAvailable status")
        }
        let upToDate = try! UpdateChecker.parseReleaseJSON(releaseJSON, repoSlug: "example/claude-env-check", currentVersion: "1.2.0")
        check(upToDate.status == .upToDate, "Equal version must report upToDate")
    }

    static func testPhase4LazyVergeScriptInstaller(tmpRoot: URL) {
        let fakeHome = tmpRoot.appendingPathComponent("verge-home", isDirectory: true)
        let vergeDir = fakeHome.appendingPathComponent("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev", isDirectory: true)
        let profilesDir = vergeDir.appendingPathComponent("profiles", isDirectory: true)
        let scriptURL = profilesDir.appendingPathComponent("Script.js")
        let backupURL = fakeHome.appendingPathComponent("state/clash-verge-script-backup.json")
        try! FileManager.default.createDirectory(at: profilesDir, withIntermediateDirectories: true)

        // 1. Default Clash Verge stub detection + 1-click install + exact byte-for-byte restore
        let stub = "// Define main function (script entry)\n\nfunction main(config, profileName) {\n  return config;\n}\n"
        try! Data(stub.utf8).write(to: scriptURL)
        check(ClashVergeScriptInstaller.isDefaultStubScript(stub), "Default stub must be recognized")
        check(ClashVergeScriptInstaller.inspectStatus(vergeDir: vergeDir, backupFile: backupURL) == .notInstalled(hasExistingCustomScript: false), "Initial status must be notInstalled(false)")

        let chained1 = try! ClashVergeScriptInstaller.install(preferredNodeName: "US-LA-01", vergeDir: vergeDir, backupFile: backupURL, home: fakeHome)
        check(!chained1, "Default stub should not need custom chaining")
        let written1 = try! String(contentsOf: scriptURL, encoding: .utf8)
        check(written1.contains(ClashVergeScriptInstaller.managedMarkerStart), "Managed start marker present")
        check(written1.contains("const PREFERRED_NODE = \"US-LA-01\";"), "Preferred node pinned automatically")
        check(written1.contains("\"geosite:cn\": cnDoh") && written1.contains("\"+.akahelp.net\": remoteDoh"), "DNS/ECS anti-leak policy present")
        check(ClashVergeScriptInstaller.inspectStatus(vergeDir: vergeDir, backupFile: backupURL) == .installed(chainedCustomScript: false, activeInKernel: false), "Status after install")

        try! ClashVergeScriptInstaller.restore(vergeDir: vergeDir, backupFile: backupURL, home: fakeHome)
        let restored1 = try! String(contentsOf: scriptURL, encoding: .utf8)
        check(restored1 == stub, "Exact byte-for-byte restore of default stub")
        check(!FileManager.default.fileExists(atPath: backupURL.path), "Backup removed after restore")

        // 2. Existing custom user Script.js -> safely chained & preserved across reinstall + restored verbatim
        let customScript = "function main(config, profileName) {\n  config.__customFlag = 42;\n  return config;\n}\n"
        try! Data(customScript.utf8).write(to: scriptURL)
        check(!ClashVergeScriptInstaller.isDefaultStubScript(customScript), "Custom script must not be treated as default stub")
        check(ClashVergeScriptInstaller.inspectStatus(vergeDir: vergeDir, backupFile: backupURL) == .notInstalled(hasExistingCustomScript: true), "Custom script status detected")

        let chained2 = try! ClashVergeScriptInstaller.install(preferredNodeName: "JP-Tokyo", vergeDir: vergeDir, backupFile: backupURL, home: fakeHome)
        check(chained2, "Custom user script MUST be chained")
        let written2 = try! String(contentsOf: scriptURL, encoding: .utf8)
        check(written2.contains("__claudeOriginalUserMain") && written2.contains("config.__customFlag = 42;"), "Custom logic preserved in chain")

        // Re-install update should still chain original custom script (not double-wrap managed script)
        let chained3 = try! ClashVergeScriptInstaller.install(preferredNodeName: "SG-01", vergeDir: vergeDir, backupFile: backupURL, home: fakeHome)
        check(chained3, "Re-install keeps custom chaining flag")
        let written3 = try! String(contentsOf: scriptURL, encoding: .utf8)
        check(written3.components(separatedBy: "__claudeOriginalUserMain").count == 3, "Must NOT double-wrap custom script on re-install")

        try! ClashVergeScriptInstaller.restore(vergeDir: vergeDir, backupFile: backupURL, home: fakeHome)
        let restored2 = try! String(contentsOf: scriptURL, encoding: .utf8)
        check(restored2 == customScript, "Exact restore of custom user Script.js")

        // 3. Anti-symlink safety on Script.js
        let outside = tmpRoot.appendingPathComponent("outside.js")
        try! Data("outside".utf8).write(to: outside)
        try! FileManager.default.removeItem(at: scriptURL)
        try! FileManager.default.createSymbolicLink(at: scriptURL, withDestinationURL: outside)
        var rejected = false
        do {
            _ = try ClashVergeScriptInstaller.install(vergeDir: vergeDir, backupFile: backupURL, home: fakeHome)
        } catch {
            rejected = true
        }
        check(rejected, "Symlink Script.js MUST be rejected")
    }

    // MARK: - v1.2.0 Tests (IP Reputation, SOCKS5 Upstream, Health Endpoint, Multi-Client Scripts, claude-safe, LoginItem)

    static func testUnconfirmedProbes() {
        let timeout = IPReputationProber.LookupResult.dnsResponse(
            DNSServiceErrorType(kDNSServiceErr_Timeout), addresses: []
        ).vote(using: IPReputationProber.classifySpamhausZen)
        let noRecord = IPReputationProber.LookupResult.dnsResponse(
            DNSServiceErrorType(kDNSServiceErr_NoSuchRecord), addresses: []
        ).vote(using: IPReputationProber.classifyDroneBL)
        check(timeout.outcome == .unavailable && timeout.detail == "查询超时", "DNSBL timeout remains unavailable")
        check(noRecord.outcome == .clean, "Confirmed negative DNSBL response remains a miss")

        let report = IPReputationProber.synthesize(ip: "192.0.2.1", votes: [timeout, noRecord])
        let reputation = Diagnostics.buildIPReputationReading(report: report, online: true)
        check(reputation.severity == .unconfirmed && report.detail.contains("1/2") && report.detail.contains("查询超时"),
              "Partial DNSBL coverage reports which source timed out")
        let noAnswers = IPReputationProber.synthesize(ip: "192.0.2.1", votes: [timeout])
        check(noAnswers.severity == .unconfirmed && noAnswers.blacklistChecked == 0,
              "DNSBL lookup with no completed sources remains unconfirmed")
        let hit = IPReputationProber.classifyTorExit(returnIPs: ["127.0.0.2"])
        check(IPReputationProber.synthesize(ip: "192.0.2.1", votes: [timeout, hit]).severity == .danger,
              "A confirmed hit retains its severity despite missing sources")

        let api = Diagnostics.networkError(URLError(.timedOut))
        let dualStack = DualStackReport(ipv4: "192.0.2.1", ipv6: nil, ipv6Geo: nil, ipv6Failure: "公网地址探测请求超时")
        let ipv6 = Diagnostics.buildIPv6Reading(dualStack: dualStack, geo: nil)
        check(api.value == "无法确认" && api.detail == "请求超时", "HTTP timeout is inconclusive")
        check(ipv6.value == "无法确认" && ipv6.detail?.contains("超时") == true, "IPv6 timeout is inconclusive")
        let snapshot = Snapshot(capturedAt: Date(), online: true, readings: [.api: api, .ipv6Leak: ipv6, .ipReputation: reputation])
        check(snapshot.verdict.level == .caution && snapshot.verdict.unconfirmedCount == 3 &&
              snapshot.verdict.okCount == 0 && snapshot.verdict.dangerCount == 0,
              "Unconfirmed readings must not render an all-clear verdict")
        check(snapshot.markdownReport().contains("无法确认 3 项"), "Markdown reflects incomplete coverage")
    }

    static func testTripDuringAdmission() async {
        let upstream = MockUpstreamConnectServer()
        do {
            let upstreamPort = try await upstream.start()
            defer { upstream.stop() }

            let trip = TripOnNextAdmission()
            let proxy = CircuitBreakerProxy(onAudit: { _ in }, onTunnelCountChange: trip.tunnelCountChanged)
            let port = try await proxy.start(preferredPort: 17917, upstreamPort: upstreamPort,
                                             initialState: .open(exitIP: nil, countryCode: "US"))
            defer { proxy.stop() }

            let requests = [
                "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n",
                "GET http://example.invalid/ HTTP/1.1\r\nHost: example.invalid\r\n\r\n",
            ]
            for request in requests {
                trip.arm(proxy)
                do {
                    let response = try await sendRawTCP(port: port, payload: request)
                    check(response.first.isEmpty, "Trip during admission closes the old connection before starting upstream")
                } catch NWError.posix(.ECONNRESET) {
                    check(true, "Trip during admission resets the old connection")
                }
            }
            let recovered = try await sendRawTCP(port: port, payload: requests[0], followUp: "recovered")
            check(recovered.first.hasPrefix("HTTP/1.1 200") && recovered.second == "echo:recovered",
                  "New connection works after the guard reopens")
            check(upstream.connectionCount == 1, "Only the new connection reached the upstream after the trip")
        } catch {
            check(false, "Admission regression test failed: \(error)")
        }
    }

    static func testManagedClientRoutes(tmpRoot: URL) async {
        let upstream = MockUpstreamConnectServer()
        do {
            let upstreamPort = try await upstream.start()
            defer { upstream.stop() }
            let proxy = CircuitBreakerProxy(onAudit: { _ in })
            let gate = BreakerGateState.open(exitIP: nil, countryCode: "US")
            let primary = try await proxy.start(preferredPort: 17917, upstreamPort: upstreamPort,
                                                initialState: gate, clientEndpoints: true)
            defer { proxy.stop() }
            guard let code = proxy.clientPort(.code), let desktop = proxy.clientPort(.desktop),
                  let browser = proxy.clientPort(.browser) else {
                check(false, "Each managed client needs its own listening port")
                return
            }
            check(Set([primary, code, desktop, browser]).count == 4, "Client ingress is separate from the diagnostic port")
            let health = "GET /__claude_guard_health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            let request = "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"
            let unrelated = "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n"
            _ = try await sendRawTCP(port: code, payload: health)
            _ = try await sendRawTCP(port: primary, payload: request, followUp: "diagnosis")
            _ = try await sendRawTCP(port: code, payload: unrelated, followUp: "unrelated")
            check(proxy.observedClients.isEmpty, "Health requests, diagnostic probes and unrelated traffic cannot verify a client")

            for (client, port) in [(GuardClient.code, code), (.desktop, desktop), (.browser, browser)] {
                _ = try await sendRawTCP(port: port, payload: request, followUp: "managed")
                for _ in 0..<40 where !proxy.observedClients.contains(client) {
                    try await Task.sleep(for: .milliseconds(10))
                }
                check(proxy.observedClients.contains(client), "\(client) verified only after forwarding a Claude response")
                if client == .code {
                    check(proxy.observedClients == [.code], "One dedicated endpoint cannot verify other clients")
                }
            }
            proxy.setGateState(.tripped(reason: "Test trip"))
            check(proxy.observedClients.isEmpty, "A trip invalidates previous client verification")
            for port in [code, desktop, browser] {
                let blocked = try await sendRawTCP(port: port, payload: request)
                check(blocked.first.hasPrefix("HTTP/1.1 503"), "All client listeners share the breaker")
            }
            proxy.setGateState(gate)
            check(proxy.observedClients.isEmpty, "Reopening the guard does not reuse old verification")

            let settings = tmpRoot.appendingPathComponent("route-test-claude/settings.json")
            let state = tmpRoot.appendingPathComponent("route-test-state")
            let protection = ClashProtection(settings: settings, stateDirectory: state)
            try await protection.start(port: code, mode: .guardProxy, upstreamPort: upstreamPort, primaryGuardPort: primary)
            check(try await protection.savedPrimaryGuardPort() == primary, "Recovery saves the generic listener separately")
            check(try await protection.status() == .active(port: code, mode: .guardProxy, upstreamPort: upstreamPort, appliedEnv: [:]),
                  "Claude Code settings point to the dedicated listener")
            _ = try await protection.stop()
        } catch {
            check(false, "Managed client route test failed: \(error)")
        }
    }

    static func testV120Features(tmpRoot: URL) async {
        // 1. Multi-source IP reputation voting (zero false positive on Spamhaus query-refused & PBL!)
        check(IPReputationProber.reverseIPv4("48.45.153.58") == "58.153.45.48", "Reverse IPv4 octets")
        check(IPReputationProber.reverseIPv4("2606:4700::1") == nil, "Reject IPv6 in IPv4 reverser")

        let refused = IPReputationProber.classifySpamhausZen(returnIPs: ["127.255.255.254"])
        check(refused.outcome == .unavailable, "Spamhaus public-resolver refusal 127.255.255.254 MUST be unavailable, never a hit")

        let pbl = IPReputationProber.classifySpamhausZen(returnIPs: ["127.0.0.10"])
        check(pbl.outcome == .clean && pbl.category == .residentialPBL, "Spamhaus PBL 127.0.0.10 MUST be treated as clean residential")

        let sbl = IPReputationProber.classifySpamhausZen(returnIPs: ["127.0.0.2"])
        check(sbl.outcome == .flagged, "Spamhaus SBL 127.0.0.2 must be flagged")

        let partialReport = IPReputationProber.synthesize(ip: "192.0.2.1", votes: [
            refused,
            IPReputationProber.classifyDroneBL(returnIPs: []),
        ])
        check(partialReport.headline.contains("无法确认") && partialReport.blacklistChecked == 1,
              "Incomplete reputation coverage must not be reported as clean")

        let singleHitReport = IPReputationProber.synthesize(ip: "1.2.3.4", votes: [
            IPReputationProber.classifySpamhausZen(returnIPs: []),
            IPReputationProber.classifySpamhausDrop(returnIPs: []),
            IPReputationProber.classifyTorExit(returnIPs: []),
            IPReputationProber.classifyDroneBL(returnIPs: []),
            IPReputationProber.classifyUCEProtect(returnIPs: ["127.0.0.2"]),
        ])
        check(singleHitReport.severity == .caution && singleHitReport.blacklistHits == 1, "Single non-Spamhaus hit must be caution (multi-source consensus)")

        let torReport = IPReputationProber.synthesize(ip: "1.2.3.4", votes: [
            IPReputationProber.classifySpamhausZen(returnIPs: []),
            IPReputationProber.classifyTorExit(returnIPs: ["127.0.0.2"]),
        ])
        check(torReport.severity == .danger && torReport.isTorExit, "Tor exit node must be danger")

        let cleanReport = IPReputationProber.synthesize(ip: "48.45.153.58", votes: [
            IPReputationProber.classifySpamhausZen(returnIPs: []),
            IPReputationProber.classifySpamhausDrop(returnIPs: []),
            IPReputationProber.classifyTorExit(returnIPs: []),
            IPReputationProber.classifyDroneBL(returnIPs: []),
            IPReputationProber.classifyUCEProtect(returnIPs: []),
        ])
        check(cleanReport.severity == .ok && cleanReport.blacklistHits == 0 && cleanReport.blacklistChecked == 5, "Clean IP must be ok")

        // 2. Pure Swift SOCKS5 upstream + /__claude_guard_health endpoint
        let pkt = CircuitBreakerProxy.buildSOCKS5ConnectPacket(host: "api.anthropic.com", port: 443)
        check(pkt != nil && pkt![0] == 0x05 && pkt![1] == 0x01 && pkt![3] == 0x03, "RFC 1928 domain CONNECT packet")

        let socksServer = MockUpstreamSOCKS5Server()
        do {
            let socksPort = try await socksServer.start()
            defer { socksServer.stop() }
            let breaker = CircuitBreakerProxy(onAudit: { _ in })
            let guardPort = try await breaker.start(
                preferredPort: 17919,
                upstreamPort: socksPort,
                upstreamProtocol: .socks5,
                initialState: .open(exitIP: "48.45.153.58", countryCode: "US")
            )
            defer { breaker.stop() }

            let healthOpen = try await sendRawTCP(
                port: guardPort,
                payload: "GET /__claude_guard_health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            check(healthOpen.first.hasPrefix("HTTP/1.1 200") && healthOpen.first.contains("\"state\":\"open\"") && healthOpen.first.contains("\"upstreamProtocol\":\"socks5\""), "Health endpoint reports open SOCKS5 guard")

            let tunnel = try await sendRawTCP(
                port: guardPort,
                payload: "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
                followUp: "hello-socks5"
            )
            check(tunnel.first.hasPrefix("HTTP/1.1 200"), "CONNECT via SOCKS5 upstream returns 200")
            check(tunnel.second == "socks5-echo:hello-socks5", "Bidirectional relay through SOCKS5 upstream succeeds")

            breaker.setGateState(.tripped(reason: "Node switched"))
            let healthTripped = try await sendRawTCP(
                port: guardPort,
                payload: "GET /__claude_guard_health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            check(healthTripped.first.hasPrefix("HTTP/1.1 503") && healthTripped.first.contains("\"state\":\"tripped\""), "Health endpoint reports 503 when tripped")
        } catch {
            check(false, "SOCKS5 breaker integration failed: \(error)")
        }

        // 3. Multi-client override script installer (Mihomo Party + FlClash)
        let mcHome = tmpRoot.appendingPathComponent("mc-home", isDirectory: true)
        let mcState = tmpRoot.appendingPathComponent("mc-state", isDirectory: true)
        try! FileManager.default.createDirectory(at: ProxyScriptTarget.mihomoParty.configDirURL(home: mcHome), withIntermediateDirectories: true)
        try! FileManager.default.createDirectory(at: ProxyScriptTarget.flClash.configDirURL(home: mcHome), withIntermediateDirectories: true)
        let targets = ClashVergeScriptInstaller.discoverInstalledTargets(home: mcHome)
        check(targets.contains(.mihomoParty) && targets.contains(.flClash), "Discover Mihomo Party & FlClash")
        _ = try! ClashVergeScriptInstaller.install(target: .mihomoParty, preferredNodeName: "US-01", home: mcHome, stateDirectory: mcState)
        check(ClashVergeScriptInstaller.inspectStatus(target: .mihomoParty, home: mcHome, stateDirectory: mcState) == .installed(chainedCustomScript: false, activeInKernel: false), "Mihomo Party script installed")
        try! ClashVergeScriptInstaller.restore(target: .mihomoParty, home: mcHome, stateDirectory: mcState)
        check(!FileManager.default.fileExists(atPath: ProxyScriptTarget.mihomoParty.scriptURL(home: mcHome).path), "Mihomo Party standalone override removed cleanly on restore")

        // 4. Terminal anti-leak wrapper (claude-safe) install / foreign check / uninstall
        let shHome = tmpRoot.appendingPathComponent("sh-home", isDirectory: true)
        try! FileManager.default.createDirectory(at: shHome, withIntermediateDirectories: true)
        check(TerminalShellGuard.inspectStatus(home: shHome) == .notInstalled, "Initially claude-safe not installed")
        let installedURL = try! TerminalShellGuard.install(home: shHome)
        let installedText = try! String(contentsOf: installedURL, encoding: .utf8)
        check(installedText.contains(TerminalShellGuard.managedMarker) && installedText.contains("__claude_guard_health"), "claude-safe contains marker and health check")
        check(FileManager.default.isExecutableFile(atPath: installedURL.path), "claude-safe must be executable")
        if case .installed = TerminalShellGuard.inspectStatus(home: shHome) {
            check(true, "claude-safe status installed")
        } else {
            check(false, "Expected installed status for claude-safe")
        }
        try! TerminalShellGuard.uninstall(home: shHome)
        check(TerminalShellGuard.inspectStatus(home: shHome) == .notInstalled, "claude-safe cleanly uninstalled")

        // 5. LoginItemManager safe behavior outside .app bundle
        if case .unavailable = LoginItemManager.currentState() {
            check(true, "LoginItemManager safely reports unavailable outside .app bundle")
        } else {
            check(false, "Expected unavailable login item state in CLI test runner")
        }
    }

    @MainActor
    static func testFreshBundleVersionAfterInPlaceUpdate(tmpRoot: URL) async {
        let fm = FileManager.default
        let updateRoot = tmpRoot.appendingPathComponent("desktop-update-test", isDirectory: true)
        let appURL = updateRoot.appendingPathComponent("Claude.app", isDirectory: true)
        let fakeHome = updateRoot.appendingPathComponent("home", isDirectory: true)
        try! fm.createDirectory(at: fakeHome, withIntermediateDirectories: true)

        func createFakeApp(at url: URL, version: String, executableName: String) {
            let contents = url.appendingPathComponent("Contents", isDirectory: true)
            let macos = contents.appendingPathComponent("MacOS", isDirectory: true)
            try! fm.createDirectory(at: macos, withIntermediateDirectories: true)
            let plist = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>
                <key>CFBundleIdentifier</key><string>com.anthropic.claudefordesktop</string>
                <key>CFBundleShortVersionString</key><string>\(version)</string>
                <key>CFBundleVersion</key><string>\(version)</string>
                <key>CFBundleExecutable</key><string>\(executableName)</string>
            </dict></plist>
            """
            try! Data(plist.utf8).write(to: contents.appendingPathComponent("Info.plist"))
            let execURL = macos.appendingPathComponent(executableName)
            try! Data("#!/bin/sh\nexit 0\n".utf8).write(to: execURL)
            try! fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: execURL.path)
        }

        // 1. Prime Foundation's Bundle(url:) cache AND perform initial scan on v18.35363.2
        createFakeApp(at: appURL, version: "18.35363.2", executableName: "Claude")
        _ = Bundle(url: appURL)?.object(forInfoDictionaryKey: "CFBundleShortVersionString")
        let beforeInv = await ClaudeDesktopManager.inspect(home: fakeHome, appURLOverride: appURL)
        let beforeAudit = ClaudeCodeAudit.inspectDesktop(appURLOverride: appURL)
        check(beforeInv.installed && beforeInv.version == "18.35363.2", "Initial Desktop inventory must read 18.35363.2")
        check(beforeAudit.found && beforeAudit.version == "18.35363.2", "Initial Desktop audit must read 18.35363.2")

        // 2. Simulate Squirrel/ShipIt replacing Claude.app at the exact same URL while the app stays running
        let stagingURL = updateRoot.appendingPathComponent("Staging.app", isDirectory: true)
        let backupURL = updateRoot.appendingPathComponent("Backup.app", isDirectory: true)
        createFakeApp(at: stagingURL, version: "19.9903.1", executableName: "Claude")
        try! fm.moveItem(at: appURL, to: backupURL)
        try! fm.moveItem(at: stagingURL, to: appURL)

        let afterInv = await ClaudeDesktopManager.inspect(home: fakeHome, appURLOverride: appURL)
        let afterAudit = ClaudeCodeAudit.inspectDesktop(appURLOverride: appURL)
        check(afterInv.version == "19.9903.1", "Desktop inventory must read updated version 19.9903.1 without stale Bundle cache (got \(afterInv.version ?? "nil"))")
        check(afterAudit.version == "19.9903.1", "Desktop audit must read updated version 19.9903.1 without stale Bundle cache (got \(afterAudit.version ?? "nil"))")

        // 3. Bundle selection prefers ~/Applications over Trash / arbitrary copies and ignores mismatched bundle IDs
        let userAppsApp = fakeHome.appendingPathComponent("Applications/Claude.app", isDirectory: true)
        let trashApp = fakeHome.appendingPathComponent(".Trash/Claude.app", isDirectory: true)
        let otherCopy = updateRoot.appendingPathComponent("Downloads/Claude.app", isDirectory: true)
        createFakeApp(at: userAppsApp, version: "19.9903.1", executableName: "Claude")
        createFakeApp(at: trashApp, version: "99.0.0", executableName: "Claude")
        createFakeApp(at: otherCopy, version: "6.28899.6", executableName: "Claude")
        let selected = AppBundleMetadata.selectPreferredBundle(
            bundleIdentifier: ClaudeDesktopManager.bundleIdentifier,
            candidateURLs: [trashApp, otherCopy, userAppsApp],
            home: fakeHome
        )
        check(selected?.appURL.standardizedFileURL == userAppsApp.standardizedFileURL && selected?.version == "19.9903.1",
              "Bundle selection must prefer ~/Applications over Trash and loose copies")
        let trashOnly = AppBundleMetadata.selectPreferredBundle(
            bundleIdentifier: ClaudeDesktopManager.bundleIdentifier,
            candidateURLs: [trashApp],
            home: fakeHome
        )
        check(trashOnly == nil, "Bundle selection must ignore apps inside .Trash")
    }

    static func testClaudeCLIPathPriority(tmpRoot: URL) {
        let fm = FileManager.default
        let root = tmpRoot.appendingPathComponent("cli-priority-test", isDirectory: true)
        let fakeHome = root.appendingPathComponent("home", isDirectory: true)
        let fakeBrew = root.appendingPathComponent("homebrew/bin/claude")
        let fakeLocal = fakeHome.appendingPathComponent(".local/bin/claude")
        let fakeCustomBin = root.appendingPathComponent("custom/bin")
        let fakeCustom = fakeCustomBin.appendingPathComponent("claude")
        let fakeNvmOld = fakeHome.appendingPathComponent(".nvm/versions/node/v9.9.0/bin/claude")
        let fakeNvmNew = fakeHome.appendingPathComponent(".nvm/versions/node/v24.19.0/bin/claude")

        func writeStubCLI(at url: URL, version: String) {
            try! fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try! Data("#!/bin/sh\necho '\(version) (Claude Code)'\n".utf8).write(to: url)
            try! fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
        }

        writeStubCLI(at: fakeBrew, version: "2.1.100")
        writeStubCLI(at: fakeLocal, version: "2.1.345")
        writeStubCLI(at: fakeCustom, version: "2.1.999")
        writeStubCLI(at: fakeNvmOld, version: "2.1.111")
        writeStubCLI(at: fakeNvmNew, version: "2.1.222")

        // 1. Minimal GUI PATH: user-local ~/.local/bin/claude must beat older system/Homebrew copy
        let guiResult = ClaudeCodeAudit.locateClaudeCLI(
            home: fakeHome,
            env: ["PATH": "/usr/bin:/bin"],
            systemFallbackPaths: [fakeBrew.path]
        )
        check(guiResult.path == fakeLocal.standardizedFileURL.path && guiResult.version == "2.1.345 (Claude Code)",
              "User-local ~/.local/bin/claude must beat system fallback (got \(guiResult.path ?? "nil") / \(guiResult.version ?? "nil"))")

        // 2. Explicit PATH order takes top priority
        let pathResult = ClaudeCodeAudit.locateClaudeCLI(
            home: fakeHome,
            env: ["PATH": "\(fakeCustomBin.path):/usr/bin:/bin"],
            systemFallbackPaths: [fakeBrew.path]
        )
        check(pathResult.path == fakeCustom.standardizedFileURL.path && pathResult.version == "2.1.999 (Claude Code)",
              "Explicit PATH entry must win over fallback paths (got \(pathResult.path ?? "nil"))")

        // 3. When only NVM versions exist, numeric SemVer selects v24.19.0 over v9.9.0
        try! fm.removeItem(at: fakeLocal)
        let nvmResult = ClaudeCodeAudit.locateClaudeCLI(
            home: fakeHome,
            env: ["PATH": "/usr/bin:/bin"],
            systemFallbackPaths: [fakeBrew.path]
        )
        check(nvmResult.path == fakeNvmNew.standardizedFileURL.path && nvmResult.version == "2.1.222 (Claude Code)",
              "NVM discovery must pick v24.19.0 over v9.9.0 numerically (got \(nvmResult.path ?? "nil"))")

        // 4. Directories named "claude" must not be mistaken for executables
        let dirTrap = root.appendingPathComponent("trap/claude", isDirectory: true)
        try! fm.createDirectory(at: dirTrap, withIntermediateDirectories: true)
        let dirResult = ClaudeCodeAudit.locateClaudeCLI(
            home: root.appendingPathComponent("empty-home", isDirectory: true),
            env: ["PATH": dirTrap.deletingLastPathComponent().path],
            systemFallbackPaths: [fakeBrew.path]
        )
        check(dirResult.path == fakeBrew.standardizedFileURL.path,
              "Directory named claude must be skipped in favor of real executable")
    }

    // MARK: - Optional Live Smoke Checks (--live)

    @MainActor
    static func runLiveSmokeChecks(tmpRoot: URL) async {
        print("--- Running live macOS smoke checks ---")
        let browsers = IsolatedBrowserLauncher.discoverBrowsers()
        print("Installed Chromium browsers: \(browsers.map { "\($0.name) (\($0.version ?? "?"))" }.joined(separator: ", "))")
        let desktop = await ClaudeDesktopManager.inspect()
        print("Claude Desktop: installed=\(desktop.installed) version=\(desktop.version ?? "n/a") running=\(desktop.running) items=\(desktop.existingItems.count) bytes=\(desktop.totalBytes)")
        let clients = await ProxyClientDiscovery.scanRunningClients()
        print("Running proxy clients: \(clients.map { "\($0.clientName) :\($0.port) [\($0.protocols.label)]" }.joined(separator: ", "))")
        let snap = await Diagnostics.capture(online: true, route: .system, historyStore: ExitHistoryStore(stateDirectory: tmpRoot.appendingPathComponent("live-hist")))
        print("Live verdict: \(snap.verdict.headline)")
    }
}
