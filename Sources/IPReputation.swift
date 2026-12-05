import dnssd
import Foundation

struct ReputationVote: Codable, Equatable, Identifiable, Sendable {
    enum Category: String, Codable, Sendable {
        case blacklist
        case tor
        case residentialPBL
        case hostingOrProxy
    }

    enum Outcome: String, Codable, Sendable {
        case clean
        case flagged
        case unavailable
    }

    let id: String
    let source: String
    let category: Category
    let outcome: Outcome
    let detail: String?
}

struct IPReputationReport: Codable, Equatable, Sendable {
    let ip: String
    let votes: [ReputationVote]
    let blacklistChecked: Int
    let blacklistHits: Int
    let isTorExit: Bool
    let isSpamhausSevere: Bool
    let hostingSignals: Int
    let severity: ReadingSeverity
    let headline: String
    let detail: String
}

enum IPReputationProber {
    /// Reverses an IPv4 dotted-quad into DNSBL lookup format (`1.2.3.4` -> `4.3.2.1`). Returns `nil` for non-IPv4.
    static func reverseIPv4(_ ip: String) -> String? {
        let parts = ip.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var nums: [Int] = []
        for p in parts {
            guard let n = Int(p), (0...255).contains(n), String(n) == String(p) else { return nil }
            nums.append(n)
        }
        return nums.reversed().map(String.init).joined(separator: ".")
    }

    /// Classifies Spamhaus ZEN DNSBL return codes accurately:
    /// - `127.255.255.252/.254/.255` = public resolver query refused -> `.unavailable` (never a false positive!)
    /// - `127.0.0.10/.11` = Policy Block List (residential dynamic IP) -> `.clean` (good for Claude!)
    /// - `127.0.0.2/.3/.4/.9` = SBL / CSS / XBL / DROP real abuse listing -> `.flagged`
    static func classifySpamhausZen(returnIPs: [String]) -> ReputationVote {
        if returnIPs.isEmpty {
            return ReputationVote(id: "spamhaus-zen", source: "Spamhaus ZEN", category: .blacklist, outcome: .clean, detail: "未命中")
        }
        let refusedCodes = Set(["127.255.255.252", "127.255.255.254", "127.255.255.255"])
        if returnIPs.allSatisfy({ refusedCodes.contains($0) }) {
            return ReputationVote(id: "spamhaus-zen", source: "Spamhaus ZEN", category: .blacklist, outcome: .unavailable, detail: "公共 DNS 限流跳过")
        }
        let validCodes = returnIPs.filter { !refusedCodes.contains($0) }
        var severeLabels: [String] = []
        var hasPBL = false
        for code in validCodes {
            switch code {
            case "127.0.0.2": severeLabels.append("SBL")
            case "127.0.0.3": severeLabels.append("CSS")
            case "127.0.0.4": severeLabels.append("XBL")
            case "127.0.0.9": severeLabels.append("DROP")
            case "127.0.0.10", "127.0.0.11": hasPBL = true
            default:
                if code.hasPrefix("127.0.0.") {
                    severeLabels.append(code)
                }
            }
        }
        if !severeLabels.isEmpty {
            return ReputationVote(
                id: "spamhaus-zen",
                source: "Spamhaus ZEN",
                category: .blacklist,
                outcome: .flagged,
                detail: "命中 \(severeLabels.joined(separator: "/")) 滥用库"
            )
        }
        if hasPBL {
            return ReputationVote(
                id: "spamhaus-zen",
                source: "Spamhaus ZEN",
                category: .residentialPBL,
                outcome: .clean,
                detail: "PBL 动态家宽段（非黑名单）"
            )
        }
        return ReputationVote(id: "spamhaus-zen", source: "Spamhaus ZEN", category: .blacklist, outcome: .clean, detail: "未命中")
    }

    static func classifySpamhausDrop(returnIPs: [String]) -> ReputationVote {
        if returnIPs.isEmpty {
            return ReputationVote(id: "spamhaus-drop", source: "Spamhaus DROP", category: .blacklist, outcome: .clean, detail: "未命中")
        }
        let refusedCodes = Set(["127.255.255.252", "127.255.255.254", "127.255.255.255"])
        if returnIPs.allSatisfy({ refusedCodes.contains($0) }) {
            return ReputationVote(id: "spamhaus-drop", source: "Spamhaus DROP", category: .blacklist, outcome: .unavailable, detail: "公共 DNS 限流跳过")
        }
        let hits = returnIPs.filter { $0.hasPrefix("127.0.0.") }
        if !hits.isEmpty {
            return ReputationVote(id: "spamhaus-drop", source: "Spamhaus DROP", category: .blacklist, outcome: .flagged, detail: "命中 DROP 高危网段")
        }
        return ReputationVote(id: "spamhaus-drop", source: "Spamhaus DROP", category: .blacklist, outcome: .clean, detail: "未命中")
    }

    static func classifyTorExit(returnIPs: [String]) -> ReputationVote {
        if returnIPs.contains("127.0.0.2") {
            return ReputationVote(id: "tor-exit", source: "Tor 出口库", category: .tor, outcome: .flagged, detail: "确认为 Tor 匿名出口")
        }
        return ReputationVote(id: "tor-exit", source: "Tor 出口库", category: .tor, outcome: .clean, detail: "未命中")
    }

    static func classifyDroneBL(returnIPs: [String]) -> ReputationVote {
        let hits = returnIPs.filter { $0.hasPrefix("127.0.0.") }
        if !hits.isEmpty {
            return ReputationVote(id: "dronebl", source: "DroneBL", category: .blacklist, outcome: .flagged, detail: "命中开放代理/僵尸主机库 (\(hits.joined(separator: ",")))")
        }
        return ReputationVote(id: "dronebl", source: "DroneBL", category: .blacklist, outcome: .clean, detail: "未命中")
    }

    static func classifyUCEProtect(returnIPs: [String]) -> ReputationVote {
        if returnIPs.contains("127.0.0.2") {
            return ReputationVote(id: "uceprotect-l1", source: "UCEPROTECT L1", category: .blacklist, outcome: .flagged, detail: "命中单 IP 滥用记录")
        }
        return ReputationVote(id: "uceprotect-l1", source: "UCEPROTECT L1", category: .blacklist, outcome: .clean, detail: "未命中")
    }

    /// Scientific multi-source consensus voting — avoids single-source false alarms (like IPQS over-flagging).
    static func synthesize(ip: String, votes: [ReputationVote]) -> IPReputationReport {
        let blacklistVotes = votes.filter { $0.category == .blacklist || $0.category == .residentialPBL || $0.category == .tor }
        let unavailable = blacklistVotes.filter { $0.outcome == .unavailable }
        let checked = blacklistVotes.filter { $0.outcome != .unavailable }
        let flaggedBL = checked.filter { $0.outcome == .flagged }
        let isTor = votes.contains { $0.category == .tor && $0.outcome == .flagged }
        let isSpamhausSevere = votes.contains {
            ($0.id == "spamhaus-zen" || $0.id == "spamhaus-drop") && $0.outcome == .flagged
        }
        let hostingVotes = votes.filter { $0.category == .hostingOrProxy && $0.outcome == .flagged }

        let severity: ReadingSeverity
        let headline: String
        let detail: String

        let flaggedNames = flaggedBL.map { "\($0.source)\($0.detail.map { "(\($0))" } ?? "")" }
        let checkedCount = checked.count
        let allSpamhausRateLimited = !unavailable.isEmpty && unavailable.allSatisfy {
            ($0.id == "spamhaus-zen" || $0.id == "spamhaus-drop") && ($0.detail?.contains("公共 DNS 限流") == true)
        }
        let quorumCleanWithSpamhausSkip = checkedCount >= 3 && allSpamhausRateLimited

        if isTor {
            severity = .danger
            headline = "高危 · 命中 Tor 匿名出口（\(flaggedBL.count)/\(checkedCount)）"
            detail = "命中来源：\(flaggedNames.joined(separator: "、"))。Anthropic / Cloudflare 对 Tor 出口极易直接封禁，请立即更换节点。"
        } else if isSpamhausSevere || flaggedBL.count >= 2 {
            severity = .danger
            headline = "高危 · 多源/权威黑名单命中（\(flaggedBL.count)/\(checkedCount)）"
            detail = "命中来源：\(flaggedNames.joined(separator: "、"))。建议更换更干净的独享/低滥用节点。"
        } else if flaggedBL.count == 1 {
            severity = .caution
            headline = "单源轻微命中（1/\(checkedCount)）"
            detail = "命中来源：\(flaggedNames.joined(separator: "、"))。"
        } else if checkedCount == 0 || (!unavailable.isEmpty && !quorumCleanWithSpamhausSkip) {
            severity = .unconfirmed
            headline = "无法确认 · 黑名单探测未完成"
            detail = "已完成的来源未发现命中。"
        } else if !hostingVotes.isEmpty {
            severity = .ok
            headline = quorumCleanWithSpamhausSkip
                ? "黑名单通过（0/\(checkedCount) 命中）· 云/机房段"
                : "权威黑名单全绿（0/\(checkedCount) 命中）· 云/机房段"
            let hostNote = hostingVotes.compactMap(\.detail).joined(separator: "；")
            detail = "已检 \(checkedCount) 个权威库全部干净（\(checked.map(\.source).joined(separator: " / "))）；\(hostNote.isEmpty ? "ASN 特征偏向云/托管段" : hostNote)。"
        } else {
            severity = .ok
            headline = quorumCleanWithSpamhausSkip
                ? "纯净 · 实测 0/\(checkedCount) 命中（Spamhaus 公共 DNS 限流跳过）"
                : "纯净 · 权威黑名单全绿（0/\(checkedCount) 命中）"
            let pblNote = votes.first(where: { $0.category == .residentialPBL })?.detail.map { " · \($0)" } ?? ""
            detail = "已检 \(checkedCount) 个权威黑名单与 Tor 库均未命中（\(checked.map(\.source).joined(separator: " / "))）\(pblNote)。"
        }

        let coverage = "已完成 \(checkedCount)/\(blacklistVotes.count) 个来源"
        let failures = unavailable.map { "\($0.source)：\($0.detail ?? "查询失败")" }.joined(separator: "；")
        let coverageDetail = failures.isEmpty ? coverage : "\(coverage)。\(failures)"

        return IPReputationReport(
            ip: ip,
            votes: votes,
            blacklistChecked: checkedCount,
            blacklistHits: flaggedBL.count,
            isTorExit: isTor,
            isSpamhausSevere: isSpamhausSevere,
            hostingSignals: hostingVotes.count,
            severity: severity,
            headline: headline,
            detail: "\(coverageDetail)。\(checkedCount == 0 ? "" : detail)"
        )
    }

    enum LookupResult: Sendable {
        case answered([String])
        case unavailable(String)

        static func dnsResponse(_ code: DNSServiceErrorType, addresses: [String]) -> Self {
            switch Int(code) {
            case kDNSServiceErr_NoError:
                return .answered(addresses)
            case kDNSServiceErr_NoSuchName, kDNSServiceErr_NoSuchRecord:
                return .answered([])
            case kDNSServiceErr_Timeout:
                return .unavailable("查询超时")
            default:
                return .unavailable("DNS 查询失败（\(code)）")
            }
        }

        func vote(using classify: ([String]) -> ReputationVote) -> ReputationVote {
            switch self {
            case let .answered(addresses):
                return classify(addresses)
            case let .unavailable(reason):
                let source = classify([])
                return ReputationVote(id: source.id, source: source.source, category: source.category,
                                      outcome: .unavailable, detail: reason)
            }
        }
    }

    static func probe(ip: String, geo: MultiSourceGeoReport?) async -> IPReputationReport? {
        guard let rev = reverseIPv4(ip) else { return nil }

        async let zenIPs = queryARecords(domain: "\(rev).zen.spamhaus.org", timeout: 2.5)
        async let dropIPs = queryARecords(domain: "\(rev).drop.spamhaus.org", timeout: 2.5)
        async let torIPs = queryARecords(domain: "\(rev).dnsel.torproject.org", timeout: 2.5)
        async let droneIPs = queryARecords(domain: "\(rev).dnsbl.dronebl.org", timeout: 2.5)
        async let uceIPs = queryARecords(domain: "\(rev).dnsbl-1.uceprotect.net", timeout: 2.5)

        var votes: [ReputationVote] = [
            (await zenIPs).vote(using: classifySpamhausZen),
            (await dropIPs).vote(using: classifySpamhausDrop),
            (await torIPs).vote(using: classifyTorExit),
            (await droneIPs).vote(using: classifyDroneBL),
            (await uceIPs).vote(using: classifyUCEProtect),
        ]

        if let geo, geo.networkKind == .hosting {
            let meta = [geo.networkASN.map { "AS\($0)" }, geo.networkOrg].compactMap { $0 }.joined(separator: " ")
            votes.append(ReputationVote(
                id: "asn-hosting",
                source: "ASN 机房段特征",
                category: .hostingOrProxy,
                outcome: .flagged,
                detail: meta.isEmpty ? "识别为云/机房段" : "\(meta) 偏向云/机房段"
            ))
        }

        return synthesize(ip: ip, votes: votes)
    }

    // MARK: - Native dnssd A-record DNSBL Lookup

    // Setup, DNS callbacks, and the timeout all run on the same serial queue.
    private final class AQueryContext: @unchecked Sendable {
        var results: [String] = []
        var serviceRef: DNSServiceRef?
        var timer: DispatchSourceTimer?
        var continuation: CheckedContinuation<LookupResult, Never>?
        var selfRetention: Unmanaged<AQueryContext>?

        func finish(code: DNSServiceErrorType) {
            guard let continuation else { return }
            self.continuation = nil
            timer?.cancel()
            timer = nil
            if let serviceRef {
                self.serviceRef = nil
                DNSServiceRefDeallocate(serviceRef)
            }
            let retention = selfRetention
            selfRetention = nil
            continuation.resume(returning: .dnsResponse(code, addresses: results))
            retention?.release()
        }
    }

    private static let aQueryCallback: DNSServiceQueryRecordReply = {
        _, flags, _, errorCode, _, rrtype, _, rdlen, rdata, _, ctxPtr in
        guard let ctxPtr else { return }
        let ctx = Unmanaged<AQueryContext>.fromOpaque(ctxPtr).takeUnretainedValue()
        guard errorCode == kDNSServiceErr_NoError else {
            ctx.finish(code: errorCode)
            return
        }
        // ReturnIntermediates also reports CNAMEs. Keep waiting for the A record or a final negative answer.
        guard rrtype == UInt16(kDNSServiceType_A), rdlen == 4, let rdata,
              (flags & DNSServiceFlags(kDNSServiceFlagsAdd)) != 0 else { return }
        let bytes = rdata.assumingMemoryBound(to: UInt8.self)
        let ip = "\(bytes[0]).\(bytes[1]).\(bytes[2]).\(bytes[3])"
        if !ctx.results.contains(ip) {
            ctx.results.append(ip)
        }
        if (flags & DNSServiceFlags(kDNSServiceFlagsMoreComing)) == 0 {
            ctx.finish(code: errorCode)
        }
    }

    private static func queryARecords(domain: String, timeout: TimeInterval) async -> LookupResult {
        await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "local.claude-env-check.dnsbl.\(UUID().uuidString)")
            queue.async {
                let ctx = AQueryContext()
                ctx.continuation = continuation
                let retained = Unmanaged.passRetained(ctx)
                ctx.selfRetention = retained

                var sdRef: DNSServiceRef?
                let err = DNSServiceQueryRecord(
                    &sdRef,
                    DNSServiceFlags(kDNSServiceFlagsReturnIntermediates),
                    0,
                    domain,
                    UInt16(kDNSServiceType_A),
                    UInt16(kDNSServiceClass_IN),
                    Self.aQueryCallback,
                    retained.toOpaque()
                )
                guard err == kDNSServiceErr_NoError, let sdRef else {
                    ctx.finish(code: err == kDNSServiceErr_NoError ? DNSServiceErrorType(kDNSServiceErr_Unknown) : err)
                    return
                }
                ctx.serviceRef = sdRef
                let dispatchError = DNSServiceSetDispatchQueue(sdRef, queue)
                guard dispatchError == kDNSServiceErr_NoError else {
                    ctx.finish(code: dispatchError)
                    return
                }
                let timer = DispatchSource.makeTimerSource(queue: queue)
                timer.schedule(deadline: .now() + timeout)
                timer.setEventHandler { ctx.finish(code: DNSServiceErrorType(kDNSServiceErr_Timeout)) }
                ctx.timer = timer
                timer.resume()
            }
        }
    }
}
