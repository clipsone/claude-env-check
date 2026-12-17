package diagnostics

import (
	"context"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clipsone/claude-env-check/windows/internal/proxy"
	"github.com/clipsone/claude-env-check/windows/internal/workbench"
)

func TestProbeTimeoutIsUnconfirmedInVerdict(t *testing.T) {
	timeout := &url.Error{Op: "Get", Err: context.DeadlineExceeded}
	api := buildAPIReading(true, 0, 0, timeout)
	if api.Value != "无法确认" || api.Detail != "请求超时" || api.Severity != "unconfirmed" {
		t.Fatalf("API timeout should be unconfirmed: %+v", api)
	}
	if !probeTimedOut(&net.DNSError{IsTimeout: true}) || probeTimedOut(&net.DNSError{IsNotFound: true}) {
		t.Fatal("DNS timeout and a negative answer must remain distinct")
	}
	verdict := buildVerdict(true, "测试路径", []Reading{api, buildAPIReading(true, 401, 1, nil)})
	if verdict.Level != "caution" || verdict.UnconfirmedCount != 1 || verdict.DangerCount != 0 ||
		verdict.OKCount != 1 || !strings.Contains(verdict.Summary, "无法确认 1 项") {
		t.Fatalf("incomplete result must not render an all-clear verdict: %+v", verdict)
	}
}

func TestGuardSettingsRecoveryKeepsBackupWhenSettingsAreUnreadable(t *testing.T) {
	home, stateDir := t.TempDir(), t.TempDir()
	if err := ApplyGuardSettings(home, stateDir, 17911, 7897, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ClaudeSettingsPath(home), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreGuardSettings(home, stateDir); err == nil {
		t.Fatal("restoring a damaged settings file should report the error")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "claude-settings-backup.json")); err != nil {
		t.Fatalf("failed restoration discarded the original backup: %v", err)
	}
}

func TestTimeZoneAlignmentWithEmbeddedTZData(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("embedded tzdata failed to load Asia/Shanghai: %v", err)
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, shanghai)

	// Singapore (UTC+8) matches Shanghai (UTC+8) -> ok, zero false positive
	sg := buildTimeZoneReading(now, true, "Asia/Singapore", "")
	if sg.Severity != "ok" {
		t.Fatalf("UTC+8 Singapore should match UTC+8 cleanly, got %+v", sg)
	}

	// US East differs by 12h -> caution unless process TZ is aligned
	ny := buildTimeZoneReading(now, true, "America/New_York", "")
	if ny.Severity != "caution" || !strings.Contains(ny.Detail, "12 小时") {
		t.Fatalf("expected 12h diff caution for America/New_York, got %+v", ny)
	}

	// Process-level TZ aligned -> ok
	nyAligned := buildTimeZoneReading(now, true, "America/New_York", "America/New_York")
	if nyAligned.Severity != "ok" {
		t.Fatalf("process-aligned TZ should be ok, got %+v", nyAligned)
	}
}

func TestIPv6AndDNSAndExitQualityReadings(t *testing.T) {
	// No IPv6 on IPv4-only proxy -> ok (no leak)
	noV6 := buildIPv6Reading(true, DualStackReport{}, MultiSourceGeo{PrimaryCountry: "US"})
	if noV6.Severity != "ok" {
		t.Fatalf("no public IPv6 should be ok, got %+v", noV6)
	}
	// Unsupported IPv6 leak -> danger
	leakV6 := buildIPv6Reading(true, DualStackReport{
		IPv6:    "240e:1234::1",
		IPv6Geo: &GeoSource{CountryCode: "CN"},
	}, MultiSourceGeo{PrimaryCountry: "US"})
	if leakV6.Severity != "danger" {
		t.Fatalf("CN IPv6 leak must be danger, got %+v", leakV6)
	}

	// DNS leak: CN resolver without explicit proxy -> danger; with explicit proxy (no TUN) -> neutral (no false yellow alarm)
	cnDNS := DNSProbeReport{
		RecursiveResolverIP: "223.5.5.5",
		ProbeSource:         "whoami.ds.akahelp.net",
		ResolverGeo:         &GeoSource{CountryCode: "CN", Org: "Alibaba"},
	}
	if r := buildDNSReading(true, cnDNS, MultiSourceGeo{PrimaryCountry: "US"}, false); r.Severity != "danger" {
		t.Fatalf("CN recursive DNS without proxy must be danger, got %+v", r)
	}
	if r := buildDNSReading(true, cnDNS, MultiSourceGeo{PrimaryCountry: "US"}, true); r.Severity != "neutral" {
		t.Fatalf("CN recursive DNS on proxy-only mode should be neutral info, got %+v", r)
	}

	// Claude Web: Cloudflare 403 challenge when egress is supported and API is ok -> neutral; when API failed -> caution
	webCF := buildWebReading(true, 403, 90, true, true, true, nil)
	if webCF.Severity != "neutral" {
		t.Fatalf("Cloudflare 403 challenge on healthy US exit should be neutral, got %+v", webCF)
	}
	webBad := buildWebReading(true, 403, 90, true, false, false, nil)
	if webBad.Severity != "caution" {
		t.Fatalf("403 on unsupported/broken exit must stay caution, got %+v", webBad)
	}

	// IPv6 timeout on working IPv4 proxy -> neutral (no dual-stack leak); when IPv4 also missing -> unconfirmed
	v6OnV4Proxy := buildIPv6Reading(true, DualStackReport{IPv6Timeout: true}, MultiSourceGeo{PrimaryIP: "1.2.3.4", PrimaryCountry: "US"})
	if v6OnV4Proxy.Severity != "neutral" {
		t.Fatalf("IPv6 timeout on healthy IPv4 proxy should be neutral, got %+v", v6OnV4Proxy)
	}
	v6NoV4 := buildIPv6Reading(true, DualStackReport{IPv6Timeout: true}, MultiSourceGeo{})
	if v6NoV4.Severity != "unconfirmed" {
		t.Fatalf("IPv6 timeout without confirmed IPv4 must stay unconfirmed, got %+v", v6NoV4)
	}

	// Verdict must surface unconfirmed items explicitly in Actions
	verdictUnconf := buildVerdict(true, "测试路径", []Reading{
		{ID: "api", Title: "Claude API", Severity: "unconfirmed", Value: "无法确认", Detail: "请求超时"},
	})
	if len(verdictUnconf.Actions) != 1 || verdictUnconf.Actions[0].ID != "api" || verdictUnconf.Actions[0].Severity != "unconfirmed" {
		t.Fatalf("unconfirmed item must be listed in verdict actions, got %+v", verdictUnconf.Actions)
	}

	// Hosting ASN quality -> caution
	hq := buildExitQualityReading(true, MultiSourceGeo{PrimaryIP: "1.2.3.4", ASN: 16509, Org: "Amazon AWS", NetworkKind: "hosting"})
	if hq.Severity != "caution" {
		t.Fatalf("hosting exit quality should be caution, got %+v", hq)
	}
}

func TestClaudeAuditDetectsBrokenConfigDeadPortNoProxyAndConflicts(t *testing.T) {
	home := t.TempDir()
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Find a closed ephemeral port to simulate dead local proxy port
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	settingsJSON := `{"env":{"HTTPS_PROXY":"http://127.0.0.1:` + strconv.Itoa(deadPort) + `","NO_PROXY":"localhost,anthropic.com"}}`
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(settingsJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.local.json"), []byte(`{"env":{"ANTHROPIC_BASE_URL":"https://custom.example"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	audit := InspectClaudeAudit(home)
	if len(audit.DeadLocalPorts) != 1 || audit.DeadLocalPorts[0] != deadPort {
		t.Fatalf("expected dead port %d, got %+v", deadPort, audit.DeadLocalPorts)
	}
	if len(audit.DangerousNoProxy) != 1 || audit.DangerousNoProxy[0] != "anthropic.com" {
		t.Fatalf("expected dangerous NO_PROXY anthropic.com, got %+v", audit.DangerousNoProxy)
	}
	if len(audit.LocalSettingsOverrides) != 1 || audit.LocalSettingsOverrides[0] != "ANTHROPIC_BASE_URL" {
		t.Fatalf("expected settings.local.json override, got %+v", audit.LocalSettingsOverrides)
	}

	cfgR := buildClaudeProxyConfigReading(audit)
	if cfgR.Severity != "danger" {
		t.Fatalf("dead local port must produce danger reading, got %+v", cfgR)
	}
	confR := buildConfigConflictsReading(audit)
	if confR.Severity != "caution" {
		t.Fatalf("local settings override must produce caution reading, got %+v", confR)
	}
}

func TestIssueSummaryOnlyIncludesKnownChecksAndStates(t *testing.T) {
	snapshot := Snapshot{
		Online: true, ProbeRoute: "private route", ObservedExitIP: "192.0.2.1",
		Verdict: Verdict{Summary: "private verdict"},
		Readings: []Reading{
			{ID: "sysDNS", Severity: "ok", Value: "192.0.2.2"},
			{ID: "cli", Severity: "ok", Detail: `C:\Users\example\claude.exe`},
			{ID: "api", Severity: "danger", Title: "private title", Detail: "private detail"},
			{ID: "dns", Severity: "unconfirmed"},
			{ID: "claudeWeb", Severity: "pending"},
			{ID: "sysProxy", Severity: "caution"},
			{ID: "locale", Severity: "neutral", Value: "en_US"},
			{ID: "unknown name", Severity: "ok"},
			{ID: "os", Severity: "unknown state"},
		},
	}
	want := `claude-env-check v1.0.0 | Windows | online
danger: api
caution: proxy
unconfirmed: dnsLeak
pending: claudeWeb
ok: claudeCLI, dns
neutral: locale`
	if got := snapshot.IssueSummary("1.0.0"); got != want {
		t.Fatalf("unexpected issue summary:\n%s", got)
	}
}

func TestCaptureProducesAll20ReadingsAndMarkdownReport(t *testing.T) {
	home := t.TempDir()
	snap := Capture(context.Background(), false, 0, proxy.ProtoHTTP, "离线测试", nil, home)
	if len(snap.Readings) != 20 {
		t.Fatalf("expected 20 readings matching macOS parity, got %d", len(snap.Readings))
	}
	counts := map[string]int{}
	for _, r := range snap.Readings {
		counts[r.Category]++
	}
	if counts["egress"] != 8 || counts["network"] != 4 || counts["claude"] != 4 || counts["local"] != 4 {
		t.Fatalf("unexpected category distribution: %+v", counts)
	}
	var reported []string
	for _, line := range strings.Split(snap.IssueSummary("1.3.0"), "\n")[1:] {
		_, checks, _ := strings.Cut(line, ": ")
		reported = append(reported, strings.Split(checks, ", ")...)
	}
	if len(reported) != len(snap.Readings) {
		t.Fatalf("missing checks in local issue summary: %v", reported)
	}
	md := snap.MarkdownReport("1.3.0")
	if !strings.Contains(md, "Claude 环境体检报告 (v1.3.0") || !strings.Contains(md, "IPv6 双栈防泄漏") {
		t.Fatalf("markdown report missing expected sections: %s", md)
	}
}

func TestBuildDesktopReadingWin32AndMSIX(t *testing.T) {
	missing := BuildDesktopReading(workbench.DesktopInstallInfo{}, false)
	if missing.Severity != "neutral" || missing.Value != "未检测到安装" {
		t.Fatalf("unexpected missing reading: %+v", missing)
	}

	msixNoAlias := BuildDesktopReading(workbench.DesktopInstallInfo{
		Found:             true,
		Kind:              workbench.DesktopKindMSIX,
		Version:           "19.28495.1.0",
		DisplayPath:       `C:\Program Files\WindowsApps\Claude_19.28495.1.0_x64__pzs8sxrjxfjjc\app\Claude.exe`,
		PackageFamilyName: workbench.ClaudeMSIXFamilyName,
		CanAlignEnv:       false,
	}, true)
	if msixNoAlias.Severity != "ok" || msixNoAlias.Value != "已安装 · 19.28495.1.0（MSIX · 运行中）" ||
		!strings.Contains(msixNoAlias.Detail, "无执行别名") || strings.Contains(msixNoAlias.Detail, "建议在工作台对齐启动") {
		t.Fatalf("unexpected MSIX no-alias reading: %+v", msixNoAlias)
	}

	msixAlias := BuildDesktopReading(workbench.DesktopInstallInfo{
		Found:             true,
		Kind:              workbench.DesktopKindMSIX,
		Version:           "19.28495.1.0",
		DisplayPath:       `C:\Users\alice\AppData\Local\Microsoft\WindowsApps\claude.exe`,
		LaunchPath:        `C:\Users\alice\AppData\Local\Microsoft\WindowsApps\claude.exe`,
		PackageFamilyName: workbench.ClaudeMSIXFamilyName,
		CanAlignEnv:       true,
	}, false)
	if msixAlias.Severity != "ok" || !strings.Contains(msixAlias.Value, "MSIX · 未运行") || !strings.Contains(msixAlias.Detail, "已验证") {
		t.Fatalf("unexpected MSIX alias reading: %+v", msixAlias)
	}

	win32 := BuildDesktopReading(workbench.DesktopInstallInfo{
		Found:       true,
		Kind:        workbench.DesktopKindWin32,
		Version:     "19.9903.1",
		DisplayPath: `C:\Users\alice\AppData\Local\AnthropicClaude\app-19.9903.1\claude.exe`,
		LaunchPath:  `C:\Users\alice\AppData\Local\AnthropicClaude\app-19.9903.1\claude.exe`,
		CanAlignEnv: true,
	}, true)
	if win32.Severity != "ok" || win32.Value != "已安装 · 19.9903.1（运行中）" || !strings.Contains(win32.Detail, "建议在工作台对齐启动") {
		t.Fatalf("unexpected Win32 reading: %+v", win32)
	}
}
