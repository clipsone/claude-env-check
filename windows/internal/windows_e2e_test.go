//go:build windows

package internal_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows/registry"

	"github.com/clipsone/claude-env-check/windows/internal/clash"
	"github.com/clipsone/claude-env-check/windows/internal/proxy"
	"github.com/clipsone/claude-env-check/windows/internal/sysenv"
	"github.com/clipsone/claude-env-check/windows/internal/webui"
	"github.com/clipsone/claude-env-check/windows/internal/workbench"
)

func requireWinE2E(t *testing.T) {
	t.Helper()
	if os.Getenv("CLAUDE_ENV_WIN_E2E") != "1" {
		t.Skip("set CLAUDE_ENV_WIN_E2E=1 to run real Windows registry/pipe/network E2E tests")
	}
}

func TestWindowsWin32PlatformDNSAndTCPListeners(t *testing.T) {
	info := sysenv.ReadPlatformInfo()
	t.Logf("Windows PlatformInfo: OS=%q Version=%q Build=%q Lang=%q Locale=%q DNS=%v",
		info.OSName, info.OSVersion, info.BuildNumber, info.Language, info.Locale, info.SystemDNS)
	if !strings.Contains(info.OSName, "Windows") {
		t.Fatalf("expected OSName to contain Windows, got %q", info.OSName)
	}
	if info.Locale == "" {
		t.Fatal("expected non-empty Windows user locale")
	}
	if len(info.SystemDNS) == 0 {
		t.Fatal("expected at least one active DNS server from GetAdaptersAddresses")
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	wantPort := ln.Addr().(*net.TCPAddr).Port
	wantPID := uint32(os.Getpid())

	listeners := sysenv.ListLoopbackTCPListeners()
	found := false
	for _, l := range listeners {
		if l.Port == wantPort {
			found = true
			t.Logf("Found self TCP listener: port=%d pid=%d proc=%q path=%q", l.Port, l.PID, l.ProcessName, l.CommandPath)
			if l.PID != wantPID {
				t.Fatalf("listener port %d PID mismatch: got %d want %d", wantPort, l.PID, wantPID)
			}
			if l.ProcessName == "" {
				t.Fatalf("expected non-empty ProcessName for PID %d", wantPID)
			}
			break
		}
	}
	if !found {
		t.Fatalf("ListLoopbackTCPListeners missed active listener on 127.0.0.1:%d (total listeners: %d)", wantPort, len(listeners))
	}
}

func TestWindowsRealSystemProxyRoutingE2E(t *testing.T) {
	requireWinE2E(t)

	// Start a local mock HTTP proxy server that answers any URL directly to prove proxy interception.
	var hits atomic.Int32
	mockProxy := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ROUTED_VIA_WININET_PROXY")
		}),
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = mockProxy.Serve(ln) }()
	defer mockProxy.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)

	// Temporarily set Windows WinINet Registry System Proxy and restore exact prior state in defer.
	const regPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	k, err := registry.OpenKey(registry.CURRENT_USER, regPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatalf("open Internet Settings registry key failed: %v", err)
	}
	defer k.Close()

	origEnable, _, origEnableErr := k.GetIntegerValue("ProxyEnable")
	origServer, _, origServerErr := k.GetStringValue("ProxyServer")
	defer func() {
		if origEnableErr == nil {
			_ = k.SetDWordValue("ProxyEnable", uint32(origEnable))
		} else {
			_ = k.DeleteValue("ProxyEnable")
		}
		if origServerErr == nil {
			_ = k.SetStringValue("ProxyServer", origServer)
		} else {
			_ = k.DeleteValue("ProxyServer")
		}
	}()

	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringValue("ProxyServer", proxyAddr); err != nil {
		t.Fatal(err)
	}

	got := sysenv.ReadSystemProxy()
	t.Logf("ReadSystemProxy from real WinINet registry: %+v", got)
	if !got.Enabled || got.Port != port || got.Host != "127.0.0.1" {
		t.Fatalf("ReadSystemProxy failed to read WinINet proxy %s: %+v", proxyAddr, got)
	}

	// MakeHTTPClient(0, ...) MUST route through the Windows Registry System Proxy!
	client := proxy.MakeHTTPClient(0, proxy.ProtoHTTP, 5*time.Second)
	resp, err := client.Get("http://example.invalid/wininet-proxy-check")
	if err != nil {
		t.Fatalf("MakeHTTPClient(0) did not route through Windows System Proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if hits.Load() != 1 || string(body) != "ROUTED_VIA_WININET_PROXY" {
		t.Fatalf("expected mock proxy hit=1 body=ROUTED_VIA_WININET_PROXY, got hits=%d body=%q", hits.Load(), string(body))
	}
}

func TestWindowsRealAutoStartRegistryE2E(t *testing.T) {
	requireWinE2E(t)

	orig := workbench.IsAutoStartEnabled()
	defer func() { _ = workbench.SetAutoStartEnabled(orig) }()

	if err := workbench.SetAutoStartEnabled(true); err != nil {
		t.Fatalf("SetAutoStartEnabled(true) failed: %v", err)
	}
	if !workbench.IsAutoStartEnabled() {
		t.Fatal("IsAutoStartEnabled() returned false after enabling")
	}
	if err := workbench.SetAutoStartEnabled(false); err != nil {
		t.Fatalf("SetAutoStartEnabled(false) failed: %v", err)
	}
	if workbench.IsAutoStartEnabled() {
		t.Fatal("IsAutoStartEnabled() returned true after disabling")
	}
}

func TestWindowsRealNamedPipeClashControllerE2E(t *testing.T) {
	requireWinE2E(t)

	pipePath := fmt.Sprintf(`\\.\pipe\claude-env-check-test-%d`, os.Getpid())
	ln, err := winio.ListenPipe(pipePath, nil)
	if err != nil {
		t.Fatalf("winio.ListenPipe failed: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/version":
				_, _ = io.WriteString(w, `{"version":"v1.18.0-meta"}`)
			case "/configs":
				_, _ = io.WriteString(w, `{"mode":"rule","mixed-port":7897,"tun":{"enable":true}}`)
			case "/proxies":
				_, _ = io.WriteString(w, `{"proxies":{"Claude-Pin":{"type":"Selector","now":"US-01"},"US-01":{"type":"Shadowsocks"}}}`)
			case "/rules":
				_, _ = io.WriteString(w, `{"rules":[{"type":"DOMAIN-SUFFIX","payload":"anthropic.com","proxy":"Claude-Pin"}]}`)
			case "/connections":
				_, _ = io.WriteString(w, `{"connections":[{"id":"c1","upload":10,"download":20,"rule":"DOMAIN-SUFFIX","rulePayload":"anthropic.com","chains":["US-01","Claude-Pin"],"metadata":{"network":"tcp","host":"api.anthropic.com","destinationPort":"443"}}]}`)
			default:
				_, _ = io.WriteString(w, `{}`)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	snap, err := clash.FetchSnapshot(clash.ControllerEndpoint{
		ClientName: "Clash Verge Rev",
		BaseURL:    "pipe://test",
		PipePath:   pipePath,
	})
	if err != nil {
		t.Fatalf("FetchSnapshot over real Windows Named Pipe failed: %v", err)
	}
	t.Logf("Named Pipe Clash Snapshot: kernel=%s mode=%s tun=%v leaf=%s conns=%d",
		snap.KernelVersion, snap.Mode, snap.TunEnabled, snap.LeafNode, len(snap.ClaudeConnections))
	if snap.KernelVersion != "v1.18.0-meta" || snap.LeafNode != "US-01" || snap.MixedPort != 7897 || !snap.TunEnabled || len(snap.ClaudeConnections) != 1 {
		t.Fatalf("unexpected Named Pipe snapshot: %+v", snap)
	}
}

func TestWindowsRealOnline20ItemScanE2E(t *testing.T) {
	requireWinE2E(t)

	engine := webui.NewEngine()
	defer engine.Shutdown()

	engine.ScanWithOptions(true, "auto", 0)
	raw, err := engine.CallAPI(http.MethodGet, "/api/state", "")
	if err != nil {
		t.Fatalf("CallAPI /api/state failed: %v", err)
	}

	var st struct {
		Version  string `json:"version"`
		Snapshot struct {
			Online              bool   `json:"online"`
			ProbeRoute          string `json:"probeRoute"`
			ObservedExitIP      string `json:"observedExitIP"`
			ObservedExitCountry string `json:"observedExitCountry"`
			ObservedExitTZ      string `json:"observedExitTZ"`
			Readings            []struct {
				ID       string `json:"id"`
				Title    string `json:"title"`
				Category string `json:"category"`
				Value    string `json:"value"`
				Detail   string `json:"detail"`
				Severity string `json:"severity"`
			} `json:"readings"`
			Verdict struct {
				Level            string `json:"level"`
				Headline         string `json:"headline"`
				Summary          string `json:"summary"`
				OKCount          int    `json:"okCount"`
				DangerCount      int    `json:"dangerCount"`
				UnconfirmedCount int    `json:"unconfirmedCount"`
			} `json:"verdict"`
		} `json:"snapshot"`
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatal(err)
	}

	t.Logf("=== REAL WINDOWS LIVE SCAN REPORT ===\n%s", engine.MarkdownReport())

	if len(st.Snapshot.Readings) != 20 {
		t.Fatalf("expected 20 readings, got %d", len(st.Snapshot.Readings))
	}
	if st.Snapshot.ObservedExitIP == "" || st.Snapshot.ObservedExitCountry == "" {
		t.Fatalf("real online scan failed to detect exit IP/country: %+v", st.Snapshot)
	}

	byID := map[string]struct{ Value, Severity string }{}
	for _, r := range st.Snapshot.Readings {
		byID[r.ID] = struct{ Value, Severity string }{r.Value, r.Severity}
	}
	if byID["egress"].Severity == "unconfirmed" || byID["egress"].Severity == "pending" {
		t.Fatalf("egress reading failed: %+v", byID["egress"])
	}
	if !strings.HasPrefix(byID["api"].Value, "HTTP ") {
		t.Fatalf("Claude API probe failed to get HTTP response: %+v", byID["api"])
	}
	if !strings.HasPrefix(byID["claudeWeb"].Value, "HTTP ") {
		t.Fatalf("Claude Web probe failed to get HTTP response: %+v", byID["claudeWeb"])
	}
	if !strings.Contains(byID["os"].Value, "Windows") {
		t.Fatalf("OS reading did not report Windows: %+v", byID["os"])
	}
}

func TestWindowsRealLocalDataAndInPlaceDesktopUpdateE2E(t *testing.T) {
	requireWinE2E(t)

	tmpHome := t.TempDir()
	tmpLocalApp := filepath.Join(tmpHome, "AppData", "Local")
	tmpAppData := filepath.Join(tmpHome, "AppData", "Roaming")
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("HOME", tmpHome)
	t.Setenv("LOCALAPPDATA", tmpLocalApp)
	t.Setenv("APPDATA", tmpAppData)

	// Start a live loopback TCP listener so settings.json proxy port is verified alive.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	livePort := ln.Addr().(*net.TCPAddr).Port

	// Seed ~/.claude/settings.json
	claudeCfgDir := filepath.Join(tmpHome, ".claude")
	if err := os.MkdirAll(claudeCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	settingsJSON := fmt.Sprintf(`{"env":{"HTTPS_PROXY":"http://127.0.0.1:%d","TZ":"America/New_York"}}`, livePort)
	if err := os.WriteFile(filepath.Join(claudeCfgDir, "settings.json"), []byte(settingsJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed ~/.local/bin/claude.cmd
	cliDir := filepath.Join(tmpHome, ".local", "bin")
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cliCmd := filepath.Join(cliDir, "claude.cmd")
	if err := os.WriteFile(cliCmd, []byte("@echo off\r\necho 2.1.345 (Claude Code)\r\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Seed %LOCALAPPDATA%\AnthropicClaude\app-9.9.0 and app-19.9903.1
	writeDesktop := func(ver string) string {
		p := filepath.Join(tmpLocalApp, "AnthropicClaude", "app-"+ver, "claude.exe")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writeDesktop("9.9.0")
	exe19 := writeDesktop("19.9903.1")

	engine := webui.NewEngine()
	defer engine.Shutdown()

	readState := func() (desktopExe, desktopVer string, readings map[string]string) {
		raw, err := engine.CallAPI(http.MethodGet, "/api/state", "")
		if err != nil {
			t.Fatalf("CallAPI /api/state failed: %v", err)
		}
		var st struct {
			DesktopExe     string `json:"desktopExe"`
			DesktopVersion string `json:"desktopVersion"`
			Snapshot       struct {
				Readings []struct {
					ID    string `json:"id"`
					Value string `json:"value"`
				} `json:"readings"`
			} `json:"snapshot"`
		}
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			t.Fatalf("unmarshal /api/state failed: %v", err)
		}
		readings = map[string]string{}
		for _, r := range st.Snapshot.Readings {
			readings[r.ID] = r.Value
		}
		return st.DesktopExe, st.DesktopVersion, readings
	}

	exe, ver, r1 := readState()
	if exe != exe19 || ver != "19.9903.1" {
		t.Fatalf("expected desktop %q / 19.9903.1, got %q / %q", exe19, exe, ver)
	}
	if !strings.Contains(r1["desktop"], "19.9903.1") {
		t.Fatalf("desktop reading missing 19.9903.1: %q", r1["desktop"])
	}
	if !strings.Contains(r1["cli"], "2.1.345") {
		t.Fatalf("cli reading missing 2.1.345: %q", r1["cli"])
	}
	if !strings.Contains(r1["cfg"], fmt.Sprintf("127.0.0.1:%d", livePort)) {
		t.Fatalf("cfg reading missing live proxy port %d: %q", livePort, r1["cfg"])
	}

	// Simulate in-place Squirrel update to app-20.0.1 while engine stays running
	exe20 := writeDesktop("20.0.1")
	if _, err := engine.CallAPI(http.MethodPost, "/api/workbench/refresh", "{}"); err != nil {
		t.Fatalf("CallAPI /api/workbench/refresh failed: %v", err)
	}
	exeAfter, verAfter, r2 := readState()
	if exeAfter != exe20 || verAfter != "20.0.1" {
		t.Fatalf("expected upgraded desktop %q / 20.0.1, got %q / %q", exe20, exeAfter, verAfter)
	}
	if !strings.Contains(r2["desktop"], "20.0.1") {
		t.Fatalf("desktop reading did not refresh in-place to 20.0.1: %q", r2["desktop"])
	}
	t.Logf("Verified real Windows local data + in-place Desktop update: %s -> %s", r1["desktop"], r2["desktop"])
}
