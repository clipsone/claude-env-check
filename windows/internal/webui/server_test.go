package webui

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/clipsone/claude-env-check/windows/internal/clash"
	"github.com/clipsone/claude-env-check/windows/internal/proxy"
	"github.com/clipsone/claude-env-check/windows/internal/sysenv"
)

func TestClientRouteStateUsesCurrentConfigurationAndEvidence(t *testing.T) {
	for _, test := range []struct {
		configured, verified, tripped bool
		want                          string
	}{
		{false, false, false, "unconfigured"},
		{false, true, false, "unconfigured"},
		{true, false, false, "pending"},
		{true, true, true, "pending"},
		{true, true, false, "verified"},
	} {
		if got := clientRouteState(test.configured, test.verified, test.tripped); got != test.want {
			t.Errorf("clientRouteState(%t, %t, %t) = %q, want %q",
				test.configured, test.verified, test.tripped, got, test.want)
		}
	}
}

func TestResolveProbeTargetPriorities(t *testing.T) {
	sysProxy := sysenv.SystemProxyConfig{Enabled: true, ProxyURL: "http://127.0.0.1:7897", Host: "127.0.0.1", Port: 7897, Protocol: sysenv.ProtoHTTP}
	noSysProxy := sysenv.SystemProxyConfig{}
	clients := []clash.DiscoveredClient{
		{ClientName: "v2rayN", Port: 10808, SupportsHTTP: false, SupportsS5: true},
	}

	// 1. Auto prefers running guard
	r1 := ResolveProbeTarget("auto", true, 17899, 0, 7890, sysProxy, clients, 7897)
	if r1.Port != 17899 || !strings.Contains(r1.Label, "保护代理") {
		t.Fatalf("auto with running guard should pick guard port, got %+v", r1)
	}

	// 2. Auto uses Windows System Proxy when enabled (port=0 delegates to MakeHTTPClient -> WinINet)
	r2 := ResolveProbeTarget("auto", false, 0, 0, 0, sysProxy, clients, 10808)
	if r2.Port != 0 || !strings.Contains(r2.Label, "系统代理") {
		t.Fatalf("auto with Windows system proxy should use system proxy, got %+v", r2)
	}

	// 3. Auto falls back to discovered local proxy client (even pure SOCKS5!) when system proxy is off
	r3 := ResolveProbeTarget("auto", false, 0, 0, 0, noSysProxy, clients, 10808)
	if r3.Port != 10808 || r3.Proto != proxy.ProtoSOCKS5 {
		t.Fatalf("auto should fall back to discovered SOCKS5 client, got %+v", r3)
	}

	// 4. Explicit system mode always uses port 0
	r4 := ResolveProbeTarget("system", true, 17899, 7897, 7890, sysProxy, clients, 10808)
	if r4.Port != 0 || !strings.Contains(r4.Label, "系统代理") {
		t.Fatalf("system mode must use system proxy, got %+v", r4)
	}

	// 5. Explicit proxy mode honors manual port
	r5 := ResolveProbeTarget("proxy", false, 0, 7898, 0, noSysProxy, clients, 10808)
	if r5.Port != 7898 {
		t.Fatalf("proxy mode must honor manual port, got %+v", r5)
	}
}

func TestEngineCallAPIInProcessWailsIPC(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	e := NewEngine()
	defer e.Shutdown()

	raw, err := e.CallAPI(http.MethodGet, "/api/state", "")
	if err != nil {
		t.Fatalf("CallAPI /api/state failed: %v", err)
	}
	var st struct {
		Version      string          `json:"version"`
		IssueSummary string          `json:"issueSummary"`
		Desktop      json.RawMessage `json:"desktop"`
		Snapshot     struct {
			Readings []any `json:"readings"`
		} `json:"snapshot"`
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("invalid JSON from /api/state: %v", err)
	}
	if len(st.Desktop) == 0 {
		t.Fatalf("expected desktop metadata object in /api/state")
	}
	if st.Version != AppVersion || len(st.Snapshot.Readings) != 20 {
		t.Fatalf("unexpected state payload: version=%q readings=%d", st.Version, len(st.Snapshot.Readings))
	}
	if !strings.HasPrefix(st.IssueSummary, "claude-env-check v"+AppVersion+" | Windows | local\n") {
		t.Fatalf("unexpected local issue summary: %q", st.IssueSummary)
	}

	mdRaw, err := e.CallAPI(http.MethodGet, "/api/report/markdown", "")
	if err != nil || !strings.Contains(mdRaw, "Claude 环境体检报告") {
		t.Fatalf("CallAPI /api/report/markdown failed: %v %s", err, mdRaw)
	}

	if _, err := e.CallAPI(http.MethodGet, "/invalid", ""); err == nil {
		t.Fatal("non-/api/ path must be rejected by CallAPI")
	}
}
