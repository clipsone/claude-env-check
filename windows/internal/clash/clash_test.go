package clash

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverControllersParsesTopLevelAndPipeIgnoresNestedPort(t *testing.T) {
	appData := t.TempDir()
	vergeDir := filepath.Join(appData, "io.github.clash-verge-rev.clash-verge-rev")
	if err := os.MkdirAll(vergeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	yamlCfg := `
proxies:
  - name: "US-Node"
    server: 1.2.3.4
    port: 443
mixed-port: 7897
external-controller: 127.0.0.1:9097
external-controller-pipe: \\.\pipe\verge-mihomo
secret: "my-secret"
`
	if err := os.WriteFile(filepath.Join(vergeDir, "clash-verge.yaml"), []byte(yamlCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	eps := DiscoverControllers(appData)
	foundPipe := false
	foundTCP := false
	for _, ep := range eps {
		if ep.PipePath == `\\.\pipe\verge-mihomo` {
			foundPipe = true
			if ep.MixedPort != 7897 || ep.Secret != "my-secret" {
				t.Fatalf("unexpected pipe endpoint: %+v", ep)
			}
		}
		if ep.BaseURL == "http://127.0.0.1:9097" && ep.ClientName == "Clash Verge Rev" {
			foundTCP = true
			if ep.MixedPort != 7897 || ep.Secret != "my-secret" {
				t.Fatalf("unexpected TCP endpoint: %+v", ep)
			}
		}
	}
	if !foundPipe || !foundTCP {
		t.Fatalf("expected both pipe and TCP controllers, got %+v", eps)
	}
}

func TestMatchProxyClientName(t *testing.T) {
	cases := map[string]string{
		"verge-mihomo.exe": "Clash Verge Rev",
		"v2rayN.exe":       "v2rayN",
		"FlClash.exe":      "FlClash",
		"mihomo-party.exe": "Mihomo Party",
		"sing-box.exe":     "Sing-box",
	}
	for proc, want := range cases {
		got, ok := matchProxyClientName(proc, "")
		if !ok || got != want {
			t.Errorf("matchProxyClientName(%q) = (%q, %v), want (%q, true)", proc, got, ok, want)
		}
	}
}
