package sysenv

import "testing"

func TestParseWindowsProxyServer(t *testing.T) {
	tests := []struct {
		raw       string
		wantURL   string
		wantHost  string
		wantPort  int
		wantProto ProxyProtocol
	}{
		{"127.0.0.1:7897", "http://127.0.0.1:7897", "127.0.0.1", 7897, ProtoHTTP},
		{"http://127.0.0.1:7890", "http://127.0.0.1:7890", "127.0.0.1", 7890, ProtoHTTP},
		{"http=127.0.0.1:7897;https=127.0.0.1:7898", "http://127.0.0.1:7898", "127.0.0.1", 7898, ProtoHTTP},
		{"socks=127.0.0.1:10808", "socks5://127.0.0.1:10808", "127.0.0.1", 10808, ProtoSOCKS5},
		{"socks5://127.0.0.1:10808", "socks5://127.0.0.1:10808", "127.0.0.1", 10808, ProtoSOCKS5},
		{"http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808", "http://127.0.0.1:10809", "127.0.0.1", 10809, ProtoHTTP},
		{"", "", "", 0, ProtoDirect},
		{"not-a-valid-port:99999", "", "", 0, ProtoDirect},
	}

	for _, tc := range tests {
		u, h, p, pr := ParseWindowsProxyServer(tc.raw)
		if u != tc.wantURL || h != tc.wantHost || p != tc.wantPort || pr != tc.wantProto {
			t.Errorf("ParseWindowsProxyServer(%q) = (%q, %q, %d, %q), want (%q, %q, %d, %q)",
				tc.raw, u, h, p, pr, tc.wantURL, tc.wantHost, tc.wantPort, tc.wantProto)
		}
	}
}

func TestParseEnvProxy(t *testing.T) {
	env := map[string]string{
		"HTTP_PROXY":  "http://127.0.0.1:7890",
		"HTTPS_PROXY": "socks5://127.0.0.1:10808",
	}
	cfg := ParseEnvProxy(func(k string) string { return env[k] })
	if !cfg.Enabled || cfg.ProxyURL != "socks5://127.0.0.1:10808" || cfg.Protocol != ProtoSOCKS5 || cfg.Port != 10808 {
		t.Fatalf("unexpected env proxy result: %+v", cfg)
	}
}

func TestFormatWindowsBuildVersion(t *testing.T) {
	name11, ver11 := FormatWindowsBuildVersion("Windows 10 Pro", "23H2", "22631", 4317)
	if name11 != "Windows 11 Pro" || ver11 != "23H2 · Build 22631.4317" {
		t.Fatalf("unexpected Windows 11 format: %q / %q", name11, ver11)
	}
	name10, ver10 := FormatWindowsBuildVersion("Windows 10 Home", "22H2", "19045", 5011)
	if name10 != "Windows 10 Home" || ver10 != "22H2 · Build 19045.5011" {
		t.Fatalf("unexpected Windows 10 format: %q / %q", name10, ver10)
	}
}

func TestParseAppxPackageFullName(t *testing.T) {
	info, ok := ParseAppxPackageFullName("Claude_1.5354.0.0_x64__pzs8sxrjxfjjc")
	if !ok || info.Name != "Claude" || info.Version != "1.5354.0.0" || info.Architecture != "x64" || info.FamilyName != "Claude_pzs8sxrjxfjjc" {
		t.Fatalf("unexpected parsed x64 package: ok=%v info=%+v", ok, info)
	}

	arm, ok := ParseAppxPackageFullName("Claude_1.6000.1.0_arm64__pzs8sxrjxfjjc")
	if !ok || arm.Architecture != "arm64" || arm.FamilyName != "Claude_pzs8sxrjxfjjc" {
		t.Fatalf("unexpected parsed arm64 package: ok=%v info=%+v", ok, arm)
	}

	for _, skip := range []string{
		"",
		"Claude_pzs8sxrjxfjjc",
		"Claude_1.5354.0.0_neutral_split.scale-100_pzs8sxrjxfjjc",
		"Claude_1.5354.0.0_neutral_~_pzs8sxrjxfjjc",
		"Claude_notaversion_x64__pzs8sxrjxfjjc",
		"_1.0.0.0_x64__pzs8sxrjxfjjc",
		"Claude_1.0.0.0_x64__",
	} {
		if got, ok := ParseAppxPackageFullName(skip); ok {
			t.Errorf("expected %q to be rejected, got %+v", skip, got)
		}
	}
}
