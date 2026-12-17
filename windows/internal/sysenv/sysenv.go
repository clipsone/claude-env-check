package sysenv

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type ProxyProtocol string

const (
	ProtoDirect ProxyProtocol = "direct"
	ProtoHTTP   ProxyProtocol = "httpConnect"
	ProtoSOCKS5 ProxyProtocol = "socks5"
)

type SystemProxyConfig struct {
	Enabled       bool          `json:"enabled"`
	RawServer     string        `json:"rawServer,omitempty"`
	Override      string        `json:"override,omitempty"`
	AutoConfigURL string        `json:"autoConfigURL,omitempty"`
	ProxyURL      string        `json:"proxyURL,omitempty"`
	Host          string        `json:"host,omitempty"`
	Port          int           `json:"port,omitempty"`
	Protocol      ProxyProtocol `json:"protocol"`
	Source        string        `json:"source,omitempty"`
}

type TCPListener struct {
	Port        int    `json:"port"`
	PID         uint32 `json:"pid"`
	ProcessName string `json:"processName"`
	CommandPath string `json:"commandPath,omitempty"`
}

type PlatformInfo struct {
	OSName        string `json:"osName"`
	OSVersion     string `json:"osVersion"`
	BuildNumber   string `json:"buildNumber,omitempty"`
	Language      string `json:"language"`
	Locale        string `json:"locale"`
	SystemDNS     []string `json:"systemDNS,omitempty"`
}

type EnvOverride struct {
	Scope string `json:"scope"` // process | userRegistry | machineRegistry | shellProfile
	Key   string `json:"key"`
	Value string `json:"value"`
}

type AppxPackageInfo struct {
	FullName        string `json:"fullName"`
	FamilyName      string `json:"familyName"`
	Name            string `json:"name"`
	Version         string `json:"version"`
	Architecture    string `json:"architecture,omitempty"`
	InstallLocation string `json:"installLocation,omitempty"`
}

// ParseAppxPackageFullName parses a Windows main MSIX/AppX PackageFullName
// ("<Name>_<Version>_<Architecture>_<ResourceId>_<PublisherId>").
// Split/resource packages with a non-empty ResourceId are skipped.
func ParseAppxPackageFullName(fullName string) (AppxPackageInfo, bool) {
	trimmed := strings.TrimSpace(fullName)
	parts := strings.Split(trimmed, "_")
	if len(parts) != 5 {
		return AppxPackageInfo{}, false
	}
	name, ver, arch, resID, pubID := parts[0], parts[1], parts[2], parts[3], parts[4]
	if name == "" || ver == "" || pubID == "" || resID != "" {
		return AppxPackageInfo{}, false
	}
	if ver[0] < '0' || ver[0] > '9' {
		return AppxPackageInfo{}, false
	}
	return AppxPackageInfo{
		FullName:     trimmed,
		FamilyName:   name + "_" + pubID,
		Name:         name,
		Version:      ver,
		Architecture: arch,
	}, true
}

// ParseWindowsProxyServer parses WinINet Registry ProxyServer values such as:
// - "127.0.0.1:7897"
// - "http://127.0.0.1:7897"
// - "http=127.0.0.1:7897;https=127.0.0.1:7897"
// - "socks=127.0.0.1:10808"
// - "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808"
func ParseWindowsProxyServer(raw string) (proxyURL, host string, port int, proto ProxyProtocol) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", 0, ProtoDirect
	}

	// Single endpoint without '=' scheme map
	if !strings.Contains(trimmed, "=") {
		return parseSingleProxyEndpoint(trimmed, ProtoHTTP)
	}

	// Scheme-specific map separated by ';' (prefer https > http > socks)
	byScheme := map[string]string{}
	for _, part := range strings.Split(trimmed, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		byScheme[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}

	if v := byScheme["https"]; v != "" {
		if u, h, p, pr := parseSingleProxyEndpoint(v, ProtoHTTP); u != "" {
			return u, h, p, pr
		}
	}
	if v := byScheme["http"]; v != "" {
		if u, h, p, pr := parseSingleProxyEndpoint(v, ProtoHTTP); u != "" {
			return u, h, p, pr
		}
	}
	for _, key := range []string{"socks", "socks5", "socks4"} {
		if v := byScheme[key]; v != "" {
			if u, h, p, pr := parseSingleProxyEndpoint(v, ProtoSOCKS5); u != "" {
				return u, h, p, pr
			}
		}
	}
	return "", "", 0, ProtoDirect
}

func parseSingleProxyEndpoint(raw string, defaultProto ProxyProtocol) (proxyURL, host string, port int, proto ProxyProtocol) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", 0, ProtoDirect
	}
	lower := strings.ToLower(s)
	proto = defaultProto
	if !strings.Contains(s, "://") {
		if proto == ProtoSOCKS5 {
			s = "socks5://" + s
		} else {
			s = "http://" + s
		}
	} else {
		if strings.HasPrefix(lower, "socks") {
			proto = ProtoSOCKS5
		} else {
			proto = ProtoHTTP
		}
	}

	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", "", 0, ProtoDirect
	}
	h := u.Hostname()
	pStr := u.Port()
	if pStr == "" {
		if proto == ProtoSOCKS5 {
			pStr = "1080"
		} else {
			pStr = "80"
		}
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return "", "", 0, ProtoDirect
	}
	scheme := "http"
	if proto == ProtoSOCKS5 {
		scheme = "socks5"
	}
	normalized := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(h, strconv.Itoa(p)))
	return normalized, h, p, proto
}

func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func ParseEnvProxy(getenv func(string) string) SystemProxyConfig {
	for _, key := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		val := strings.TrimSpace(getenv(key))
		if val == "" {
			continue
		}
		u, h, p, pr := ParseWindowsProxyServer(val)
		if u != "" {
			return SystemProxyConfig{
				Enabled:   true,
				RawServer: val,
				ProxyURL:  u,
				Host:      h,
				Port:      p,
				Protocol:  pr,
				Source:    "环境变量 " + key,
			}
		}
	}
	return SystemProxyConfig{Protocol: ProtoDirect}
}

func FormatWindowsBuildVersion(productName, displayVersion, buildStr string, ubr uint32) (osName, osVer string) {
	buildNum, _ := strconv.Atoi(strings.TrimSpace(buildStr))
	name := strings.TrimSpace(productName)
	if buildNum >= 22000 {
		// Windows 11 keeps "Windows 10 ..." in registry ProductName for legacy compat.
		if strings.HasPrefix(name, "Windows 10") {
			name = "Windows 11" + strings.TrimPrefix(name, "Windows 10")
		} else if name == "" {
			name = "Windows 11"
		}
	} else if name == "" {
		name = "Windows"
	}
	var parts []string
	if dv := strings.TrimSpace(displayVersion); dv != "" {
		parts = append(parts, dv)
	}
	if buildNum > 0 {
		if ubr > 0 {
			parts = append(parts, fmt.Sprintf("Build %d.%d", buildNum, ubr))
		} else {
			parts = append(parts, fmt.Sprintf("Build %d", buildNum))
		}
	}
	return name, strings.Join(parts, " · ")
}
