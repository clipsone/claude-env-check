package diagnostics

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/clipsone/claude-env-check/windows/internal/sysenv"
	"github.com/clipsone/claude-env-check/windows/internal/workbench"
)

var (
	proxyEnvKeys   = []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"}
	auditedEnvKeys = []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy", "ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR"}
)

type ShellOverride struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Key  string `json:"key"`
}

type ClaudeAuditReport struct {
	CLIPath                string               `json:"cliPath,omitempty"`
	CLIVersion             string               `json:"cliVersion,omitempty"`
	ConfigDir              string               `json:"configDir"`
	SettingsExists         bool                 `json:"settingsExists"`
	SettingsParseError     bool                 `json:"settingsParseError"`
	ConfiguredProxies      map[string]string    `json:"configuredProxies,omitempty"`
	DeadLocalPorts         []int                `json:"deadLocalPorts,omitempty"`
	ProxyMismatch          bool                 `json:"proxyMismatch"`
	DangerousNoProxy       []string             `json:"dangerousNoProxy,omitempty"`
	CustomBaseURLPresent   bool                 `json:"customBaseURLPresent"`
	ProcessTZ              string               `json:"processTZ,omitempty"`
	ProcessLang            string               `json:"processLang,omitempty"`
	LocalSettingsOverrides []string             `json:"localSettingsOverrides,omitempty"`
	RegistryOverrides      []sysenv.EnvOverride `json:"registryOverrides,omitempty"`
	ProcessEnvOverrides    []string             `json:"processEnvOverrides,omitempty"`
	ShellOverrides         []ShellOverride      `json:"shellOverrides,omitempty"`
	DesktopPath            string                       `json:"desktopPath,omitempty"`
	DesktopVersion         string                       `json:"desktopVersion,omitempty"`
	DesktopKind            string                       `json:"desktopKind,omitempty"`
	DesktopPackageFamily   string                       `json:"desktopPackageFamily,omitempty"`
	DesktopCanAlignEnv     bool                         `json:"desktopCanAlignEnv,omitempty"`
	DesktopFound           bool                         `json:"desktopFound"`
	DesktopRunning         bool                         `json:"desktopRunning"`
	Desktop                workbench.DesktopInstallInfo `json:"-"`
}

func InspectClaudeAudit(home string) ClaudeAuditReport {
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	configDir := filepath.Join(home, ".claude")
	if custom := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); custom != "" {
		configDir = custom
	}

	report := ClaudeAuditReport{
		ConfigDir:         configDir,
		ConfiguredProxies: map[string]string{},
	}

	report.CLIPath, report.CLIVersion = locateClaudeCLI(home)
	inspectSettingsFile(filepath.Join(configDir, "settings.json"), &report)
	report.LocalSettingsOverrides = inspectLocalSettingsOverrides(filepath.Join(configDir, "settings.local.json"))
	report.RegistryOverrides = sysenv.ReadRegistryEnvOverrides(auditedEnvKeys)
	report.ShellOverrides = scanProfileOverrides(home)

	for _, key := range auditedEnvKeys {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			report.ProcessEnvOverrides = append(report.ProcessEnvOverrides, key)
		}
	}
	sort.Strings(report.ProcessEnvOverrides)

	desktop := workbench.DiscoverClaudeDesktop()
	report.Desktop = desktop
	report.DesktopPath = desktop.DisplayPath
	report.DesktopVersion = desktop.Version
	report.DesktopKind = desktop.Kind
	report.DesktopPackageFamily = desktop.PackageFamilyName
	report.DesktopCanAlignEnv = desktop.CanAlignEnv
	report.DesktopFound = desktop.Found
	report.DesktopRunning = workbench.IsClaudeDesktopRunning()
	return report
}

// BuildDesktopReading formats the Claude Desktop diagnostic reading shared by Capture and RefreshWorkbench.
func BuildDesktopReading(info workbench.DesktopInstallInfo, running bool) Reading {
	if !info.Found {
		return Reading{
			ID:       "desktop",
			Title:    "Claude Desktop",
			Category: "claude",
			Value:    "未检测到安装",
			Detail:   `已扫描 %LOCALAPPDATA%\AnthropicClaude、WindowsApps 及 MSIX 应用登记`,
			Severity: "neutral",
		}
	}
	runState := "未运行"
	if running {
		runState = "运行中"
	}
	if info.Kind == workbench.DesktopKindMSIX {
		val := "已安装（MSIX · " + runState + "）"
		if info.Version != "" {
			val = "已安装 · " + info.Version + "（MSIX · " + runState + "）"
		}
		det := info.DisplayPath
		if info.CanAlignEnv {
			det += " · MSIX 执行别名；若在工作台对齐启动，请确认守卫状态变为「已验证」"
		} else {
			det += " · MSIX 容器包（无执行别名），无法通过命令行注入 --proxy-server 与进程 TZ，请依赖系统代理或 Clash TUN"
		}
		return Reading{
			ID:       "desktop",
			Title:    "Claude Desktop",
			Category: "claude",
			Value:    val,
			Detail:   det,
			Severity: "ok",
		}
	}
	det := info.DisplayPath
	if running {
		det += " · 注意：Claude Desktop 不读取 ~/.claude/settings.json，建议在工作台对齐启动"
	}
	val := "已安装（" + runState + "）"
	if info.Version != "" {
		val = "已安装 · " + info.Version + "（" + runState + "）"
	}
	return Reading{
		ID:       "desktop",
		Title:    "Claude Desktop",
		Category: "claude",
		Value:    val,
		Detail:   det,
		Severity: "ok",
	}
}

func locateClaudeCLI(home string) (string, string) {
	if p, err := exec.LookPath("claude"); err == nil && p != "" {
		return p, readCLIVersion(p)
	}
	var candidates []string
	appData := os.Getenv("APPDATA")
	localApp := os.Getenv("LOCALAPPDATA")
	nvmSymlink := os.Getenv("NVM_SYMLINK")
	if runtime.GOOS == "windows" {
		if home != "" {
			candidates = append(candidates,
				filepath.Join(home, ".local", "bin", "claude.exe"),
				filepath.Join(home, ".local", "bin", "claude.cmd"),
				filepath.Join(home, ".bun", "bin", "claude.exe"),
				filepath.Join(home, ".volta", "bin", "claude.exe"),
				filepath.Join(home, "scoop", "shims", "claude.cmd"),
				filepath.Join(home, "scoop", "shims", "claude.exe"),
			)
		}
		if appData != "" {
			candidates = append(candidates,
				filepath.Join(appData, "npm", "claude.cmd"),
				filepath.Join(appData, "npm", "claude.exe"),
			)
		}
		if localApp != "" {
			candidates = append(candidates,
				filepath.Join(localApp, "Programs", "claude", "claude.exe"),
				filepath.Join(localApp, "pnpm", "claude.cmd"),
				filepath.Join(localApp, "Volta", "bin", "claude.exe"),
			)
		}
		if nvmSymlink != "" {
			candidates = append(candidates, filepath.Join(nvmSymlink, "claude.cmd"))
		}
	} else if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".local", "bin", "claude"),
			filepath.Join(home, ".npm-global", "bin", "claude"),
			filepath.Join(home, ".volta", "bin", "claude"),
			filepath.Join(home, ".bun", "bin", "claude"),
		)
	}

	for _, c := range candidates {
		if c == "" {
			continue
		}
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c, readCLIVersion(c)
		}
	}
	return "", ""
}

func readCLIVersion(exePath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" && strings.HasSuffix(strings.ToLower(exePath), ".cmd") {
		cmd = exec.CommandContext(ctx, "cmd.exe", "/c", exePath, "--version")
	} else {
		cmd = exec.CommandContext(ctx, exePath, "--version")
	}
	sysenv.HideCmdWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	return ""
}

func inspectSettingsFile(path string, report *ClaudeAuditReport) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	report.SettingsExists = true
	if strings.TrimSpace(string(raw)) == "" {
		return
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		report.SettingsParseError = true
		return
	}
	envMap, _ := root["env"].(map[string]any)
	if envMap == nil {
		return
	}

	uniqueValues := map[string]bool{}
	for _, key := range proxyEnvKeys {
		if val, ok := envMap[key].(string); ok {
			if trimmed := strings.TrimSpace(val); trimmed != "" {
				report.ConfiguredProxies[key] = trimmed
				uniqueValues[trimmed] = true
			}
		}
	}
	if len(uniqueValues) > 1 {
		report.ProxyMismatch = true
	}

	if tz, ok := envMap["TZ"].(string); ok {
		report.ProcessTZ = strings.TrimSpace(tz)
	}
	if lang, ok := envMap["LANG"].(string); ok && strings.TrimSpace(lang) != "" {
		report.ProcessLang = strings.TrimSpace(lang)
	} else if lc, ok := envMap["LC_ALL"].(string); ok {
		report.ProcessLang = strings.TrimSpace(lc)
	}
	if base, ok := envMap["ANTHROPIC_BASE_URL"].(string); ok && strings.TrimSpace(base) != "" {
		report.CustomBaseURLPresent = true
	}

	checkedPorts := map[int]bool{}
	for val := range uniqueValues {
		if port := ExtractLocalhostPort(val); port > 0 && !checkedPorts[port] {
			checkedPorts[port] = true
			if !isLocalPortListening(port) {
				report.DeadLocalPorts = append(report.DeadLocalPorts, port)
			}
		}
	}
	sort.Ints(report.DeadLocalPorts)

	seenNoProxy := map[string]bool{}
	for _, key := range []string{"NO_PROXY", "no_proxy"} {
		rawNP, _ := envMap[key].(string)
		for _, tok := range strings.Split(rawNP, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if IsDangerousNoProxyToken(t) && !seenNoProxy[t] {
				seenNoProxy[t] = true
				report.DangerousNoProxy = append(report.DangerousNoProxy, t)
			}
		}
	}
}

func ExtractLocalhostPort(raw string) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return 0
	}
	if !sysenv.IsLoopbackHost(u.Hostname()) {
		return 0
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

func isLocalPortListening(port int) bool {
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 350*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func IsDangerousNoProxyToken(token string) bool {
	t := strings.ToLower(strings.TrimSpace(token))
	if t == "" {
		return false
	}
	if t == "*" || t == ".*" {
		return true
	}
	trimmed := strings.TrimPrefix(t, ".")
	for _, dom := range []string{"anthropic.com", "claude.ai", "claude.com", "clau.de"} {
		if trimmed == dom || strings.HasSuffix(trimmed, "."+dom) || strings.HasSuffix(dom, "."+trimmed) {
			return true
		}
	}
	return false
}

func inspectLocalSettingsOverrides(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var root map[string]any
	if json.Unmarshal(raw, &root) != nil {
		return nil
	}
	envMap, _ := root["env"].(map[string]any)
	if envMap == nil {
		return nil
	}
	wanted := map[string]bool{}
	for _, k := range auditedEnvKeys {
		wanted[k] = true
	}
	var out []string
	for k, v := range envMap {
		if !wanted[k] {
			continue
		}
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func scanProfileOverrides(home string) []ShellOverride {
	if home == "" {
		return nil
	}
	files := []string{
		filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"),
		filepath.Join(home, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
		filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".bash_profile"),
		filepath.Join(home, ".zshrc"),
	}
	var out []ShellOverride
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		base := filepath.Base(f)
		for idx, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			for _, key := range auditedEnvKeys {
				if strings.Contains(trimmed, "$env:"+key+"=") ||
					strings.Contains(trimmed, "$env:"+key+" =") ||
					strings.HasPrefix(trimmed, "export "+key+"=") ||
					strings.HasPrefix(trimmed, key+"=") {
					out = append(out, ShellOverride{File: base, Line: idx + 1, Key: key})
					break
				}
			}
		}
	}
	return out
}
