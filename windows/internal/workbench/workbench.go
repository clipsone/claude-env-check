package workbench

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/clipsone/claude-env-check/windows/internal/regions"
	"github.com/clipsone/claude-env-check/windows/internal/sysenv"
)

const (
	WrapperMarker = "REM CLAUDE-ENV-CHECK-MANAGED-WRAPPER-V1"

	ClaudeMSIXFamilyName = "Claude_pzs8sxrjxfjjc"

	DesktopKindWin32 = "win32"
	DesktopKindMSIX  = "msix"
)

type DesktopInstallInfo struct {
	Found             bool   `json:"found"`
	Kind              string `json:"kind,omitempty"`              // "win32" | "msix"
	DisplayPath       string `json:"displayPath,omitempty"`       // executable or MSIX package path shown in UI
	LaunchPath        string `json:"launchPath,omitempty"`        // direct executable or AppExecLink alias for exec.Command
	CanAlignEnv       bool   `json:"canAlignEnv"`                 // true when exec.Command can pass --proxy-server and TZ/LANG
	Version           string `json:"version,omitempty"`
	PackageFamilyName string `json:"packageFamilyName,omitempty"`
	PackageFullName   string `json:"packageFullName,omitempty"`
}

type DesktopDiscoveryInputs struct {
	LocalAppData      string
	ProgramFiles      string
	ProgramFilesX86   string
	AppxPackages      []sysenv.AppxPackageInfo
	RunningImagePaths []string
	StatFile          func(path string) bool
}

type BrowserInfo struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	ExecutablePath string `json:"executablePath"`
}

type LaunchSpec struct {
	ExecutablePath string            `json:"executablePath"`
	Arguments      []string          `json:"arguments"`
	Environment    map[string]string `json:"environment"`
	ProfileDir     string            `json:"profileDir"`
	Language       string            `json:"language"`
}

func DiscoverWindowsBrowsers() []BrowserInfo {
	pf := os.Getenv("ProgramFiles")
	pf86 := os.Getenv("ProgramFiles(x86)")
	localApp := os.Getenv("LOCALAPPDATA")

	candidates := []struct {
		id    string
		name  string
		paths []string
	}{
		{"chrome", "Google Chrome", []string{
			filepath.Join(pf, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(localApp, "Google", "Chrome", "Application", "chrome.exe"),
		}},
		{"edge", "Microsoft Edge", []string{
			filepath.Join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
		}},
		{"brave", "Brave Browser", []string{
			filepath.Join(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
			filepath.Join(localApp, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
		}},
		{"vivaldi", "Vivaldi", []string{
			filepath.Join(localApp, "Vivaldi", "Application", "vivaldi.exe"),
			filepath.Join(pf, "Vivaldi", "Application", "vivaldi.exe"),
		}},
	}

	var found []BrowserInfo
	for _, c := range candidates {
		for _, p := range c.paths {
			if p == "" {
				continue
			}
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				found = append(found, BrowserInfo{ID: c.id, Name: c.name, ExecutablePath: p})
				break
			}
		}
	}
	return found
}

func BuildBrowserLaunchSpec(browser BrowserInfo, stateDir string, proxyPort int, countryCode, geoTZ, startURL string) LaunchSpec {
	profileDir := filepath.Join(stateDir, "isolated-browser-profiles", browser.ID)
	args := []string{
		"--user-data-dir=" + profileDir,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
	env := map[string]string{}
	var bcp47 string
	if countryCode != "" {
		loc := regions.RecommendedProcessLocale(countryCode, geoTZ)
		bcp47 = loc.BCP47
		args = append(args, "--lang="+bcp47)
		env["TZ"] = loc.TimeZone
		env["LANG"] = loc.Lang
		env["LC_ALL"] = loc.Lang
		env["LANGUAGE"] = strings.ReplaceAll(regions.AcceptLanguages(bcp47), ",", ":")
	}
	if proxyPort >= 1 && proxyPort <= 65535 {
		proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
		// HTTP CONNECT resolves hostnames remotely on the proxy; omitting --host-resolver-rules avoids Chrome's unsupported-flag infobar.
		args = append(args, "--proxy-server="+proxyURL)
		env["HTTP_PROXY"] = proxyURL
		env["HTTPS_PROXY"] = proxyURL
	}
	u := strings.TrimSpace(startURL)
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		u = "https://claude.ai"
	}
	args = append(args, u)
	return LaunchSpec{
		ExecutablePath: browser.ExecutablePath,
		Arguments:      args,
		Environment:    env,
		ProfileDir:     profileDir,
		Language:       bcp47,
	}
}

func ApplyProfileLanguagePreferences(profileDir, bcp47 string) error {
	if bcp47 == "" {
		return nil
	}
	defDir := filepath.Join(profileDir, "Default")
	if err := os.MkdirAll(defDir, 0o700); err != nil {
		return err
	}
	prefsPath := filepath.Join(defDir, "Preferences")
	root := map[string]any{}
	if raw, err := os.ReadFile(prefsPath); err == nil {
		_ = json.Unmarshal(raw, &root)
	}
	intl, _ := root["intl"].(map[string]any)
	if intl == nil {
		intl = map[string]any{}
	}
	accept := regions.AcceptLanguages(bcp47)
	intl["accept_languages"] = accept
	intl["selected_languages"] = accept
	root["intl"] = intl
	out, err := json.Marshal(root)
	if err != nil {
		return err
	}
	return os.WriteFile(prefsPath, out, 0o600)
}

func LaunchBrowser(spec LaunchSpec) (*exec.Cmd, error) {
	if err := os.MkdirAll(spec.ProfileDir, 0o700); err != nil {
		return nil, err
	}
	_ = ApplyProfileLanguagePreferences(spec.ProfileDir, spec.Language)
	cmd := exec.Command(spec.ExecutablePath, spec.Arguments...)
	cmd.Env = mergeEnv(spec.Environment)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func DiscoverClaudeDesktop() DesktopInstallInfo {
	return DiscoverClaudeDesktopIn(DesktopDiscoveryInputs{
		LocalAppData:      os.Getenv("LOCALAPPDATA"),
		ProgramFiles:      os.Getenv("ProgramFiles"),
		ProgramFilesX86:   os.Getenv("ProgramFiles(x86)"),
		AppxPackages:      sysenv.FindAppxPackagesByFamily(ClaudeMSIXFamilyName),
		RunningImagePaths: sysenv.FindProcessImagePaths("claude.exe", "Claude.exe"),
	})
}

func DiscoverClaudeDesktopExe() string {
	info := DiscoverClaudeDesktop()
	if info.LaunchPath != "" {
		return info.LaunchPath
	}
	return info.DisplayPath
}

func DiscoverClaudeDesktopVersion() string {
	return DiscoverClaudeDesktop().Version
}

func DiscoverClaudeDesktopVersionIn(localApp string) string {
	if localApp == "" {
		return ""
	}
	matches, err := filepath.Glob(filepath.Join(localApp, "AnthropicClaude", "app-*", "claude.exe"))
	if err != nil || len(matches) == 0 {
		return ""
	}
	sort.Slice(matches, func(i, j int) bool {
		return compareAppExeVersionDesc(matches[i], matches[j])
	})
	for _, p := range matches {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			dir := filepath.Base(filepath.Dir(p))
			return strings.TrimPrefix(strings.TrimSpace(dir), "app-")
		}
	}
	return ""
}

func DiscoverClaudeDesktopExeIn(localApp, pf string) string {
	return DiscoverClaudeDesktopIn(DesktopDiscoveryInputs{
		LocalAppData: localApp,
		ProgramFiles: pf,
	}).DisplayPath
}

func DiscoverClaudeDesktopIn(in DesktopDiscoveryInputs) DesktopInstallInfo {
	statFile := in.StatFile
	if statFile == nil {
		statFile = fileOrAliasExists
	}

	var win32Candidates []string
	if in.LocalAppData != "" {
		win32Candidates = append(win32Candidates,
			filepath.Join(in.LocalAppData, "AnthropicClaude", "current", "claude.exe"),
			filepath.Join(in.LocalAppData, "AnthropicClaude", "claude.exe"),
			filepath.Join(in.LocalAppData, "Programs", "claude-desktop", "Claude.exe"),
			filepath.Join(in.LocalAppData, "Programs", "Claude", "Claude.exe"),
		)
	}
	if in.ProgramFiles != "" {
		win32Candidates = append(win32Candidates, filepath.Join(in.ProgramFiles, "Claude", "Claude.exe"))
	}
	if in.ProgramFilesX86 != "" {
		win32Candidates = append(win32Candidates, filepath.Join(in.ProgramFilesX86, "Claude", "Claude.exe"))
	}
	if in.LocalAppData != "" {
		if matches, err := filepath.Glob(filepath.Join(in.LocalAppData, "AnthropicClaude", "app-*", "claude.exe")); err == nil && len(matches) > 0 {
			sort.Slice(matches, func(i, j int) bool {
				return compareAppExeVersionDesc(matches[i], matches[j])
			})
			win32Candidates = append(win32Candidates, matches...)
		}
	}
	for _, p := range win32Candidates {
		if statFile(p) {
			return DesktopInstallInfo{
				Found:       true,
				Kind:        DesktopKindWin32,
				DisplayPath: p,
				LaunchPath:  p,
				CanAlignEnv: true,
				Version:     DiscoverClaudeDesktopVersionIn(in.LocalAppData),
			}
		}
	}

	// Check MSIX/AppX installation (AppModel registry/API, WindowsApps execution alias, or running MSIX image).
	var pkgs []sysenv.AppxPackageInfo
	seenFull := map[string]bool{}
	addPkg := func(pkg sysenv.AppxPackageInfo) {
		if pkg.FullName == "" || !strings.EqualFold(pkg.FamilyName, ClaudeMSIXFamilyName) {
			return
		}
		// Ensure split/resource packages passed directly by callers are also ignored.
		if _, ok := sysenv.ParseAppxPackageFullName(pkg.FullName); !ok {
			return
		}
		key := strings.ToLower(pkg.FullName)
		if seenFull[key] {
			return
		}
		seenFull[key] = true
		pkgs = append(pkgs, pkg)
	}
	for _, pkg := range in.AppxPackages {
		addPkg(pkg)
	}
	for _, procPath := range in.RunningImagePaths {
		if pkg, ok := extractClaudeMSIXFromPath(procPath); ok {
			addPkg(pkg)
		}
	}
	sort.Slice(pkgs, func(i, j int) bool {
		return compareVersionStringsDesc(pkgs[i].Version, pkgs[j].Version, pkgs[i].FullName, pkgs[j].FullName)
	})

	var bestPkg *sysenv.AppxPackageInfo
	if len(pkgs) > 0 {
		bestPkg = &pkgs[0]
	}
	family := ClaudeMSIXFamilyName
	if bestPkg != nil && bestPkg.FamilyName != "" {
		family = bestPkg.FamilyName
	}
	aliasPath := findMSIXAlias(in.LocalAppData, family, statFile)

	if aliasPath != "" || bestPkg != nil {
		info := DesktopInstallInfo{
			Found:             true,
			Kind:              DesktopKindMSIX,
			PackageFamilyName: family,
		}
		if bestPkg != nil {
			info.Version = bestPkg.Version
			info.PackageFullName = bestPkg.FullName
		}
		if aliasPath != "" {
			info.DisplayPath = aliasPath
			info.LaunchPath = aliasPath
			info.CanAlignEnv = true
			return info
		}
		display := bestPkg.InstallLocation
		if display != "" {
			for _, rel := range [][]string{{"app", "Claude.exe"}, {"app", "claude.exe"}, {"Claude.exe"}, {"claude.exe"}} {
				cand := joinPathPreservingSep(display, rel...)
				if statFile(cand) {
					display = cand
					break
				}
			}
		} else {
			display = bestPkg.FullName
		}
		info.DisplayPath = display
		info.CanAlignEnv = false
		return info
	}

	// Fallback: running non-MSIX Claude Desktop process from a custom location.
	for _, procPath := range in.RunningImagePaths {
		if isLikelyWin32ClaudeDesktopImage(procPath) && statFile(procPath) {
			return DesktopInstallInfo{
				Found:       true,
				Kind:        DesktopKindWin32,
				DisplayPath: procPath,
				LaunchPath:  procPath,
				CanAlignEnv: true,
			}
		}
	}
	return DesktopInstallInfo{}
}

func findMSIXAlias(localApp, familyName string, statFile func(string) bool) string {
	if localApp == "" {
		return ""
	}
	winApps := filepath.Join(localApp, "Microsoft", "WindowsApps")
	candidates := []string{
		filepath.Join(winApps, "claude.exe"),
		filepath.Join(winApps, "Claude.exe"),
	}
	if familyName != "" {
		candidates = append(candidates,
			filepath.Join(winApps, familyName, "claude.exe"),
			filepath.Join(winApps, familyName, "Claude.exe"),
		)
	}
	for _, c := range candidates {
		if statFile(c) {
			return c
		}
	}
	return ""
}

func extractClaudeMSIXFromPath(raw string) (sysenv.AppxPackageInfo, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return sysenv.AppxPackageInfo{}, false
	}
	isSep := func(b byte) bool { return b == '\\' || b == '/' }
	afterWinApps := false
	for i := 0; i < len(s); {
		for i < len(s) && isSep(s[i]) {
			i++
		}
		start := i
		for i < len(s) && !isSep(s[i]) {
			i++
		}
		seg := s[start:i]
		if seg == "" {
			continue
		}
		if afterWinApps {
			info, ok := sysenv.ParseAppxPackageFullName(seg)
			if ok && strings.EqualFold(info.FamilyName, ClaudeMSIXFamilyName) {
				info.InstallLocation = s[:i]
				return info, true
			}
			afterWinApps = false
		}
		if strings.EqualFold(seg, "WindowsApps") {
			afterWinApps = true
		}
	}
	return sysenv.AppxPackageInfo{}, false
}

func isLikelyWin32ClaudeDesktopImage(p string) bool {
	lower := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "/", `\`))
	if !strings.HasSuffix(lower, `\claude.exe`) || strings.Contains(lower, `\windowsapps\`) {
		return false
	}
	return strings.Contains(lower, `\anthropicclaude\`) || strings.Contains(lower, `\claude-desktop\`)
}

func joinPathPreservingSep(base string, elems ...string) string {
	if strings.ContainsRune(base, '\\') && !strings.ContainsRune(base, '/') {
		parts := append([]string{strings.TrimRight(base, `\`)}, elems...)
		return strings.Join(parts, `\`)
	}
	parts := append([]string{base}, elems...)
	return filepath.Join(parts...)
}

func compareAppExeVersionDesc(pathA, pathB string) bool {
	return compareVersionStringsDesc(filepath.Base(filepath.Dir(pathA)), filepath.Base(filepath.Dir(pathB)), pathA, pathB)
}

func compareVersionStringsDesc(verStrA, verStrB, tieA, tieB string) bool {
	verA := parseAppDirVersion(verStrA)
	verB := parseAppDirVersion(verStrB)
	n := len(verA)
	if len(verB) > n {
		n = len(verB)
	}
	for i := 0; i < n; i++ {
		var a, b int
		if i < len(verA) {
			a = verA[i]
		}
		if i < len(verB) {
			b = verB[i]
		}
		if a != b {
			return a > b
		}
	}
	return tieA > tieB
}

func parseAppDirVersion(dirName string) []int {
	raw := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(dirName), "app-"), "v")
	if dash := strings.IndexByte(raw, '-'); dash >= 0 {
		raw = raw[:dash]
	}
	var out []int
	for _, part := range strings.Split(raw, ".") {
		if v, err := strconv.Atoi(part); err == nil && v >= 0 {
			out = append(out, v)
		} else {
			break
		}
	}
	return out
}

func IsClaudeDesktopRunning() bool {
	return sysenv.IsProcessRunningByName("claude.exe", "Claude.exe")
}

func LaunchClaudeDesktopAligned(exePath, stateDir string, proxyPort int, countryCode, geoTZ string, isolated bool) (*exec.Cmd, error) {
	if exePath == "" {
		return nil, errors.New("未找到 Windows 版 Claude Desktop (claude.exe)")
	}
	args := []string{
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
	env := map[string]string{}
	var bcp47 string
	if isolated {
		dir := filepath.Join(stateDir, "isolated-claude-desktop")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		args = append(args, "--user-data-dir="+dir)
	}
	if countryCode != "" {
		loc := regions.RecommendedProcessLocale(countryCode, geoTZ)
		bcp47 = loc.BCP47
		args = append(args, "--lang="+bcp47)
		env["TZ"] = loc.TimeZone
		env["LANG"] = loc.Lang
		env["LC_ALL"] = loc.Lang
		env["LANGUAGE"] = strings.ReplaceAll(regions.AcceptLanguages(bcp47), ",", ":")
	}
	if proxyPort >= 1 && proxyPort <= 65535 {
		proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
		args = append(args, "--proxy-server="+proxyURL)
		env["HTTP_PROXY"] = proxyURL
		env["HTTPS_PROXY"] = proxyURL
		env["ALL_PROXY"] = proxyURL
		env["NODE_USE_ENV_PROXY"] = "1"
	}
	if isolated && bcp47 != "" {
		_ = ApplyProfileLanguagePreferences(filepath.Join(stateDir, "isolated-claude-desktop"), bcp47)
	}
	cmd := exec.Command(exePath, args...)
	cmd.Env = mergeEnv(env)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

// Terminal Anti-Leak Shell Guard for Windows (claude-safe.cmd & claude-safe.ps1)
func WrapperDir(home string) string {
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return filepath.Join(home, ".local", "bin")
}

func IsShellGuardInstalled(home string) bool {
	p := filepath.Join(WrapperDir(home), "claude-safe.cmd")
	raw, err := os.ReadFile(p)
	return err == nil && strings.Contains(string(raw), WrapperMarker)
}

func GenerateWindowsCmdWrapper() string {
	return `@echo off
` + WrapperMarker + `
setlocal EnableDelayedExpansion
if "%~1"=="--bypass-guard" (
  shift
  echo [claude-safe] Bypassing local guard by explicit request... >&2
  claude %*
  exit /b %ERRORLEVEL%
)
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$s = Join-Path $env:USERPROFILE '.claude\settings.json'; " ^
  "if (-not (Test-Path $s)) { Write-Host '[claude-safe] Blocked: missing ~/.claude/settings.json' -ForegroundColor Red; exit 77 }; " ^
  "$cfg = Get-Content $s -Raw | ConvertFrom-Json; " ^
  "$p = if ($cfg.env.HTTPS_PROXY) { $cfg.env.HTTPS_PROXY } else { $cfg.env.HTTP_PROXY }; " ^
  "if ($p -notmatch '^http://127\.0\.0\.1:(\d+)$') { Write-Host '[claude-safe] Blocked: local 127.0.0.1 guard proxy not configured.' -ForegroundColor Red; exit 77 }; " ^
  "$port = $Matches[1]; " ^
  "try { $r = Invoke-WebRequest -UseBasicParsing -NoProxy -TimeoutSec 2 -Uri ('http://127.0.0.1:' + $port + '/__claude_guard_health'); " ^
  "  if ($r.StatusCode -eq 200 -and $r.Content -match '\"state\":\"open\"') { exit 0 } else { exit 78 } " ^
  "} catch { Write-Host ('[claude-safe] Blocked: local guard on 127.0.0.1:' + $port + ' is offline or tripped.') -ForegroundColor Red; exit 77 }"
if errorlevel 1 exit /b %ERRORLEVEL%
claude %*
`
}

func InstallShellGuard(home string) (string, error) {
	dir := WrapperDir(home)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	cmdPath := filepath.Join(dir, "claude-safe.cmd")
	if err := os.WriteFile(cmdPath, []byte(GenerateWindowsCmdWrapper()), 0o755); err != nil {
		return "", err
	}
	return cmdPath, nil
}

func UninstallShellGuard(home string) error {
	cmdPath := filepath.Join(WrapperDir(home), "claude-safe.cmd")
	raw, err := os.ReadFile(cmdPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !strings.Contains(string(raw), WrapperMarker) {
		return errors.New("claude-safe.cmd 不是本工具安装的文件，已拒绝删除")
	}
	return os.Remove(cmdPath)
}

func mergeEnv(extra map[string]string) []string {
	out := os.Environ()
	for k, v := range extra {
		out = append(out, k+"="+v)
	}
	return out
}
