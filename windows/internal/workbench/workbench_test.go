package workbench

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/clipsone/claude-env-check/windows/internal/sysenv"
)

func TestDiscoverClaudeDesktopExeSortsAppVersionsNumerically(t *testing.T) {
	localApp := t.TempDir()
	pf := t.TempDir()

	writeExe := func(rel string) string {
		full := filepath.Join(localApp, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
		return full
	}

	writeExe(filepath.Join("AnthropicClaude", "app-1.9.0", "claude.exe"))
	writeExe(filepath.Join("AnthropicClaude", "app-1.10.0", "claude.exe"))
	writeExe(filepath.Join("AnthropicClaude", "app-9.9.0", "claude.exe"))
	writeExe(filepath.Join("AnthropicClaude", "app-18.35363.2", "claude.exe"))
	latest := writeExe(filepath.Join("AnthropicClaude", "app-19.9903.1", "claude.exe"))

	if got := DiscoverClaudeDesktopExeIn(localApp, pf); got != latest {
		t.Fatalf("expected newest numeric version %q, got %q", latest, got)
	}
	if ver := DiscoverClaudeDesktopVersionIn(localApp); ver != "19.9903.1" {
		t.Fatalf("expected newest desktop version 19.9903.1, got %q", ver)
	}

	// Simulate an in-place upgrade adding app-20.0.0
	newer := writeExe(filepath.Join("AnthropicClaude", "app-20.0.0", "claude.exe"))
	if got := DiscoverClaudeDesktopExeIn(localApp, pf); got != newer {
		t.Fatalf("expected newly installed version %q after update, got %q", newer, got)
	}
	if ver := DiscoverClaudeDesktopVersionIn(localApp); ver != "20.0.0" {
		t.Fatalf("expected upgraded desktop version 20.0.0, got %q", ver)
	}

	if got := DiscoverClaudeDesktopExeIn("", ""); got != "" {
		t.Fatalf("empty search roots must return empty path, got %q", got)
	}
}

func TestDiscoverClaudeDesktopMSIXAndFallbacks(t *testing.T) {
	t.Run("MSIX without alias exposes app exe when readable and disables align launch", func(t *testing.T) {
		root := `C:\Program Files\WindowsApps\Claude_19.28495.1.0_x64__pzs8sxrjxfjjc`
		exe := root + `\app\Claude.exe`
		info := DiscoverClaudeDesktopIn(DesktopDiscoveryInputs{
			LocalAppData: t.TempDir(),
			AppxPackages: []sysenv.AppxPackageInfo{
				{FullName: "Claude_1.9.0.0_x64__pzs8sxrjxfjjc", FamilyName: ClaudeMSIXFamilyName, Name: "Claude", Version: "1.9.0.0", InstallLocation: `C:\Program Files\WindowsApps\Claude_1.9.0.0_x64__pzs8sxrjxfjjc`},
				{FullName: "Claude_19.28495.1.0_x64__pzs8sxrjxfjjc", FamilyName: ClaudeMSIXFamilyName, Name: "Claude", Version: "19.28495.1.0", InstallLocation: root},
				{FullName: "Claude_99.9.9.9_neutral_split.scale-100_pzs8sxrjxfjjc", FamilyName: ClaudeMSIXFamilyName, Name: "Claude", Version: "99.9.9.9", InstallLocation: `C:\Program Files\WindowsApps\split`},
				{FullName: "Claude_99.0.0.0_x64__otherpub12345", FamilyName: "Claude_otherpub12345", Name: "Claude", Version: "99.0.0.0", InstallLocation: `C:\Program Files\WindowsApps\other`},
			},
			StatFile: func(p string) bool { return p == exe },
		})
		if !info.Found || info.Kind != DesktopKindMSIX || info.Version != "19.28495.1.0" {
			t.Fatalf("unexpected MSIX info: %+v", info)
		}
		if info.DisplayPath != exe || info.LaunchPath != "" || info.CanAlignEnv {
			t.Fatalf("expected non-alignable MSIX display=%q, got %+v", exe, info)
		}
		if info.PackageFamilyName != ClaudeMSIXFamilyName {
			t.Fatalf("unexpected family name: %+v", info)
		}
	})

	t.Run("MSIX without alias falls back to package root when WindowsApps exe cannot be stat-ed", func(t *testing.T) {
		root := `C:\Program Files\WindowsApps\Claude_1.5354.0.0_x64__pzs8sxrjxfjjc`
		info := DiscoverClaudeDesktopIn(DesktopDiscoveryInputs{
			LocalAppData: t.TempDir(),
			AppxPackages: []sysenv.AppxPackageInfo{
				{FullName: "Claude_1.5354.0.0_x64__pzs8sxrjxfjjc", FamilyName: ClaudeMSIXFamilyName, Name: "Claude", Version: "1.5354.0.0", InstallLocation: root},
			},
			StatFile: func(string) bool { return false },
		})
		if !info.Found || info.Kind != DesktopKindMSIX || info.DisplayPath != root || info.CanAlignEnv {
			t.Fatalf("unexpected ACL-restricted MSIX info: %+v", info)
		}
	})

	t.Run("MSIX with family-subdir alias enables align launch and keeps version", func(t *testing.T) {
		localApp := t.TempDir()
		alias := filepath.Join(localApp, "Microsoft", "WindowsApps", ClaudeMSIXFamilyName, "claude.exe")
		info := DiscoverClaudeDesktopIn(DesktopDiscoveryInputs{
			LocalAppData: localApp,
			AppxPackages: []sysenv.AppxPackageInfo{
				{FullName: "Claude_1.5354.0.0_x64__pzs8sxrjxfjjc", FamilyName: ClaudeMSIXFamilyName, Name: "Claude", Version: "1.5354.0.0", InstallLocation: `C:\Program Files\WindowsApps\Claude_1.5354.0.0_x64__pzs8sxrjxfjjc`},
			},
			StatFile: func(p string) bool { return p == alias },
		})
		if !info.Found || info.Kind != DesktopKindMSIX || !info.CanAlignEnv || info.LaunchPath != alias || info.DisplayPath != alias || info.Version != "1.5354.0.0" {
			t.Fatalf("unexpected aliased MSIX info: %+v", info)
		}
	})

	t.Run("MSIX discovered from running WindowsApps image path", func(t *testing.T) {
		proc := `C:\Program Files\WindowsApps\Claude_1.6000.2.0_arm64__pzs8sxrjxfjjc\app\Claude.exe`
		info := DiscoverClaudeDesktopIn(DesktopDiscoveryInputs{
			LocalAppData:      t.TempDir(),
			RunningImagePaths: []string{proc},
			StatFile:          func(p string) bool { return p == proc },
		})
		if !info.Found || info.Kind != DesktopKindMSIX || info.Version != "1.6000.2.0" || info.DisplayPath != proc || info.CanAlignEnv {
			t.Fatalf("unexpected running-process MSIX info: %+v", info)
		}
	})

	t.Run("Running Claude Code CLI is not misclassified as Desktop", func(t *testing.T) {
		cliPaths := []string{
			`C:\Users\alice\.local\bin\claude.exe`,
			`C:\Users\alice\AppData\Roaming\npm\claude.exe`,
			`D:\tools\claude.exe`,
		}
		info := DiscoverClaudeDesktopIn(DesktopDiscoveryInputs{
			LocalAppData:      t.TempDir(),
			RunningImagePaths: cliPaths,
			StatFile: func(p string) bool {
				for _, c := range cliPaths {
					if p == c {
						return true
					}
				}
				return false
			},
		})
		if info.Found {
			t.Fatalf("CLI process must not be detected as Desktop: %+v", info)
		}
	})

	t.Run("Velopack current and ProgramFiles(x86) detected as Win32", func(t *testing.T) {
		localApp := t.TempDir()
		currentExe := filepath.Join(localApp, "AnthropicClaude", "current", "claude.exe")
		info := DiscoverClaudeDesktopIn(DesktopDiscoveryInputs{
			LocalAppData: localApp,
			StatFile:     func(p string) bool { return p == currentExe },
		})
		if !info.Found || info.Kind != DesktopKindWin32 || !info.CanAlignEnv || info.LaunchPath != currentExe {
			t.Fatalf("unexpected Velopack info: %+v", info)
		}

		pf86 := t.TempDir()
		x86Exe := filepath.Join(pf86, "Claude", "Claude.exe")
		info86 := DiscoverClaudeDesktopIn(DesktopDiscoveryInputs{
			LocalAppData:    t.TempDir(),
			ProgramFilesX86: pf86,
			StatFile:        func(p string) bool { return p == x86Exe },
		})
		if !info86.Found || info86.Kind != DesktopKindWin32 || info86.LaunchPath != x86Exe {
			t.Fatalf("unexpected ProgramFiles(x86) info: %+v", info86)
		}
	})
}
