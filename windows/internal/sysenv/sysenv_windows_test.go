//go:build windows

package sysenv

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestFindAppxViaRegistryKey(t *testing.T) {
	basePath := fmt.Sprintf(`Software\ClaudeEnvCheckTest-Appx-%d`, os.Getpid())
	baseKey, _, err := registry.CreateKey(registry.CURRENT_USER, basePath, registry.ALL_ACCESS)
	if err != nil {
		t.Fatalf("create test registry key: %v", err)
	}
	defer func() {
		baseKey.Close()
		_ = registry.DeleteKey(registry.CURRENT_USER, basePath)
	}()

	validRoot := t.TempDir()
	missingRoot := filepath.Join(t.TempDir(), "does-not-exist")

	entries := map[string]string{
		"Claude_1.5354.0.0_x64__pzs8sxrjxfjjc":                   validRoot,
		"Claude_1.1.0.0_x64__pzs8sxrjxfjjc":                      missingRoot, // stale
		"Claude_1.5354.0.0_neutral_split.scale-100_pzs8sxrjxfjjc": validRoot,  // resource pack
		"OtherApp_2.0.0.0_x64__abcdef1234567":                    validRoot,   // unrelated family
	}
	for name, root := range entries {
		sk, _, err := registry.CreateKey(baseKey, name, registry.SET_VALUE)
		if err != nil {
			t.Fatalf("create subkey %s: %v", name, err)
		}
		if err := sk.SetStringValue("PackageRootFolder", root); err != nil {
			sk.Close()
			t.Fatalf("set PackageRootFolder for %s: %v", name, err)
		}
		sk.Close()
		defer func(sub string) {
			_ = registry.DeleteKey(registry.CURRENT_USER, basePath+`\`+sub)
		}(name)
	}

	got := findAppxViaRegistryKey(registry.CURRENT_USER, basePath, map[string]bool{
		"claude_pzs8sxrjxfjjc": true,
	})
	if len(got) != 1 {
		t.Fatalf("expected 1 valid Claude package, got %d: %+v", len(got), got)
	}
	if got[0].FullName != "Claude_1.5354.0.0_x64__pzs8sxrjxfjjc" || got[0].InstallLocation != validRoot {
		t.Fatalf("unexpected package: %+v", got[0])
	}
}

func TestFindAppxPackagesByFamilyUnknown(t *testing.T) {
	if got := FindAppxPackagesByFamily("ClaudeEnvCheck.NonExistent_0000000000000"); len(got) != 0 {
		t.Fatalf("expected no packages for unknown family, got %+v", got)
	}
}

func TestFindAppxViaAPILiveInstalledPackage(t *testing.T) {
	k, err := registry.OpenKey(registry.CURRENT_USER, appModelRepoPackages, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		t.Skipf("AppModel repository registry unavailable: %v", err)
	}
	names, err := k.ReadSubKeyNames(-1)
	k.Close()
	if err != nil || len(names) == 0 {
		t.Skip("no registered AppX packages for current user")
	}

	var sampleFamily string
	for _, name := range names {
		info, ok := ParseAppxPackageFullName(name)
		if !ok {
			continue
		}
		if pkgs := findAppxViaAPI(info.FamilyName); len(pkgs) > 0 {
			sampleFamily = info.FamilyName
			if pkgs[0].InstallLocation == "" {
				t.Fatalf("findAppxViaAPI(%q) returned empty InstallLocation: %+v", sampleFamily, pkgs[0])
			}
			t.Logf("Verified live Win32 AppModel lookup: %s -> %s", pkgs[0].FullName, pkgs[0].InstallLocation)
			break
		}
	}
	if sampleFamily == "" {
		t.Skip("no live head AppX package returned by FindPackagesByPackageFamily")
	}
}
