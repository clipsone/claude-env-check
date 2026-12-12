package workbench

import (
	"os"
	"path/filepath"
	"testing"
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

	// Simulate an in-place upgrade adding app-20.0.0
	newer := writeExe(filepath.Join("AnthropicClaude", "app-20.0.0", "claude.exe"))
	if got := DiscoverClaudeDesktopExeIn(localApp, pf); got != newer {
		t.Fatalf("expected newly installed version %q after update, got %q", newer, got)
	}

	if got := DiscoverClaudeDesktopExeIn("", ""); got != "" {
		t.Fatalf("empty search roots must return empty path, got %q", got)
	}
}
