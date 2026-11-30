package diagnostics

import (
	"context"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeTimeoutIsUnconfirmedInVerdict(t *testing.T) {
	timeout := &url.Error{Op: "Get", Err: context.DeadlineExceeded}
	api := buildAPIReading(true, 0, 0, timeout)
	if api.Value != "无法确认" || api.Detail != "请求超时" || api.Severity != "unconfirmed" {
		t.Fatalf("API timeout should be unconfirmed: %+v", api)
	}
	if !probeTimedOut(&net.DNSError{IsTimeout: true}) || probeTimedOut(&net.DNSError{IsNotFound: true}) {
		t.Fatal("DNS timeout and a negative answer must remain distinct")
	}
	verdict := buildVerdict(true, "测试路径", []Reading{api, buildAPIReading(true, 401, 1, nil)})
	if verdict.Level != "caution" || verdict.UnconfirmedCount != 1 || verdict.DangerCount != 0 ||
		verdict.OKCount != 1 || !strings.Contains(verdict.Summary, "无法确认 1 项") {
		t.Fatalf("incomplete result must not render an all-clear verdict: %+v", verdict)
	}
}

func TestGuardSettingsRecoveryKeepsBackupWhenSettingsAreUnreadable(t *testing.T) {
	home, stateDir := t.TempDir(), t.TempDir()
	if err := ApplyGuardSettings(home, stateDir, 17911, 7897, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ClaudeSettingsPath(home), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreGuardSettings(home, stateDir); err == nil {
		t.Fatal("restoring a damaged settings file should report the error")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "claude-settings-backup.json")); err != nil {
		t.Fatalf("failed restoration discarded the original backup: %v", err)
	}
}
