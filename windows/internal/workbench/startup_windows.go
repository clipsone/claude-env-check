//go:build windows

package workbench

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"github.com/clipsone/claude-env-check/windows/internal/sysenv"
)

const runValueName = "ClaudeEnvCheck"

func IsAutoStartEnabled() bool {
	return sysenv.ReadAutoStart(runValueName)
}

func SetAutoStartEnabled(enabled bool) error {
	if !enabled {
		return sysenv.WriteAutoStart(runValueName, false, "")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return sysenv.WriteAutoStart(runValueName, true, exe)
}

func OpenURL(u string) {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	sysenv.HideCmdWindow(cmd)
	_ = cmd.Start()
}

func fileOrAliasExists(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Stat(path)
	if err == nil {
		return !fi.IsDir()
	}
	// ERROR_CANT_ACCESS_FILE (1920) can occur on IO_REPARSE_TAG_APPEXECLINK stubs in WindowsApps.
	if errors.Is(err, syscall.Errno(1920)) {
		lfi, lerr := os.Lstat(path)
		return lerr == nil && !lfi.IsDir()
	}
	return false
}
