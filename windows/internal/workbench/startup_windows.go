//go:build windows

package workbench

import (
	"os"
	"os/exec"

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
