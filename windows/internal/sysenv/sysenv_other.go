//go:build !windows

package sysenv

import (
	"os"
	"os/exec"
	"runtime"
)

func ReadSystemProxy() SystemProxyConfig {
	return ParseEnvProxy(os.Getenv)
}

func ReadSystemDNS() []string {
	return nil
}

func ListLoopbackTCPListeners() []TCPListener {
	return nil
}

func IsProcessRunningByName(exeNames ...string) bool {
	return false
}

func FindProcessImagePaths(exeNames ...string) []string {
	return nil
}

func FindAppxPackagesByFamily(familyNames ...string) []AppxPackageInfo {
	return nil
}

func ReadPlatformInfo() PlatformInfo {
	return PlatformInfo{
		OSName:    runtime.GOOS,
		OSVersion: runtime.GOARCH,
		Language:  os.Getenv("LANG"),
		Locale:    os.Getenv("LC_ALL"),
	}
}

func ReadRegistryEnvOverrides(keys []string) []EnvOverride {
	return nil
}

func HideCmdWindow(cmd *exec.Cmd) {}

func ReadAutoStart(valueName string) bool {
	return false
}

func WriteAutoStart(valueName string, enabled bool, exePath string) error {
	return nil
}
