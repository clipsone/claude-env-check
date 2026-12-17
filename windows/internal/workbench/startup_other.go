//go:build !windows

package workbench

import "os"

func IsAutoStartEnabled() bool { return false }

func SetAutoStartEnabled(enabled bool) error { return nil }

func OpenURL(u string) {}

func fileOrAliasExists(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}
