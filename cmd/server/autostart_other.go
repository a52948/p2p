//go:build !linux

package main

func maybeInstallSystemdService(cfg ServerConfig, cfgPath string) bool {
	return false
}
