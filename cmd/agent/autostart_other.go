//go:build !linux

package main

func maybeInstallAgentService(cfgPath, modeFlag string, debugFlag bool) bool {
	return false
}
