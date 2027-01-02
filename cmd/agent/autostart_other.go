//go:build !linux

package main

func maybeGuidedSetup(cfgPath string) bool {
	return false
}

func maybeInstallAgentService(cfgPath, modeFlag string, debugFlag bool) bool {
	return false
}
