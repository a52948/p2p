//go:build !linux

package main

func maybeGuidedSetup(cfgPath string) bool {
	return false
}

func maybeInstallAgentService(cfgPath, modeFlag string, debugFlag bool) bool {
	return false
}

func uninstallAgent(cfgPath string) {
	println("-u / -uninstall 仅用于 Linux 系统服务卸载。")
}
