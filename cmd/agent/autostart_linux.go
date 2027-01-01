//go:build linux

package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const agentServiceName = "df5c-p2p-agent"
const agentServicePath = "/etc/systemd/system/" + agentServiceName + ".service"

func isInteractiveTTY() bool {
	if os.Getenv("INVOCATION_ID") != "" {
		return false
	}
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// maybeInstallAgentService prompts interactive Linux users once to install
// the agent as a systemd service enabled on boot.
func maybeInstallAgentService(cfgPath, modeFlag string, debugFlag bool) bool {
	if !isInteractiveTTY() {
		return false
	}
	if _, err := os.Stat(agentServicePath); err == nil {
		return false
	}
	if os.Geteuid() != 0 {
		return false
	}

	fmt.Printf("\n是否将 DF-5C P2P 客户端安装为系统服务并加入开机自启? [y/N]: ")
	reader := bufio.NewReader(os.Stdin)
	line, _ := reader.ReadString('\n')
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans != "y" && ans != "yes" {
		return false
	}

	exePath, err := os.Executable()
	if err != nil {
		log.Printf("[SERVICE] get executable path failed: %v", err)
		return false
	}
	if realExe, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = realExe
	}
	workDir := filepath.Dir(exePath)

	absCfg := cfgPath
	if abs, err := filepath.Abs(cfgPath); err == nil {
		absCfg = abs
	}

	args := []string{exePath, "-config", absCfg}
	if modeFlag != "" {
		args = append(args, "-mode", modeFlag)
	}
	if debugFlag {
		args = append(args, "-debug")
	}

	unit := fmt.Sprintf(`[Unit]
Description=DF-5C P2P Client Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
ExecStart=%s
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`, workDir, strings.Join(args, " "))

	if err := os.WriteFile(agentServicePath, []byte(unit), 0644); err != nil {
		log.Printf("[SERVICE] write %s failed: %v", agentServicePath, err)
		return false
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		log.Printf("[SERVICE] systemctl daemon-reload failed: %v (%s)", err, string(out))
		return false
	}
	if out, err := exec.Command("systemctl", "enable", "--now", agentServiceName).CombinedOutput(); err != nil {
		log.Printf("[SERVICE] systemctl enable --now failed: %v (%s)", err, string(out))
		return false
	}

	fmt.Printf("已安装并启动开机自启服务: %s\n", agentServiceName)
	fmt.Printf("常用命令: systemctl status %s | journalctl -u %s -f\n", agentServiceName, agentServiceName)
	return true
}
