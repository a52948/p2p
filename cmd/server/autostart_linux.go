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

const serverServiceName = "df5c-p2p-server"
const serverServicePath = "/etc/systemd/system/" + serverServiceName + ".service"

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

// maybeInstallSystemdService prompts interactive Linux users once to install
// the server as a systemd service enabled on boot. Returns true if the service
// was installed and started (caller should exit to avoid port conflict).
func maybeInstallSystemdService(cfg ServerConfig, cfgPath string) bool {
	if !isInteractiveTTY() {
		return false
	}
	if _, err := os.Stat(serverServicePath); err == nil {
		return false
	}
	if os.Geteuid() != 0 {
		return false
	}

	fmt.Printf("\n是否将 DF-5C P2P 服务端安装为系统服务并加入开机自启? [y/N]: ")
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

	args := []string{exePath}
	if cfgPath != "" {
		if abs, err := filepath.Abs(cfgPath); err == nil {
			cfgPath = abs
		}
		args = append(args, "-config", cfgPath)
	} else {
		if cfg.Addr != "" {
			args = append(args, "-addr", cfg.Addr)
		}
		if cfg.StateFile != "" {
			stateAbs := cfg.StateFile
			if abs, err := filepath.Abs(stateAbs); err == nil {
				stateAbs = abs
			}
			args = append(args, "-state", stateAbs)
		} else {
			args = append(args, "-state", "")
		}
		if cfg.Token != "" {
			args = append(args, "-token", cfg.Token)
		}
		if cfg.CertFile != "" {
			if abs, err := filepath.Abs(cfg.CertFile); err == nil {
				cfg.CertFile = abs
			}
			args = append(args, "-cert", cfg.CertFile)
		}
		if cfg.KeyFile != "" {
			if abs, err := filepath.Abs(cfg.KeyFile); err == nil {
				cfg.KeyFile = abs
			}
			args = append(args, "-key", cfg.KeyFile)
		}
	}

	execLine := strings.Join(args, " ")
	unit := fmt.Sprintf(`[Unit]
Description=DF-5C P2P Server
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
`, workDir, execLine)

	if err := os.WriteFile(serverServicePath, []byte(unit), 0644); err != nil {
		log.Printf("[SERVICE] write %s failed: %v", serverServicePath, err)
		return false
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		log.Printf("[SERVICE] systemctl daemon-reload failed: %v (%s)", err, string(out))
		return false
	}
	if out, err := exec.Command("systemctl", "enable", "--now", serverServiceName).CombinedOutput(); err != nil {
		log.Printf("[SERVICE] systemctl enable --now failed: %v (%s)", err, string(out))
		return false
	}

	fmt.Printf("已安装并启动开机自启服务: %s\n", serverServiceName)
	fmt.Printf("常用命令: systemctl status %s | journalctl -u %s -f\n", serverServiceName, serverServiceName)
	return true
}
