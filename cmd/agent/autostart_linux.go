//go:build linux

package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const agentServiceName = "df5c-p2p"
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

func promptLine(r *bufio.Reader, label, defVal string, required bool) string {
	for {
		if defVal != "" {
			fmt.Printf("%s [%s]: ", label, defVal)
		} else {
			fmt.Printf("%s: ", label)
		}
		line, _ := r.ReadString('\n')
		v := strings.TrimSpace(line)
		if v == "" {
			v = defVal
		}
		if required && v == "" {
			fmt.Println("  此项不能为空，请重新输入。")
			continue
		}
		return v
	}
}

func promptYesNo(r *bufio.Reader, label string, defYes bool) bool {
	hint := "[y/N]"
	if defYes {
		hint = "[Y/n]"
	}
	fmt.Printf("%s %s: ", label, hint)
	line, _ := r.ReadString('\n')
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans == "" {
		return defYes
	}
	return ans == "y" || ans == "yes"
}

// maybeGuidedSetup runs an interactive setup wizard when cfgPath doesn't exist on Linux.
func maybeGuidedSetup(cfgPath string) bool {
	if !isInteractiveTTY() {
		return false
	}

	r := bufio.NewReader(os.Stdin)
	var rb [3]byte
	_, _ = rand.Read(rb[:])
	defNode := "linux-" + hex.EncodeToString(rb[:])

	fmt.Println("\n=== DF-5C P2P Linux 客户端引导式配置 ===")
	fmt.Printf("未找到配置文件 %s，请按提示输入必要参数：\n\n", cfgPath)

	serverURL := promptLine(r, "中心节点 URL（如 https://vpn.example.com）", "", true)
	network := promptLine(r, "Network ID", "my-lan", true)
	nodeID := promptLine(r, "本机 Node ID", defNode, true)
	token := promptLine(r, "认证 Token（可留空）", "", false)
	obfsPSK := promptLine(r, "混淆密钥 (obfs_psk)", "", true)
	mode := strings.ToLower(promptLine(r, "连接模式 (p2p / relay)", "p2p", true))
	if mode != "relay" {
		mode = "p2p"
	}
	insecure := promptYesNo(r, "跳过 TLS 证书校验?", false)

	cfg := AgentConfig{
		ServerURL:          serverURL,
		Network:            network,
		NodeID:             nodeID,
		Token:              token,
		ObfsPSK:            obfsPSK,
		TUNName:            defaultTUNName,
		UDPBindAddr:        "0.0.0.0:0",
		InsecureSkipVerify: insecure,
		Mode:               mode,
	}

	// Detect desktop environment and let user manually choose desktop or headless Web Terminal mode
	disp, _ := detectLinuxX11Display()
	defMode := "2"
	if disp != "" {
		fmt.Printf("\n环境检测：检测到图形桌面环境 (X11: %s)\n", disp)
		defMode = "1"
	} else {
		fmt.Println("\n环境检测：未检测到图形桌面环境（无桌面服务器）")
	}
	if promptYesNo(r, "是否开启内置远程被控（浏览器访问虚拟 IP:端口）?", true) {
		fmt.Println("  1) 桌面模式（远程桌面图形画面控制）")
		fmt.Println("  2) 无桌面模式（Web Terminal 网页终端 + 文件上传）")
		choice := promptLine(r, "请选择被控模式 (1/2)", defMode, true)
		rdpMode := "terminal"
		if choice == "1" {
			rdpMode = "desktop"
		}
		pwd := promptLine(r, "被控密码（用于远程连接校验）", "", true)
		portStr := promptLine(r, "远程被控端口", strconv.Itoa(defaultRDPPort), true)
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			port = defaultRDPPort
		}
		cfg.RemoteDesktopEnabled = true
		cfg.RemoteDesktopMode = rdpMode
		cfg.RemoteDesktopPassword = pwd
		cfg.RemoteDesktopPort = port
	}

	if dir := filepath.Dir(cfgPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0700)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		fmt.Printf("生成配置失败: %v\n", err)
		return false
	}
	if err := os.WriteFile(cfgPath, data, 0600); err != nil {
		fmt.Printf("写入配置 %s 失败: %v\n", cfgPath, err)
		return false
	}
	fmt.Printf("\n已保存配置到: %s (权限 0600)\n", cfgPath)
	return true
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
		fmt.Println("\n提示: 使用 sudo 运行可将其安装为系统服务并开机自启。")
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
Environment=HOME=/root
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

// uninstallAgent stops/removes the systemd service, deletes config, and removes the binary itself.
func uninstallAgent(cfgPath string) {
	exePath, err := os.Executable()
	if err == nil {
		if realExe, rerr := filepath.EvalSymlinks(exePath); rerr == nil {
			exePath = realExe
		}
	}
	if _, serr := os.Stat(agentServicePath); serr == nil && os.Geteuid() != 0 {
		fmt.Printf("检测到系统服务 %s，请使用 root 权限执行: sudo %s -u\n", agentServiceName, exePath)
		return
	}

	fmt.Println("正在卸载 DF-5C P2P 客户端...")
	if os.Geteuid() == 0 {
		_ = exec.Command("systemctl", "disable", "--now", agentServiceName).Run()
		if err := os.Remove(agentServicePath); err == nil {
			fmt.Printf("已删除服务文件: %s\n", agentServicePath)
		} else if !os.IsNotExist(err) {
			fmt.Printf("删除服务文件失败: %v\n", err)
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
		_ = exec.Command("systemctl", "reset-failed").Run()
	}

	removedCfg := map[string]bool{}
	tryRemove := func(path string) {
		if path == "" {
			return
		}
		abs := path
		if a, aerr := filepath.Abs(path); aerr == nil {
			abs = a
		}
		if removedCfg[abs] {
			return
		}
		removedCfg[abs] = true
		if err := os.Remove(abs); err == nil {
			fmt.Printf("已删除配置: %s\n", abs)
		}
	}
	tryRemove(cfgPath)
	if exePath != "" {
		tryRemove(filepath.Join(filepath.Dir(exePath), "agent.json"))
	}

	if exePath != "" {
		if err := os.Remove(exePath); err == nil {
			fmt.Printf("已删除程序: %s\n", exePath)
		} else if !os.IsNotExist(err) {
			fmt.Printf("删除程序失败（可手动删除）: %s (%v)\n", exePath, err)
		}
	}
	fmt.Println("卸载完成。如有临时上传文件，可按需手动清理 /tmp/df5c-downloads 或 /root/Downloads。")
}
