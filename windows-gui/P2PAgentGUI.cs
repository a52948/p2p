using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace P2PWGAgentGUI
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }

    public class MainForm : Form
    {
        private TextBox txtServerUrl;
        private TextBox txtNetwork;
        private TextBox txtNodeId;
        private TextBox txtToken;
        private TextBox txtPsk;
        private TextBox txtTunName;
        private CheckBox chkInsecure;
        private CheckBox chkDebug;
        private Button btnToggle;
        private Button btnSave;
        private Button btnClearLog;
        private Label lblStatus;
        private TextBox txtLogs;

        private NotifyIcon trayIcon;
        private ContextMenuStrip trayMenu;
        private ToolStripMenuItem trayToggleItem;

        private Process agentProc;
        private bool isExiting = false;
        private readonly string appDir;
        private readonly string configPath;
        private readonly string agentExePath;

        public MainForm()
        {
            appDir = AppDomain.CurrentDomain.BaseDirectory;
            configPath = Path.Combine(appDir, "agent.json");
            agentExePath = Path.Combine(appDir, "p2p-agent-windows-amd64.exe");

            InitUI();
            InitTray();
            LoadConfig();
            UpdateRunningState(false);

            if (!IsAdministrator())
            {
                AppendLog("[WARN] 当前未以管理员权限运行，创建 Wintun 虚拟网卡可能会失败。请右键「以管理员身份运行」。");
            }
        }

        private static bool IsAdministrator()
        {
            try
            {
                var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        private void InitUI()
        {
            Text = "P2P WG VPN (内嵌 WireGuard)";
            Size = new Size(560, 580);
            MinimumSize = new Size(520, 520);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Regular);
            Icon = SystemIcons.Shield;

            var lblHint = new Label
            {
                Text = "已内嵌 WireGuard，无需另装官方客户端。请确保同目录有 p2p-agent-windows-amd64.exe 和 wintun.dll，并以管理员身份运行。关闭窗口会自动缩小到右下角托盘。",
                Location = new Point(16, 12),
                Size = new Size(510, 42),
                ForeColor = Color.FromArgb(70, 80, 95)
            };
            Controls.Add(lblHint);

            int y = 60;
            int labelW = 135;
            int inputX = 158;
            int inputW = 365;
            int rowH = 34;

            txtServerUrl = AddRow("中心节点 URL:", y, labelW, inputX, inputW); y += rowH;
            txtNetwork   = AddRow("Network ID:", y, labelW, inputX, inputW); y += rowH;
            txtNodeId    = AddRow("本机 Node ID:", y, labelW, inputX, inputW); y += rowH;
            txtToken     = AddRow("认证 Token:", y, labelW, inputX, inputW); txtToken.UseSystemPasswordChar = true; y += rowH;
            txtPsk       = AddRow("混淆密钥 (obfs_psk):", y, labelW, inputX, inputW); txtPsk.UseSystemPasswordChar = true; y += rowH;
            txtTunName   = AddRow("虚拟网卡名称:", y, labelW, inputX, inputW); y += rowH;

            chkInsecure = new CheckBox
            {
                Text = "跳过 TLS 证书校验",
                Location = new Point(158, y),
                Size = new Size(165, 24)
            };
            chkDebug = new CheckBox
            {
                Text = "调试日志（显示握手详情）",
                Location = new Point(328, y),
                Size = new Size(200, 24)
            };
            chkDebug.CheckedChanged += (s, e) =>
            {
                if (IsAgentRunning())
                {
                    AppendLog("[GUI] 调试日志开关已更改，断开并重连 VPN 后生效。");
                }
            };
            Controls.Add(chkInsecure);
            Controls.Add(chkDebug);
            y += 32;

            btnToggle = new Button
            {
                Text = "连接 VPN",
                Location = new Point(16, y),
                Size = new Size(140, 34),
                BackColor = Color.FromArgb(37, 99, 235),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnToggle.Click += (s, e) => ToggleAgent();

            btnSave = new Button { Text = "保存配置", Location = new Point(168, y), Size = new Size(100, 34) };
            btnSave.Click += (s, e) => { SaveConfig(); AppendLog("[GUI] 已保存配置到 agent.json"); };

            btnClearLog = new Button { Text = "清空日志", Location = new Point(280, y), Size = new Size(100, 34) };
            btnClearLog.Click += (s, e) => txtLogs.Clear();

            Controls.Add(btnToggle);
            Controls.Add(btnSave);
            Controls.Add(btnClearLog);
            y += 42;

            lblStatus = new Label
            {
                Text = "状态：未连接",
                Location = new Point(16, y),
                Size = new Size(507, 22),
                Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold)
            };
            Controls.Add(lblStatus);
            y += 26;

            txtLogs = new TextBox
            {
                Location = new Point(16, y),
                Size = new Size(507, Height - y - 55),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(15, 23, 42),
                ForeColor = Color.FromArgb(226, 232, 240),
                Font = new Font("Consolas", 9F)
            };
            Controls.Add(txtLogs);

            FormClosing += MainForm_FormClosing;
        }

        private TextBox AddRow(string label, int y, int labelW, int inputX, int inputW)
        {
            var lbl = new Label { Text = label, Location = new Point(16, y + 3), Size = new Size(labelW, 22) };
            var tb = new TextBox { Location = new Point(inputX, y), Size = new Size(inputW, 24) };
            Controls.Add(lbl);
            Controls.Add(tb);
            return tb;
        }

        private void InitTray()
        {
            trayMenu = new ContextMenuStrip();
            var showItem = new ToolStripMenuItem("显示主界面");
            showItem.Click += (s, e) => RestoreFromTray();
            trayToggleItem = new ToolStripMenuItem("连接 VPN");
            trayToggleItem.Click += (s, e) => ToggleAgent();
            var exitItem = new ToolStripMenuItem("退出程序");
            exitItem.Click += (s, e) => ExitApp();

            trayMenu.Items.Add(showItem);
            trayMenu.Items.Add(trayToggleItem);
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add(exitItem);

            trayIcon = new NotifyIcon
            {
                Icon = SystemIcons.Shield,
                Text = "P2P WG VPN - 未连接",
                ContextMenuStrip = trayMenu,
                Visible = true
            };
            trayIcon.DoubleClick += (s, e) => RestoreFromTray();
        }

        private void MainForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            if (!isExiting && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                trayIcon.ShowBalloonTip(1500, "P2P WG VPN", "已缩小到系统托盘后台运行，双击图标可恢复界面。", ToolTipIcon.Info);
            }
            else
            {
                StopAgent();
                trayIcon.Visible = false;
            }
        }

        private void RestoreFromTray()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        private void ExitApp()
        {
            isExiting = true;
            StopAgent();
            trayIcon.Visible = false;
            Application.Exit();
        }

        private void ToggleAgent()
        {
            if (IsAgentRunning()) StopAgent();
            else StartAgent();
        }

        private bool IsAgentRunning()
        {
            try { return agentProc != null && !agentProc.HasExited; }
            catch { return false; }
        }

        private void StartAgent()
        {
            if (!File.Exists(agentExePath))
            {
                MessageBox.Show("当前目录未找到 p2p-agent-windows-amd64.exe！", "缺少核心程序", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (!File.Exists(Path.Combine(appDir, "wintun.dll")))
            {
                AppendLog("[WARN] 未在同目录发现 wintun.dll，创建虚拟网卡可能失败。");
            }
            if (string.IsNullOrWhiteSpace(txtServerUrl.Text) ||
                string.IsNullOrWhiteSpace(txtNodeId.Text) ||
                string.IsNullOrWhiteSpace(txtPsk.Text))
            {
                MessageBox.Show("请至少填写 中心节点 URL、本机 Node ID 和 混淆密钥 (obfs_psk)。", "参数不完整", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            SaveConfig();
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = agentExePath,
                    Arguments = "-config \"" + configPath + "\"",
                    WorkingDirectory = appDir,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8
                };
                agentProc = new Process { StartInfo = psi, EnableRaisingEvents = true };
                agentProc.OutputDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) AppendLog(e.Data); };
                agentProc.ErrorDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) AppendLog(e.Data); };
                agentProc.Exited += (s, e) =>
                {
                    AppendLog("[GUI] VPN 进程已退出");
                    SafeInvoke(() => UpdateRunningState(false));
                };
                agentProc.Start();
                agentProc.BeginOutputReadLine();
                agentProc.BeginErrorReadLine();
                UpdateRunningState(true);
                AppendLog("[GUI] 正在启动内嵌 WireGuard...");
            }
            catch (Exception ex)
            {
                AppendLog("[ERROR] 启动失败: " + ex.Message);
                UpdateRunningState(false);
            }
        }

        private void StopAgent()
        {
            try
            {
                if (agentProc != null && !agentProc.HasExited)
                {
                    agentProc.Kill();
                    agentProc.WaitForExit(2000);
                }
            }
            catch { }
            finally
            {
                agentProc = null;
                UpdateRunningState(false);
            }
        }

        private void UpdateRunningState(bool running)
        {
            if (running)
            {
                lblStatus.Text = "状态：运行中";
                lblStatus.ForeColor = Color.FromArgb(22, 163, 74);
                btnToggle.Text = "断开 VPN";
                btnToggle.BackColor = Color.FromArgb(220, 38, 38);
                trayToggleItem.Text = "断开 VPN";
                trayIcon.Text = "P2P WG VPN - 运行中";
            }
            else
            {
                lblStatus.Text = "状态：未连接";
                lblStatus.ForeColor = Color.FromArgb(100, 116, 139);
                btnToggle.Text = "连接 VPN";
                btnToggle.BackColor = Color.FromArgb(37, 99, 235);
                trayToggleItem.Text = "连接 VPN";
                trayIcon.Text = "P2P WG VPN - 未连接";
            }
        }

        private void AppendLog(string line)
        {
            SafeInvoke(() =>
            {
                if (txtLogs.TextLength > 24000) txtLogs.Text = txtLogs.Text.Substring(12000);
                txtLogs.AppendText(line + Environment.NewLine);
            });
        }

        private void SafeInvoke(Action action)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try { BeginInvoke(action); } catch { }
        }

        private static string EscJson(string s)
        {
            if (s == null) return "";
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", "");
        }

        private void SaveConfig()
        {
            string server = txtServerUrl.Text.Trim();
            string network = string.IsNullOrWhiteSpace(txtNetwork.Text) ? "my-lan" : txtNetwork.Text.Trim();
            string nodeId = txtNodeId.Text.Trim();
            string token = txtToken.Text.Trim();
            string psk = txtPsk.Text.Trim();
            string tunName = string.IsNullOrWhiteSpace(txtTunName.Text) ? "p2pwg0" : txtTunName.Text.Trim();

            var sb = new StringBuilder();
            sb.AppendLine("{");
            sb.AppendLine("  \"server_url\": \"" + EscJson(server) + "\",");
            sb.AppendLine("  \"network\": \"" + EscJson(network) + "\",");
            sb.AppendLine("  \"node_id\": \"" + EscJson(nodeId) + "\",");
            sb.AppendLine("  \"token\": \"" + EscJson(token) + "\",");
            sb.AppendLine("  \"obfs_psk\": \"" + EscJson(psk) + "\",");
            sb.AppendLine("  \"tun_name\": \"" + EscJson(tunName) + "\",");
            sb.AppendLine("  \"udp_bind_addr\": \"0.0.0.0:0\",");
            sb.AppendLine("  \"stun_servers\": [");
            sb.AppendLine("    \"stun.miwifi.com:3478\",");
            sb.AppendLine("    \"stun.chat.bilibili.com:3478\",");
            sb.AppendLine("    \"stun.cloudflare.com:3478\",");
            sb.AppendLine("    \"stun.l.google.com:19302\"");
            sb.AppendLine("  ],");
            sb.AppendLine("  \"insecure_skip_verify\": " + (chkInsecure.Checked ? "true" : "false") + ",");
            sb.AppendLine("  \"debug\": " + (chkDebug.Checked ? "true" : "false"));
            sb.AppendLine("}");
            File.WriteAllText(configPath, sb.ToString(), new UTF8Encoding(false));
        }

        private static string ExtractJsonString(string json, string key, string defVal)
        {
            var m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"])*)\"");
            if (!m.Success) return defVal;
            return m.Groups[1].Value.Replace("\\\"", "\"").Replace("\\\\", "\\");
        }

        private void LoadConfig()
        {
            txtServerUrl.Text = "https://vpn.example.com";
            txtNetwork.Text = "my-lan";
            txtNodeId.Text = "win-1";
            txtTunName.Text = "p2pwg0";

            if (!File.Exists(configPath)) return;
            try
            {
                string json = File.ReadAllText(configPath, Encoding.UTF8);
                txtServerUrl.Text = ExtractJsonString(json, "server_url", txtServerUrl.Text);
                txtNetwork.Text = ExtractJsonString(json, "network", txtNetwork.Text);
                txtNodeId.Text = ExtractJsonString(json, "node_id", txtNodeId.Text);
                txtToken.Text = ExtractJsonString(json, "token", "");
                txtPsk.Text = ExtractJsonString(json, "obfs_psk", "");
                txtTunName.Text = ExtractJsonString(json, "tun_name", txtTunName.Text);
                chkInsecure.Checked = Regex.IsMatch(json, "\"insecure_skip_verify\"\\s*:\\s*true");
                chkDebug.Checked = Regex.IsMatch(json, "\"debug\"\\s*:\\s*true");
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 读取 agent.json 失败: " + ex.Message);
            }
        }
    }
}
