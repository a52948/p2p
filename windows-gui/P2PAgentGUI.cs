using System;
using Microsoft.Win32;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

namespace P2PWGAgentGUI
{
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            bool autoStart = false;
            if (args != null)
            {
                foreach (var a in args)
                {
                    if (string.Equals(a, "--autostart", StringComparison.OrdinalIgnoreCase)) autoStart = true;
                }
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm(autoStart));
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
        private CheckBox chkAutoStart;
        private const string RunRegPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string RunRegName = "DF-5C P2P";
        private ComboBox cmbMode;
        private Button btnToggle;
        private Button btnSave;
        private Button btnClearLog;
        private Button btnScanPorts;
        private Label lblStatus;
        private ListView lvPeers;
        private ContextMenuStrip peerMenu;
        private TextBox txtLogs;
        private string lastSshUser = "root";
        private readonly Dictionary<string, string> openPortsCache = new Dictionary<string, string>();
        private static readonly int[] CommonPorts = new[] { 22, 80, 443, 445, 3389, 5900, 8080, 8443 };

        private NotifyIcon trayIcon;
        private ContextMenuStrip trayMenu;
        private ToolStripMenuItem trayToggleItem;

        private Process agentProc;
        private bool isExiting = false;
        private readonly string appDir;
        private readonly string configPath;
        private readonly string agentExePath;

        public MainForm(bool launchedAtStartup)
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
            chkAutoStart.Checked = IsAutoStartEnabled();
            if (launchedAtStartup)
            {
                Load += (s, e) =>
                {
                    Hide();
                    StartAgent();
                };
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
            Text = "DF-5C P2P";
            Size = new Size(680, 714);
            MinimumSize = new Size(620, 580);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Regular);
            Icon = SystemIcons.Shield;

            var lblHint = new Label
            {
                Text = "请确保同目录有 p2p-agent-windows-amd64.exe 和 wintun.dll，并以管理员身份运行。关闭窗口会自动缩小到右下角托盘。",
                Location = new Point(16, 12),
                Size = new Size(630, 40),
                ForeColor = Color.FromArgb(70, 80, 95)
            };
            Controls.Add(lblHint);

            int y = 60;
            int labelW = 135;
            int inputX = 158;
            int inputW = 485;
            int rowH = 34;

            txtServerUrl = AddRow("中心节点 URL:", y, labelW, inputX, inputW); y += rowH;
            txtNetwork   = AddRow("Network ID:", y, labelW, inputX, inputW); y += rowH;
            txtNodeId    = AddRow("本机 Node ID:", y, labelW, inputX, inputW); y += rowH;
            txtToken     = AddRow("认证 Token:", y, labelW, inputX, inputW); txtToken.UseSystemPasswordChar = true; y += rowH;
            txtPsk       = AddRow("混淆密钥 (obfs_psk):", y, labelW, inputX, inputW); txtPsk.UseSystemPasswordChar = true; y += rowH;
            txtTunName   = AddRow("虚拟网卡名称:", y, labelW, inputX, inputW); y += rowH;

            var lblMode = new Label { Text = "连接模式:", Location = new Point(16, y + 3), Size = new Size(labelW, 22) };
            cmbMode = new ComboBox
            {
                Location = new Point(inputX, y),
                Size = new Size(260, 24),
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            cmbMode.Items.Add("P2P 打洞优先（默认，失败自动中继）");
            cmbMode.Items.Add("仅中继（强制走 WSS，不发 UDP）");
            cmbMode.SelectedIndex = 0;
            cmbMode.SelectedIndexChanged += (s, e) =>
            {
                if (IsAgentRunning())
                {
                    AppendLog("[GUI] 连接模式已更改，断开并重连 VPN 后生效。");
                }
            };
            Controls.Add(lblMode);
            Controls.Add(cmbMode);
            y += rowH;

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
            chkAutoStart = new CheckBox
            {
                Text = "开机自启",
                Location = new Point(530, y),
                Size = new Size(100, 24)
            };
            chkAutoStart.Click += (s, e) => SetAutoStart(chkAutoStart.Checked);
            Controls.Add(chkInsecure);
            Controls.Add(chkDebug);
            Controls.Add(chkAutoStart);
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

            btnClearLog = new Button { Text = "清空日志", Location = new Point(280, y), Size = new Size(96, 34) };
            btnClearLog.Click += (s, e) => txtLogs.Clear();

            btnScanPorts = new Button { Text = "检测选中端口", Location = new Point(388, y), Size = new Size(116, 34) };
            btnScanPorts.Click += (s, e) => ScanSelectedPeerPorts();

            Controls.Add(btnToggle);
            Controls.Add(btnSave);
            Controls.Add(btnClearLog);
            Controls.Add(btnScanPorts);
            y += 42;

            lblStatus = new Label
            {
                Text = "状态：未连接",
                Location = new Point(16, y),
                Size = new Size(628, 22),
                Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold)
            };
            Controls.Add(lblStatus);
            y += 24;

            var lblPeers = new Label
            {
                Text = "在线邻居节点（双击检测端口，点击「开放端口」列或右键可一键拉起对应程序）：",
                Location = new Point(16, y),
                Size = new Size(628, 20),
                ForeColor = Color.FromArgb(70, 80, 95)
            };
            Controls.Add(lblPeers);
            y += 22;

            lvPeers = new ListView
            {
                Location = new Point(16, y),
                Size = new Size(628, 128),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true
            };
            lvPeers.Columns.Add("节点名", 88);
            lvPeers.Columns.Add("虚拟 IP", 92);
            lvPeers.Columns.Add("模式", 58);
            lvPeers.Columns.Add("公网/直连 IP:端口", 140);
            lvPeers.Columns.Add("局域网 IP:端口", 130);
            lvPeers.Columns.Add("开放端口", 110);
            peerMenu = new ContextMenuStrip();
            lvPeers.ContextMenuStrip = peerMenu;
            lvPeers.MouseClick += LvPeers_MouseClick;
            lvPeers.MouseDown += (s, e) =>
            {
                if (e.Button == MouseButtons.Right)
                {
                    var hit = lvPeers.HitTest(e.Location);
                    if (hit.Item != null)
                    {
                        hit.Item.Selected = true;
                        BuildPeerContextMenu(hit.Item);
                    }
                }
            };
            lvPeers.DoubleClick += (s, e) => ScanSelectedPeerPorts();
            Controls.Add(lvPeers);
            y += 136;

            txtLogs = new TextBox
            {
                Location = new Point(16, y),
                Size = new Size(628, Height - y - 55),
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
                Text = "DF-5C P2P - 未连接",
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
                trayIcon.ShowBalloonTip(1500, "DF-5C P2P", "已缩小到系统托盘后台运行，双击图标可恢复界面。", ToolTipIcon.Info);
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
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8
                };
                agentProc = new Process { StartInfo = psi, EnableRaisingEvents = true };
                agentProc.OutputDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) HandleAgentLine(e.Data); };
                agentProc.ErrorDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) HandleAgentLine(e.Data); };
                agentProc.Exited += (s, e) =>
                {
                    AppendLog("[GUI] VPN 进程已退出");
                    SafeInvoke(() => UpdateRunningState(false));
                };
                agentProc.Start();
                agentProc.BeginOutputReadLine();
                agentProc.BeginErrorReadLine();
                UpdateRunningState(true);
                AppendLog("[GUI] 正在启动 DF-5C P2P...");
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
                SafeInvoke(() => { lvPeers.Items.Clear(); });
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
                trayIcon.Text = "DF-5C P2P - 运行中";
            }
            else
            {
                lblStatus.Text = "状态：未连接";
                lblStatus.ForeColor = Color.FromArgb(100, 116, 139);
                btnToggle.Text = "连接 VPN";
                btnToggle.BackColor = Color.FromArgb(37, 99, 235);
                trayToggleItem.Text = "连接 VPN";
                trayIcon.Text = "DF-5C P2P - 未连接";
            }
        }

        private void HandleAgentLine(string line)
        {
            int idx = line.IndexOf("[PEERLIST] ");
            if (idx >= 0)
            {
                string json = line.Substring(idx + "[PEERLIST] ".Length).Trim();
                SafeInvoke(() => UpdatePeersList(json));
                return;
            }
            AppendLog(line);
        }

        private void UpdatePeersList(string json)
        {
            string selectedId = lvPeers.SelectedItems.Count > 0 ? lvPeers.SelectedItems[0].Text : null;
            var objMatches = Regex.Matches(json, @"\{[^\{\}]*\}");
            lvPeers.BeginUpdate();
            lvPeers.Items.Clear();
            foreach (Match m in objMatches)
            {
                string obj = m.Value;
                string id = ExtractJsonString(obj, "id", "");
                if (string.IsNullOrEmpty(id)) continue;
                string vip = ExtractJsonString(obj, "vip", "");
                string mode = ExtractJsonString(obj, "mode", "RELAY");
                string direct = ExtractJsonString(obj, "direct_addr", "");
                string stun = ExtractJsonString(obj, "stun_addr", "");
                string pubAddr = !string.IsNullOrEmpty(direct) ? direct : stun;

                string lanText = "";
                var lanMatch = Regex.Match(obj, "\"lan_addrs\"\\s*:\\s*\\[(.*?)\\]");
                if (lanMatch.Success)
                {
                    var items = new List<string>();
                    foreach (Match lm in Regex.Matches(lanMatch.Groups[1].Value, "\"([^\"]+)\""))
                    {
                        items.Add(lm.Groups[1].Value);
                    }
                    lanText = string.Join(", ", items.ToArray());
                }

                string ports = openPortsCache.ContainsKey(vip) ? openPortsCache[vip] : "未检测";
                var lvi = new ListViewItem(new[] { id, vip, mode, pubAddr, lanText, ports });
                if (selectedId != null && id == selectedId) lvi.Selected = true;
                lvPeers.Items.Add(lvi);
            }
            lvPeers.EndUpdate();
        }

        private void ScanSelectedPeerPorts()
        {
            if (lvPeers.SelectedItems.Count == 0)
            {
                MessageBox.Show("请先在「在线邻居节点」列表中选中一个节点。", "未选中邻居", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string id = lvPeers.SelectedItems[0].SubItems[0].Text;
            string vip = lvPeers.SelectedItems[0].SubItems[1].Text;
            if (string.IsNullOrEmpty(vip)) return;

            openPortsCache[vip] = "检测中...";
            lvPeers.SelectedItems[0].SubItems[5].Text = "检测中...";
            AppendLog("[GUI] 开始探测邻居 " + id + " (" + vip + ") 常用 TCP 端口...");

            ThreadPool.QueueUserWorkItem(_ =>
            {
                var found = new List<string>();
                foreach (int port in CommonPorts)
                {
                    try
                    {
                        using (var client = new TcpClient())
                        {
                            var ar = client.BeginConnect(vip, port, null, null);
                            if (ar.AsyncWaitHandle.WaitOne(500) && client.Connected)
                            {
                                client.EndConnect(ar);
                                found.Add(port.ToString());
                            }
                        }
                    }
                    catch { }
                }
                string result = found.Count > 0 ? string.Join(",", found.ToArray()) : "无常用开放";
                SafeInvoke(() =>
                {
                    openPortsCache[vip] = result;
                    foreach (ListViewItem item in lvPeers.Items)
                    {
                        if (item.SubItems[1].Text == vip) item.SubItems[5].Text = result;
                    }
                    AppendLog("[GUI] 邻居 " + id + " (" + vip + ") 开放端口: " + result);
                });
            });
        }

        private void LvPeers_MouseClick(object sender, MouseEventArgs e)
        {
            if (e.Button != MouseButtons.Left) return;
            var hit = lvPeers.HitTest(e.Location);
            if (hit.Item == null || hit.SubItem == null) return;
            int colIdx = hit.Item.SubItems.IndexOf(hit.SubItem);
            if (colIdx == 5)
            {
                hit.Item.Selected = true;
                BuildPeerContextMenu(hit.Item);
                peerMenu.Show(lvPeers, e.Location);
            }
        }

        private void BuildPeerContextMenu(ListViewItem item)
        {
            peerMenu.Items.Clear();
            string id = item.SubItems[0].Text;
            string vip = item.SubItems[1].Text;
            string portsText = item.SubItems[5].Text;

            var scanItem = new ToolStripMenuItem("检测 " + id + " 常用端口");
            scanItem.Click += (s, e) => ScanSelectedPeerPorts();
            peerMenu.Items.Add(scanItem);

            var relayItem = new ToolStripMenuItem("切换 " + id + " 为中继（秒切并通知对端）");
            relayItem.Click += (s, e) => SendPeerMode(id, "relay");
            var p2pItem = new ToolStripMenuItem("恢复 " + id + " 为 P2P 直连");
            p2pItem.Click += (s, e) => SendPeerMode(id, "p2p");
            peerMenu.Items.Add(new ToolStripSeparator());
            peerMenu.Items.Add(relayItem);
            peerMenu.Items.Add(p2pItem);

            var openList = new List<int>();
            foreach (var part in portsText.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int p;
                if (int.TryParse(part.Trim(), out p)) openList.Add(p);
            }

            if (openList.Count > 0)
            {
                peerMenu.Items.Add(new ToolStripSeparator());
                foreach (int port in openList)
                {
                    int pCopy = port;
                    var mi = new ToolStripMenuItem("连接 " + pCopy + " (" + GetPortLabel(pCopy) + ")");
                    mi.Click += (s, e) => LaunchForPort(vip, pCopy);
                    peerMenu.Items.Add(mi);
                }
            }
        }

        private static string GetPortLabel(int port)
        {
            switch (port)
            {
                case 22: return "SSH";
                case 80: return "HTTP";
                case 443: return "HTTPS";
                case 445: return "SMB 文件共享";
                case 3389: return "RDP 远程桌面";
                case 5900: return "VNC";
                case 8080: return "HTTP";
                case 8443: return "HTTPS";
                default: return "TCP";
            }
        }

        private string PromptSshUser()
        {
            using (var dlg = new Form())
            {
                dlg.Text = "SSH 登录用户名";
                dlg.Size = new Size(300, 145);
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;

                var lbl = new Label { Text = "请输入用户名（留空直接执行 ssh IP）:", Left = 14, Top = 14, Width = 260 };
                var tb = new TextBox { Text = lastSshUser, Left = 14, Top = 38, Width = 256 };
                var ok = new Button { Text = "连接", Left = 104, Top = 70, Width = 78, DialogResult = DialogResult.OK };
                var cancel = new Button { Text = "取消", Left = 192, Top = 70, Width = 78, DialogResult = DialogResult.Cancel };
                dlg.Controls.AddRange(new Control[] { lbl, tb, ok, cancel });
                dlg.AcceptButton = ok;
                dlg.CancelButton = cancel;

                if (dlg.ShowDialog(this) != DialogResult.OK) return null;
                lastSshUser = tb.Text.Trim();
                return lastSshUser;
            }
        }

        private void LaunchForPort(string vip, int port)
        {
            try
            {
                switch (port)
                {
                    case 3389:
                        Process.Start("mstsc.exe", "/v:" + vip);
                        AppendLog("[GUI] 已拉起远程桌面: " + vip);
                        break;
                    case 22:
                        string user = PromptSshUser();
                        if (user == null) return;
                        string target = string.IsNullOrEmpty(user) ? vip : (user + "@" + vip);
                        try
                        {
                            Process.Start(new ProcessStartInfo("ssh://" + target) { UseShellExecute = true });
                            AppendLog("[GUI] 已拉起默认 SSH 程序: " + target);
                        }
                        catch
                        {
                            Process.Start(new ProcessStartInfo("cmd.exe", "/k ssh " + target) { UseShellExecute = true });
                            AppendLog("[GUI] 未找到默认 SSH 程序，已拉起 cmd 执行: ssh " + target);
                        }
                        break;
                    case 445:
                        Process.Start("explorer.exe", "\\" + vip);
                        AppendLog("[GUI] 已打开共享目录: \\" + vip);
                        break;
                    case 80:
                        Process.Start(new ProcessStartInfo("http://" + vip) { UseShellExecute = true });
                        AppendLog("[GUI] 已在浏览器打开: http://" + vip);
                        break;
                    case 8080:
                        Process.Start(new ProcessStartInfo("http://" + vip + ":8080") { UseShellExecute = true });
                        AppendLog("[GUI] 已在浏览器打开: http://" + vip + ":8080");
                        break;
                    case 443:
                        Process.Start(new ProcessStartInfo("https://" + vip) { UseShellExecute = true });
                        AppendLog("[GUI] 已在浏览器打开: https://" + vip);
                        break;
                    case 8443:
                        Process.Start(new ProcessStartInfo("https://" + vip + ":8443") { UseShellExecute = true });
                        AppendLog("[GUI] 已在浏览器打开: https://" + vip + ":8443");
                        break;
                    case 5900:
                        Process.Start(new ProcessStartInfo("vnc://" + vip + ":5900") { UseShellExecute = true });
                        AppendLog("[GUI] 已尝试拉起 VNC: vnc://" + vip + ":5900");
                        break;
                    default:
                        Process.Start(new ProcessStartInfo("cmd.exe", "/k telnet " + vip + " " + port) { UseShellExecute = true });
                        break;
                }
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 拉起端口 " + port + " 对应程序失败: " + ex.Message);
            }
        }

        private void SendPeerMode(string peerId, string mode)
        {
            if (!IsAgentRunning())
            {
                MessageBox.Show("VPN 未运行。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try
            {
                agentProc.StandardInput.WriteLine("MODE " + peerId + " " + mode);
                agentProc.StandardInput.Flush();
                AppendLog("[GUI] 已请求将邻居 " + peerId + " 切换为 " + mode.ToUpper() + " 模式（并通知对端）");
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 发送模式切换指令失败: " + ex.Message);
            }
        }

        private static bool IsAutoStartEnabled()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(RunRegPath, false))
                {
                    return key != null && key.GetValue(RunRegName) != null;
                }
            }
            catch { return false; }
        }

        private void SetAutoStart(bool enable)
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(RunRegPath, true))
                {
                    if (key == null) return;
                    if (enable)
                    {
                        string exe = Application.ExecutablePath;
                        key.SetValue(RunRegName, "\"" + exe + "\" --autostart");
                        AppendLog("[GUI] 已加入 Windows 开机自启");
                    }
                    else
                    {
                        key.DeleteValue(RunRegName, false);
                        AppendLog("[GUI] 已取消 Windows 开机自启");
                    }
                }
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 设置开机自启失败: " + ex.Message);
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
            string modeVal = (cmbMode.SelectedIndex == 1) ? "relay" : "p2p";
            sb.AppendLine("  \"mode\": \"" + modeVal + "\",");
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
                string modeVal = ExtractJsonString(json, "mode", "p2p").ToLowerInvariant();
                cmbMode.SelectedIndex = (modeVal == "relay") ? 1 : 0;
                chkDebug.Checked = Regex.IsMatch(json, "\"debug\"\\s*:\\s*true");
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 读取 agent.json 失败: " + ex.Message);
            }
        }
    }
}
