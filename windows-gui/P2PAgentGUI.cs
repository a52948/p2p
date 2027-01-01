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
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("DF-5C P2P")]
[assembly: AssemblyProduct("DF-5C P2P")]
[assembly: AssemblyDescription("DF-5C P2P Encrypted Tunnel Client")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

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

    public class PortRule
    {
        public int Port;
        public string Protocol; // SSH, RDP, SMB, HTTP, HTTPS, VNC, TCP
        public string ExePath;  // Empty = use system default handler for Protocol
        public string Args;     // Optional template: {ip}, {port}, {user}, {target}
        public string Scope;    // Empty = global (all peers); otherwise specific node_id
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
        private Button btnPortCfg;
        private Button btnToggleConfig;
        private Panel pnlConfig;
        private SplitContainer splitMain;
        private Label lblPeers;
        private ComboBox cmbExtraPorts;
        private Button btnClearExtra;
        private string portHistoryPath;
        private bool configExpanded = true;
        private string portRulesPath;
        private readonly List<PortRule> portRules = new List<PortRule>();
        private Label lblStatus;
        private ListView lvPeers;
        private ContextMenuStrip peerMenu;
        private TextBox txtLogs;
        private string lastSshUser = "root";
        private readonly Dictionary<string, string> openPortsCache = new Dictionary<string, string>();
        private static readonly int[] CommonPorts = new int[0];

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
            portRulesPath = Path.Combine(appDir, "port-rules.ini");
            portHistoryPath = Path.Combine(appDir, "port-history.txt");
            agentExePath = Path.Combine(appDir, "p2p-agent-windows-amd64.exe");

            InitUI();
            InitTray();
            LoadConfig();
            LoadPortRules();
            LoadPortHistory();
            UpdateRunningState(false);
            bool configured = !string.IsNullOrWhiteSpace(txtServerUrl.Text)
                && txtServerUrl.Text.Trim() != "https://vpn.example.com"
                && !string.IsNullOrWhiteSpace(txtPsk.Text);
            SetConfigExpanded(!configured);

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

        private static Icon LoadAppIcon()
        {
            try
            {
                string ico = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "app.ico");
                if (File.Exists(ico)) return new Icon(ico);
                return Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Shield;
            }
            catch { return SystemIcons.Shield; }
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
            Size = new Size(760, 640);
            MinimumSize = new Size(640, 480);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Regular);
            Icon appIcon = LoadAppIcon();
            Icon = appIcon;

            // 1) Compact Top Action Bar
            var pnlTop = new Panel
            {
                Dock = DockStyle.Top,
                Height = 52,
                BackColor = Color.White,
                Padding = new Padding(12, 8, 12, 8)
            };

            btnToggle = new Button
            {
                Text = "连接 VPN",
                Location = new Point(12, 9),
                Size = new Size(106, 34),
                BackColor = Color.FromArgb(37, 99, 235),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnToggle.FlatAppearance.BorderSize = 0;
            btnToggle.Click += (s, e) => ToggleAgent();

            btnToggleConfig = new Button
            {
                Text = "配置 ▾",
                Location = new Point(126, 9),
                Size = new Size(88, 34),
                BackColor = Color.FromArgb(241, 245, 249),
                ForeColor = Color.FromArgb(30, 41, 59),
                FlatStyle = FlatStyle.Flat
            };
            btnToggleConfig.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
            btnToggleConfig.Click += (s, e) => SetConfigExpanded(!configExpanded);

            btnScanPorts = new Button
            {
                Text = "检测端口",
                Location = new Point(222, 9),
                Size = new Size(84, 34)
            };
            btnScanPorts.Click += (s, e) => ScanSelectedPeerPorts();

            btnPortCfg = new Button
            {
                Text = "端口规则",
                Location = new Point(314, 9),
                Size = new Size(84, 34)
            };
            btnPortCfg.Click += (s, e) => OpenPortRulesDialog("");

            btnClearLog = new Button
            {
                Text = "清空日志",
                Location = new Point(406, 9),
                Size = new Size(80, 34)
            };
            btnClearLog.Click += (s, e) => txtLogs.Clear();

            lblStatus = new Label
            {
                Text = "状态：未连接",
                Location = new Point(496, 16),
                Size = new Size(236, 22),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                TextAlign = ContentAlignment.MiddleRight,
                Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold),
                ForeColor = Color.FromArgb(100, 116, 139)
            };

            pnlTop.Controls.AddRange(new Control[] { btnToggle, btnToggleConfig, btnScanPorts, btnPortCfg, btnClearLog, lblStatus });

            // 2) Collapsible Configuration Panel
            pnlConfig = new Panel
            {
                Dock = DockStyle.Top,
                Height = 296,
                BackColor = Color.FromArgb(248, 250, 252),
                BorderStyle = BorderStyle.FixedSingle
            };

            var lblHint = new Label
            {
                Text = "请确保同目录有 p2p-agent-windows-amd64.exe 和 wintun.dll，并以管理员身份运行。关闭窗口自动缩小到托盘。",
                Location = new Point(14, 8),
                Size = new Size(710, 22),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                ForeColor = Color.FromArgb(71, 85, 105)
            };
            pnlConfig.Controls.Add(lblHint);

            int y = 36;
            int labelW = 135;
            int inputX = 156;
            int inputW = 556;
            int rowH = 31;

            txtServerUrl = AddRow("中心节点 URL:", y, labelW, inputX, inputW); y += rowH;
            txtNetwork   = AddRow("Network ID:", y, labelW, inputX, inputW); y += rowH;
            txtNodeId    = AddRow("本机 Node ID:", y, labelW, inputX, inputW); y += rowH;
            txtToken     = AddRow("认证 Token:", y, labelW, inputX, inputW); txtToken.UseSystemPasswordChar = true; y += rowH;
            txtPsk       = AddRow("混淆密钥 (obfs_psk):", y, labelW, inputX, inputW); txtPsk.UseSystemPasswordChar = true; y += rowH;
            txtTunName   = AddRow("虚拟网卡名称:", y, labelW, inputX, inputW); y += rowH;

            var lblMode = new Label { Text = "连接模式:", Location = new Point(14, y + 3), Size = new Size(labelW, 22) };
            cmbMode = new ComboBox
            {
                Location = new Point(inputX, y),
                Size = new Size(280, 24),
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
            pnlConfig.Controls.Add(lblMode);
            pnlConfig.Controls.Add(cmbMode);

            btnSave = new Button
            {
                Text = "保存并收起配置",
                Location = new Point(450, y - 2),
                Size = new Size(136, 28),
                BackColor = Color.FromArgb(51, 65, 85),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnSave.FlatAppearance.BorderSize = 0;
            btnSave.Click += (s, e) => { SaveConfig(); SetConfigExpanded(false); AppendLog("[GUI] 已保存配置到 agent.json"); };
            pnlConfig.Controls.Add(btnSave);
            y += rowH + 2;

            chkInsecure = new CheckBox
            {
                Text = "跳过 TLS 证书校验",
                Location = new Point(156, y),
                Size = new Size(160, 24)
            };
            chkDebug = new CheckBox
            {
                Text = "调试日志（显示握手详情）",
                Location = new Point(322, y),
                Size = new Size(196, 24)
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
                Location = new Point(526, y),
                Size = new Size(96, 24)
            };
            chkAutoStart.Click += (s, e) => SetAutoStart(chkAutoStart.Checked);
            pnlConfig.Controls.Add(chkInsecure);
            pnlConfig.Controls.Add(chkDebug);
            pnlConfig.Controls.Add(chkAutoStart);

            // 3) Main Split View: Large Neighbor Table (top) + Resizable Logs (bottom)
            splitMain = new SplitContainer
            {
                Dock = DockStyle.Fill,
                Orientation = Orientation.Horizontal,
                SplitterWidth = 6,
                Panel1MinSize = 140,
                Panel2MinSize = 80
            };

            lblPeers = new Label
            {
                Dock = DockStyle.Top,
                Height = 26,
                Text = "在线邻居节点 (0)  —  双击检测端口，点击「开放端口」列或右键一键连接 / 切换直连中继",
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(10, 0, 0, 0),
                BackColor = Color.FromArgb(241, 245, 249),
                ForeColor = Color.FromArgb(51, 65, 85),
                Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold)
            };

            lvPeers = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                BorderStyle = BorderStyle.None
            };
            lvPeers.Columns.Add("节点名", 104);
            lvPeers.Columns.Add("虚拟 IP", 104);
            lvPeers.Columns.Add("模式", 66);
            lvPeers.Columns.Add("公网/直连 IP:端口", 160);
            lvPeers.Columns.Add("局域网 IP:端口", 150);
            lvPeers.Columns.Add("开放端口", 130);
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
            var pnlExtraPort = new Panel
            {
                Dock = DockStyle.Top,
                Height = 32,
                BackColor = Color.FromArgb(248, 250, 252),
                Padding = new Padding(10, 4, 10, 4)
            };
            var lblExtra = new Label
            {
                Text = "检测端口（规则端口 + 当前输入）:",
                Location = new Point(10, 7),
                Size = new Size(242, 18),
                ForeColor = Color.FromArgb(71, 85, 105)
            };
            cmbExtraPorts = new ComboBox
            {
                Location = new Point(256, 4),
                Size = new Size(190, 24),
                DropDownStyle = ComboBoxStyle.DropDown
            };
            cmbExtraPorts.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; ScanSelectedPeerPorts(); } };

            btnClearExtra = new Button
            {
                Text = "清除",
                Location = new Point(454, 4),
                Size = new Size(56, 24)
            };
            btnClearExtra.Click += (s, e) => { cmbExtraPorts.Text = ""; cmbExtraPorts.Focus(); };

            var btnClearHist = new Button
            {
                Text = "清空记忆",
                Location = new Point(516, 4),
                Size = new Size(72, 24)
            };
            btnClearHist.Click += (s, e) =>
            {
                cmbExtraPorts.Items.Clear();
                cmbExtraPorts.Text = "";
                try { if (File.Exists(portHistoryPath)) File.Delete(portHistoryPath); } catch { }
                AppendLog("[GUI] 已清空手动端口记忆列表");
            };

            pnlExtraPort.Controls.AddRange(new Control[] { lblExtra, cmbExtraPorts, btnClearExtra, btnClearHist });

            splitMain.Panel1.Controls.Add(lvPeers);
            splitMain.Panel1.Controls.Add(pnlExtraPort);
            splitMain.Panel1.Controls.Add(lblPeers);

            var lblLogTitle = new Label
            {
                Dock = DockStyle.Top,
                Height = 22,
                Text = "运行日志",
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(10, 0, 0, 0),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(203, 213, 225),
                Font = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Bold)
            };

            txtLogs = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                BorderStyle = BorderStyle.None,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(15, 23, 42),
                ForeColor = Color.FromArgb(226, 232, 240),
                Font = new Font("Consolas", 9F)
            };
            splitMain.Panel2.Controls.Add(txtLogs);
            splitMain.Panel2.Controls.Add(lblLogTitle);

            // Docking order: Fill first, then Top panels bottom-to-top
            Controls.Add(splitMain);
            Controls.Add(pnlConfig);
            Controls.Add(pnlTop);

            Shown += (s, e) => AdjustSplitter();
            FormClosing += MainForm_FormClosing;
        }

        private void AdjustSplitter()
        {
            try
            {
                int h = splitMain.ClientSize.Height;
                if (h > splitMain.Panel1MinSize + splitMain.Panel2MinSize + 20)
                {
                    int target = (int)(h * 0.68);
                    int maxDist = h - splitMain.Panel2MinSize - splitMain.SplitterWidth;
                    if (target < splitMain.Panel1MinSize) target = splitMain.Panel1MinSize;
                    if (target > maxDist) target = maxDist;
                    splitMain.SplitterDistance = target;
                }
            }
            catch { }
        }

        private void SetConfigExpanded(bool expanded)
        {
            configExpanded = expanded;
            pnlConfig.Visible = expanded;
            btnToggleConfig.Text = expanded ? "收起配置 ▴" : "配置 ▾";
            if (IsHandleCreated) AdjustSplitter();
        }

        private TextBox AddRow(string label, int y, int labelW, int inputX, int inputW)
        {
            var lbl = new Label { Text = label, Location = new Point(14, y + 3), Size = new Size(labelW, 22) };
            var tb = new TextBox
            {
                Location = new Point(inputX, y),
                Size = new Size(inputW, 24),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            pnlConfig.Controls.Add(lbl);
            pnlConfig.Controls.Add(tb);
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
                Icon = LoadAppIcon(),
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
                SetConfigExpanded(true);
                MessageBox.Show("请至少填写 中心节点 URL、本机 Node ID 和 混淆密钥 (obfs_psk)。", "参数不完整", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            SaveConfig();
            SetConfigExpanded(false);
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
                SafeInvoke(() => { lvPeers.Items.Clear(); lblPeers.Text = "在线邻居节点 (0)  —  双击检测端口，点击「开放端口」列或右键一键连接 / 切换直连中继"; });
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
            int nidIdx = line.IndexOf("[NODEID] ");
            if (nidIdx >= 0)
            {
                string newId = line.Substring(nidIdx + "[NODEID] ".Length).Trim();
                if (!string.IsNullOrEmpty(newId))
                {
                    SafeInvoke(() =>
                    {
                        txtNodeId.Text = newId;
                        SaveConfig();
                    });
                }
                return;
            }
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
            lblPeers.Text = "在线邻居节点 (" + lvPeers.Items.Count + ")  —  双击检测端口，点击「开放端口」列或右键一键连接 / 切换直连中继";
        }

        private static List<int> ParsePortExpression(string expr)
        {
            var result = new List<int>();
            if (string.IsNullOrWhiteSpace(expr)) return result;
            foreach (var rawPart in expr.Split(new[] { ',', ';', ' ', '，' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string part = rawPart.Trim();
                int dash = part.IndexOf('-');
                if (dash > 0)
                {
                    int startP, endP;
                    if (int.TryParse(part.Substring(0, dash).Trim(), out startP) &&
                        int.TryParse(part.Substring(dash + 1).Trim(), out endP))
                    {
                        if (startP > endP) { int tmp = startP; startP = endP; endP = tmp; }
                        if (startP < 1) startP = 1;
                        if (endP > 65535) endP = 65535;
                        for (int port = startP; port <= endP && result.Count < 200; port++)
                        {
                            if (!result.Contains(port)) result.Add(port);
                        }
                    }
                }
                else
                {
                    int port;
                    if (int.TryParse(part, out port) && port >= 1 && port <= 65535 && !result.Contains(port))
                    {
                        result.Add(port);
                    }
                }
            }
            return result;
        }

        private void LoadPortHistory()
        {
            if (cmbExtraPorts == null || !File.Exists(portHistoryPath)) return;
            try
            {
                cmbExtraPorts.Items.Clear();
                foreach (var line in File.ReadAllLines(portHistoryPath, Encoding.UTF8))
                {
                    string t = line.Trim();
                    if (!string.IsNullOrEmpty(t) && !cmbExtraPorts.Items.Contains(t))
                    {
                        cmbExtraPorts.Items.Add(t);
                    }
                }
            }
            catch { }
        }

        private void RememberPortInput(string expr)
        {
            string t = (expr ?? "").Trim();
            if (string.IsNullOrEmpty(t)) return;
            try
            {
                var list = new List<string> { t };
                foreach (var obj in cmbExtraPorts.Items)
                {
                    string s = obj.ToString().Trim();
                    if (!string.IsNullOrEmpty(s) && !list.Contains(s)) list.Add(s);
                    if (list.Count >= 20) break;
                }
                cmbExtraPorts.Items.Clear();
                foreach (var s in list) cmbExtraPorts.Items.Add(s);
                cmbExtraPorts.Text = t;
                File.WriteAllLines(portHistoryPath, list.ToArray(), new UTF8Encoding(false));
            }
            catch { }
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

            var scanSet = new List<int>(CommonPorts);
            lock (portRules)
            {
                foreach (var r in portRules)
                {
                    if (r.Port >= 1 && r.Port <= 65535 && (string.IsNullOrEmpty(r.Scope) || string.Equals(r.Scope, id, StringComparison.OrdinalIgnoreCase)))
                    {
                        if (!scanSet.Contains(r.Port)) scanSet.Add(r.Port);
                    }
                }
            }

            // Only include the manual port(s) currently displayed in cmbExtraPorts (NOT the entire history).
            string extraExpr = cmbExtraPorts != null ? cmbExtraPorts.Text.Trim() : "";
            var extraPorts = ParsePortExpression(extraExpr);
            if (extraPorts.Count > 0)
            {
                RememberPortInput(extraExpr);
                foreach (int ep in extraPorts)
                {
                    if (!scanSet.Contains(ep)) scanSet.Add(ep);
                }
            }
            scanSet.Sort();
            if (scanSet.Count == 0)
            {
                MessageBox.Show("当前没有配置端口规则，也未输入要检测的端口。\n请在「检测端口」输入框填写端口（如 22, 3389）或先在「端口规则」中添加。", "未指定端口", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            openPortsCache[vip] = "检测中...";
            lvPeers.SelectedItems[0].SubItems[5].Text = "检测中...";
            AppendLog("[GUI] 开始检测邻居 " + id + " (" + vip + ") 端口: " + string.Join(",", scanSet.ConvertAll(x => x.ToString()).ToArray()));

            ThreadPool.QueueUserWorkItem(_ =>
            {
                var found = new List<string>();
                foreach (int port in scanSet)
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
                string result = found.Count > 0 ? string.Join(",", found.ToArray()) : "未发现开放";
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

            var scanItem = new ToolStripMenuItem("检测 " + id + " 端口（规则+当前输入）");
            scanItem.Click += (s, e) => ScanSelectedPeerPorts();
            peerMenu.Items.Add(scanItem);

            var relayItem = new ToolStripMenuItem("切换 " + id + " 为中继（秒切并通知对端）");
            relayItem.Click += (s, e) => SendPeerMode(id, "relay");
            var p2pItem = new ToolStripMenuItem("恢复 " + id + " 为 P2P 直连");
            p2pItem.Click += (s, e) => SendPeerMode(id, "p2p");
            var customItem = new ToolStripMenuItem("自定义连接 / 添加 " + id + " 专属规则...");
            customItem.Click += (s, e) => OpenCustomConnectDialog(id, vip);
            var cfgItem = new ToolStripMenuItem("管理 " + id + " 专属规则...");
            cfgItem.Click += (s, e) => OpenPortRulesDialog(id);
            peerMenu.Items.Add(new ToolStripSeparator());
            peerMenu.Items.Add(customItem);
            peerMenu.Items.Add(cfgItem);
            peerMenu.Items.Add(new ToolStripSeparator());
            peerMenu.Items.Add(relayItem);
            peerMenu.Items.Add(p2pItem);

            var openList = new List<int>();
            foreach (var part in portsText.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int p;
                if (int.TryParse(part.Trim(), out p)) openList.Add(p);
            }

            var launchList = new List<int>();
            lock (portRules)
            {
                foreach (var r in portRules)
                {
                    bool matches = string.IsNullOrEmpty(r.Scope) || string.Equals(r.Scope, id, StringComparison.OrdinalIgnoreCase);
                    if (matches && r.Port >= 1 && r.Port <= 65535 && !launchList.Contains(r.Port))
                    {
                        launchList.Add(r.Port);
                    }
                }
            }
            foreach (int p in openList)
            {
                if (!launchList.Contains(p)) launchList.Add(p);
            }
            launchList.Sort();

            if (launchList.Count > 0)
            {
                peerMenu.Items.Add(new ToolStripSeparator());
                foreach (int port in launchList)
                {
                    int pCopy = port;
                    var r = FindPortRule(id, pCopy);
                    string scopeTag = (r != null && !string.IsNullOrEmpty(r.Scope)) ? " [专属]" : "";
                    string onlineTag = openList.Contains(pCopy) ? " [在线]" : "";
                    var mi = new ToolStripMenuItem("连接 " + pCopy + " (" + GetPortLabel(id, pCopy) + ")" + scopeTag + onlineTag);
                    mi.Click += (s, e) => LaunchForPort(id, vip, pCopy);
                    peerMenu.Items.Add(mi);
                }
            }
        }

        private PortRule FindPortRule(string peerId, int port)
        {
            PortRule globalMatch = null;
            lock (portRules)
            {
                foreach (var r in portRules)
                {
                    if (r.Port != port) continue;
                    if (!string.IsNullOrEmpty(peerId) && string.Equals(r.Scope, peerId, StringComparison.OrdinalIgnoreCase))
                    {
                        return r;
                    }
                    if (string.IsNullOrEmpty(r.Scope))
                    {
                        globalMatch = r;
                    }
                }
            }
            return globalMatch;
        }

        private string GetPortLabel(string peerId, int port)
        {
            var r = FindPortRule(peerId, port);
            if (r != null && !string.IsNullOrEmpty(r.Protocol))
            {
                return string.IsNullOrEmpty(r.ExePath) ? r.Protocol : (r.Protocol + " · 自定义");
            }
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

        private static string DefaultProtocolForPort(int port)
        {
            switch (port)
            {
                case 22: return "SSH";
                case 80:
                case 8080: return "HTTP";
                case 443:
                case 8443: return "HTTPS";
                case 445: return "SMB";
                case 3389: return "RDP";
                case 5900: return "VNC";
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

        private void LaunchForPort(string peerId, string vip, int port)
        {
            var rule = FindPortRule(peerId, port);
            string proto = (rule != null && !string.IsNullOrEmpty(rule.Protocol))
                ? rule.Protocol.ToUpperInvariant()
                : DefaultProtocolForPort(port);
            string exe = (rule != null) ? (rule.ExePath ?? "").Trim() : "";
            string argsTpl = (rule != null) ? (rule.Args ?? "").Trim() : "";
            LaunchWithProtocol(vip, port, proto, exe, argsTpl);
        }

        private void LaunchWithProtocol(string vip, int port, string proto, string customExe, string argsTpl)
        {
            try
            {
                proto = (proto ?? "TCP").ToUpperInvariant();
                if (!string.IsNullOrEmpty(customExe))
                {
                    string user = "";
                    string target = vip;
                    if (proto == "SSH" && argsTpl.Contains("{user}"))
                    {
                        user = PromptSshUser();
                        if (user == null) return;
                        target = string.IsNullOrEmpty(user) ? vip : (user + "@" + vip);
                    }
                    else if (proto == "SSH" && string.IsNullOrEmpty(argsTpl))
                    {
                        user = PromptSshUser();
                        if (user == null) return;
                        target = string.IsNullOrEmpty(user) ? vip : (user + "@" + vip);
                    }

                    string args;
                    if (!string.IsNullOrEmpty(argsTpl))
                    {
                        args = argsTpl
                            .Replace("{ip}", vip)
                            .Replace("{port}", port.ToString())
                            .Replace("{user}", user)
                            .Replace("{target}", target);
                    }
                    else
                    {
                        switch (proto)
                        {
                            case "SSH": args = "-p " + port + " " + target; break;
                            case "RDP": args = "/v:" + vip + ":" + port; break;
                            case "HTTP": args = "http://" + vip + ":" + port; break;
                            case "HTTPS": args = "https://" + vip + ":" + port; break;
                            case "SMB": args = @"\\" + vip + @"\"; break;
                            case "VNC": args = vip + ":" + port; break;
                            default: args = vip + " " + port; break;
                        }
                    }
                    Process.Start(new ProcessStartInfo(customExe, args) { UseShellExecute = true });
                    AppendLog("[GUI] 已用自定义程序连接 " + proto + " " + vip + ":" + port + " -> " + customExe);
                    return;
                }

                switch (proto)
                {
                    case "RDP":
                        Process.Start("mstsc.exe", "/v:" + vip + (port == 3389 ? "" : (":" + port)));
                        AppendLog("[GUI] 已拉起远程桌面: " + vip + ":" + port);
                        break;
                    case "SSH":
                        string sshUser = PromptSshUser();
                        if (sshUser == null) return;
                        string sshTarget = string.IsNullOrEmpty(sshUser) ? vip : (sshUser + "@" + vip);
                        string cmdArgs = port == 22 ? ("/k ssh " + sshTarget) : ("/k ssh -p " + port + " " + sshTarget);
                        Process.Start(new ProcessStartInfo("cmd.exe", cmdArgs) { UseShellExecute = true });
                        AppendLog("[GUI] 已拉起 cmd 执行: ssh " + (port == 22 ? "" : ("-p " + port + " ")) + sshTarget);
                        break;
                    case "SMB":
                        Process.Start(new ProcessStartInfo(@"\\" + vip + @"\") { UseShellExecute = true });
                        AppendLog(@"[GUI] 已打开共享目录: \\" + vip);
                        break;
                    case "HTTP":
                        string httpUrl = "http://" + vip + (port == 80 ? "" : (":" + port));
                        Process.Start(new ProcessStartInfo(httpUrl) { UseShellExecute = true });
                        AppendLog("[GUI] 已在浏览器打开: " + httpUrl);
                        break;
                    case "HTTPS":
                        string httpsUrl = "https://" + vip + (port == 443 ? "" : (":" + port));
                        Process.Start(new ProcessStartInfo(httpsUrl) { UseShellExecute = true });
                        AppendLog("[GUI] 已在浏览器打开: " + httpsUrl);
                        break;
                    case "VNC":
                        Process.Start(new ProcessStartInfo("vnc://" + vip + ":" + port) { UseShellExecute = true });
                        AppendLog("[GUI] 已尝试拉起 VNC: vnc://" + vip + ":" + port);
                        break;
                    default:
                        Process.Start(new ProcessStartInfo("cmd.exe", "/k telnet " + vip + " " + port) { UseShellExecute = true });
                        AppendLog("[GUI] 已拉起 cmd telnet: " + vip + " " + port);
                        break;
                }
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 拉起端口 " + port + " (" + proto + ") 对应程序失败: " + ex.Message);
            }
        }

        private void LoadPortRules()
        {
            lock (portRules) { portRules.Clear(); }
            if (!File.Exists(portRulesPath)) return;
            try
            {
                foreach (var raw in File.ReadAllLines(portRulesPath, Encoding.UTF8))
                {
                    if (string.IsNullOrWhiteSpace(raw) || raw.StartsWith("#")) continue;
                    var parts = raw.Split('|');
                    if (parts.Length < 2) continue;
                    int p;
                    if (!int.TryParse(parts[0].Trim(), out p) || p < 1 || p > 65535) continue;
                    var rule = new PortRule
                    {
                        Port = p,
                        Protocol = parts[1].Trim().ToUpperInvariant(),
                        ExePath = parts.Length > 2 ? parts[2].Trim() : "",
                        Args = parts.Length > 3 ? parts[3].Trim() : "",
                        Scope = parts.Length > 4 ? parts[4].Trim() : ""
                    };
                    lock (portRules) { portRules.Add(rule); }
                }
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 读取 port-rules.ini 失败: " + ex.Message);
            }
        }

        private void SavePortRules()
        {
            try
            {
                var lines = new List<string> { "# port|protocol|exe_path|args_template|scope(empty=global, or node_id)" };
                lock (portRules)
                {
                    foreach (var r in portRules)
                    {
                        lines.Add(r.Port + "|" + r.Protocol + "|" + (r.ExePath ?? "").Replace("|", "") + "|" + (r.Args ?? "").Replace("|", "") + "|" + (r.Scope ?? "").Replace("|", ""));
                    }
                }
                File.WriteAllLines(portRulesPath, lines.ToArray(), new UTF8Encoding(false));
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 保存 port-rules.ini 失败: " + ex.Message);
            }
        }

        private void OpenCustomConnectDialog(string peerId, string vip)
        {
            using (var dlg = new Form())
            {
                dlg.Text = "自定义连接 / 专属规则 - " + peerId + " (" + vip + ")";
                dlg.Size = new Size(440, 255);
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;

                var lblP = new Label { Text = "端口号:", Left = 16, Top = 18, Width = 80 };
                var txtP = new TextBox { Text = "22", Left = 104, Top = 15, Width = 90 };
                var lblProto = new Label { Text = "协议:", Left = 212, Top = 18, Width = 45 };
                var cmbProto = new ComboBox { Left = 260, Top = 15, Width = 148, DropDownStyle = ComboBoxStyle.DropDownList };
                cmbProto.Items.AddRange(new object[] { "SSH", "RDP", "SMB", "HTTP", "HTTPS", "VNC", "TCP" });
                cmbProto.SelectedIndex = 0;

                var lblExe = new Label { Text = "主程序(选填):", Left = 16, Top = 56, Width = 88 };
                var txtExe = new TextBox { Left = 104, Top = 53, Width = 230 };
                var btnBrowse = new Button { Text = "浏览...", Left = 340, Top = 52, Width = 68, Height = 25 };
                btnBrowse.Click += (s, e) =>
                {
                    using (var ofd = new OpenFileDialog { Filter = "可执行程序 (*.exe)|*.exe|所有文件 (*.*)|*.*" })
                    {
                        if (ofd.ShowDialog(dlg) == DialogResult.OK) txtExe.Text = ofd.FileName;
                    }
                };

                var lblArgs = new Label { Text = "参数模板:", Left = 16, Top = 94, Width = 80 };
                var txtArgs = new TextBox { Left = 104, Top = 91, Width = 304 };
                var lblTip = new Label { Text = "留空主程序则使用系统默认协议；参数占位符: {ip} {port} {user} {target}", Left = 16, Top = 122, Width = 395, ForeColor = Color.FromArgb(90, 100, 115) };
                var chkSave = new CheckBox { Text = "保存为仅 " + peerId + " 生效的专属规则（不影响其他邻居）", Left = 16, Top = 146, Width = 390, Checked = true };

                var btnOk = new Button { Text = "立即连接", Left = 228, Top = 178, Width = 88, Height = 30, DialogResult = DialogResult.OK };
                var btnCancel = new Button { Text = "取消", Left = 324, Top = 178, Width = 84, Height = 30, DialogResult = DialogResult.Cancel };
                dlg.Controls.AddRange(new Control[] { lblP, txtP, lblProto, cmbProto, lblExe, txtExe, btnBrowse, lblArgs, txtArgs, lblTip, chkSave, btnOk, btnCancel });
                dlg.AcceptButton = btnOk;
                dlg.CancelButton = btnCancel;

                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                int port;
                if (!int.TryParse(txtP.Text.Trim(), out port) || port < 1 || port > 65535)
                {
                    MessageBox.Show("请输入有效的端口号 (1-65535)。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                string proto = cmbProto.SelectedItem.ToString();
                string exe = txtExe.Text.Trim();
                string args = txtArgs.Text.Trim();

                if (chkSave.Checked)
                {
                    lock (portRules)
                    {
                        portRules.RemoveAll(r => r.Port == port && string.Equals(r.Scope ?? "", peerId ?? "", StringComparison.OrdinalIgnoreCase));
                        portRules.Add(new PortRule { Port = port, Protocol = proto, ExePath = exe, Args = args, Scope = peerId ?? "" });
                    }
                    SavePortRules();
                }
                LaunchWithProtocol(vip, port, proto, exe, args);
            }
        }

        private void OpenPortRulesDialog(string scopePeerId)
        {
            string scope = (scopePeerId ?? "").Trim();
            bool isGlobal = string.IsNullOrEmpty(scope);
            using (var dlg = new Form())
            {
                dlg.Text = isGlobal
                    ? "全局端口规则配置（对所有客户端生效）"
                    : ("专属端口规则配置（仅对 " + scope + " 生效）");
                dlg.Size = new Size(660, 410);
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;

                var lv = new ListView
                {
                    Left = 14, Top = 14, Width = 616, Height = 195,
                    View = View.Details, FullRowSelect = true, GridLines = true
                };
                lv.Columns.Add("范围", 86);
                lv.Columns.Add("端口", 56);
                lv.Columns.Add("协议", 66);
                lv.Columns.Add("自定义主程序（留空用系统默认）", 240);
                lv.Columns.Add("参数模板", 150);

                Action reload = () =>
                {
                    lv.Items.Clear();
                    lock (portRules)
                    {
                        foreach (var r in portRules)
                        {
                            bool show = isGlobal
                                ? string.IsNullOrEmpty(r.Scope)
                                : string.Equals(r.Scope ?? "", scope, StringComparison.OrdinalIgnoreCase);
                            if (!show) continue;
                            lv.Items.Add(new ListViewItem(new[]
                            {
                                string.IsNullOrEmpty(r.Scope) ? "全局" : r.Scope,
                                r.Port.ToString(),
                                r.Protocol,
                                string.IsNullOrEmpty(r.ExePath) ? "(系统默认)" : r.ExePath,
                                r.Args ?? ""
                            }));
                        }
                    }
                };
                reload();

                var lblP = new Label { Text = "端口:", Left = 14, Top = 224, Width = 42 };
                var txtP = new TextBox { Left = 58, Top = 221, Width = 68 };
                var lblProto = new Label { Text = "协议:", Left = 136, Top = 224, Width = 42 };
                var cmbProto = new ComboBox { Left = 180, Top = 221, Width = 96, DropDownStyle = ComboBoxStyle.DropDownList };
                cmbProto.Items.AddRange(new object[] { "SSH", "RDP", "SMB", "HTTP", "HTTPS", "VNC", "TCP" });
                cmbProto.SelectedIndex = 0;

                var lblExe = new Label { Text = "主程序:", Left = 286, Top = 224, Width = 50 };
                var txtExe = new TextBox { Left = 338, Top = 221, Width = 194 };
                var btnBrowse = new Button { Text = "浏览...", Left = 538, Top = 220, Width = 72, Height = 25 };
                btnBrowse.Click += (s, e) =>
                {
                    using (var ofd = new OpenFileDialog { Filter = "可执行程序 (*.exe)|*.exe|所有文件 (*.*)|*.*" })
                    {
                        if (ofd.ShowDialog(dlg) == DialogResult.OK) txtExe.Text = ofd.FileName;
                    }
                };

                var lblArgs = new Label { Text = "参数模板(选填，可用 {ip} {port} {user} {target}):", Left = 14, Top = 260, Width = 310 };
                var txtArgs = new TextBox { Left = 326, Top = 257, Width = 284 };

                var lblNote = new Label
                {
                    Text = "说明：添加的端口会在「检测选中端口」时自动一并探测；主程序留空则调用系统默认协议/程序。",
                    Left = 14, Top = 290, Width = 596, ForeColor = Color.FromArgb(90, 100, 115)
                };

                lv.SelectedIndexChanged += (s, e) =>
                {
                    if (lv.SelectedItems.Count == 0) return;
                    var item = lv.SelectedItems[0];
                    txtP.Text = item.SubItems[1].Text;
                    cmbProto.SelectedItem = item.SubItems[2].Text;
                    txtExe.Text = item.SubItems[3].Text == "(系统默认)" ? "" : item.SubItems[3].Text;
                    txtArgs.Text = item.SubItems[4].Text;
                };

                var btnAdd = new Button { Text = "添加/更新规则", Left = 14, Top = 322, Width = 120, Height = 32 };
                btnAdd.Click += (s, e) =>
                {
                    int p;
                    if (!int.TryParse(txtP.Text.Trim(), out p) || p < 1 || p > 65535)
                    {
                        MessageBox.Show("请输入有效的端口号 (1-65535)。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    lock (portRules)
                    {
                        portRules.RemoveAll(r => r.Port == p && string.Equals(r.Scope ?? "", scope, StringComparison.OrdinalIgnoreCase));
                        portRules.Add(new PortRule
                        {
                            Port = p,
                            Protocol = cmbProto.SelectedItem.ToString(),
                            ExePath = txtExe.Text.Trim(),
                            Args = txtArgs.Text.Trim(),
                            Scope = scope
                        });
                    }
                    SavePortRules();
                    reload();
                };

                var btnDel = new Button { Text = "删除选中规则", Left = 146, Top = 322, Width = 110, Height = 32 };
                btnDel.Click += (s, e) =>
                {
                    if (lv.SelectedItems.Count == 0) return;
                    int p;
                    if (int.TryParse(lv.SelectedItems[0].SubItems[1].Text, out p))
                    {
                        lock (portRules) { portRules.RemoveAll(r => r.Port == p && string.Equals(r.Scope ?? "", scope, StringComparison.OrdinalIgnoreCase)); }
                        SavePortRules();
                        reload();
                    }
                };

                var btnClose = new Button { Text = "关闭", Left = 520, Top = 322, Width = 90, Height = 32, DialogResult = DialogResult.OK };
                dlg.Controls.AddRange(new Control[] { lv, lblP, txtP, lblProto, cmbProto, lblExe, txtExe, btnBrowse, lblArgs, txtArgs, lblNote, btnAdd, btnDel, btnClose });
                dlg.ShowDialog(this);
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
            txtNodeId.Text = "win-" + Guid.NewGuid().ToString("N").Substring(0, 6);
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
