using System;
using Microsoft.Win32;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Globalization;
using System.IO;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Reflection;
using System.Windows.Forms;

#if LITE
[assembly: AssemblyTitle("DF-5C P2P 清爽版")]
[assembly: AssemblyProduct("DF-5C P2P 清爽版")]
[assembly: AssemblyDescription("DF-5C P2P Lite Encrypted Tunnel Client")]
#else
[assembly: AssemblyTitle("DF-5C P2P")]
[assembly: AssemblyProduct("DF-5C P2P")]
[assembly: AssemblyDescription("DF-5C P2P Encrypted Tunnel Client")]
#endif
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace DF5CP2PGUI
{
    static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        static void Main(string[] args)
        {
            try { SetProcessDPIAware(); } catch { }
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
        public string User;     // Optional account/username (may be empty)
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
        private CheckBox chkRdpEnabled;
        private TextBox txtRdpPass;
        private TextBox txtRdpPort;
        private bool rdpListening = false;
        private int rdpActiveViewers = 0;
        private bool suppressRdpAutoRestart = false;
        private const string RunRegPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string RunRegName = "DF-5C P2P";
        private ComboBox cmbMode;
        private Button btnToggle;
        private Button btnSave;
        private Button btnClearLog;
        private Button btnAbout;
        private Button btnScanPorts;
        private Button btnPortCfg;
        private Button btnToggleConfig;
        private Panel pnlConfig;
        private SplitContainer splitMain;
        private Panel pnlStats;
        private DoubleBufferedPanel cardSpeed;
        private DoubleBufferedPanel cardQuality;
        private DoubleBufferedPanel cardTraffic;
        private readonly List<double> txSpeedHist = new List<double>();
        private readonly List<double> rxSpeedHist = new List<double>();
        private double statTxBps = 0;
        private double statRxBps = 0;
        private long statTxTotal = 0;
        private long statRxTotal = 0;
        private long statRttMs = -1;
        private double statLossPct = 0;
        private int statOnlinePeers = 0;
        private string myVirtualIp = "";
        private string myPublicIp = "";
        private ToolTip ttStatus;
        private bool statRunning = false;

        private sealed class DoubleBufferedPanel : Panel
        {
            public DoubleBufferedPanel()
            {
                this.DoubleBuffered = true;
                this.ResizeRedraw = true;
            }
        }
        private Label lblPeers;
        private ComboBox cmbExtraPorts;
        private Button btnClearExtra;
        private string portHistoryPath;
        private bool configExpanded = true;
        private bool logCollapsed = false;
        private int savedSplitterDist = 0;
        private Button btnToggleLog;
        private string portRulesPath;
        private string defaultRulesPath;
        private readonly List<PortRule> portRules = new List<PortRule>();
        private readonly Dictionary<string, int> peerDefaultPorts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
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
            defaultRulesPath = Path.Combine(appDir, "default-rules.ini");
            portHistoryPath = Path.Combine(appDir, "port-history.txt");
            string exeAmd64 = Path.Combine(appDir, "p2p-agent-windows-amd64.exe");
            string exe386 = Path.Combine(appDir, "p2p-agent-windows-386.exe");
            agentExePath = File.Exists(exeAmd64) ? exeAmd64 : (File.Exists(exe386) ? exe386 : exeAmd64);

            InitUI();
            InitTray();
            LoadConfig();
            LoadPortRules();
            LoadDefaultRules();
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
#if LITE
            Text = "DF-5C P2P 清爽版";
#else
            Text = "DF-5C P2P";
#endif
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
            btnScanPorts.Click += (s, e) => ScanSelectedPeerPorts(2);

#if !LITE
            btnPortCfg = new Button
            {
                Text = "端口规则",
                Location = new Point(314, 9),
                Size = new Size(84, 34)
            };
            btnPortCfg.Click += (s, e) => OpenPortRulesDialog("");
#endif

            btnClearLog = new Button
            {
                Text = "清空日志",
#if LITE
                Location = new Point(314, 9),
#else
                Location = new Point(406, 9),
#endif
                Size = new Size(80, 34)
            };
            btnClearLog.Click += (s, e) => txtLogs.Clear();

            var pnlStatus = new Panel
            {
                Dock = DockStyle.Top,
                Height = 28,
                BackColor = Color.FromArgb(248, 250, 252),
                Padding = new Padding(14, 0, 14, 0)
            };
            lblStatus = new Label
            {
                Text = "● 状态：未连接",
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                AutoEllipsis = true,
                Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold),
                ForeColor = Color.FromArgb(100, 116, 139),
                Cursor = Cursors.Hand
            };
            ttStatus = new ToolTip();
            ttStatus.SetToolTip(lblStatus, "点击复制本机虚拟 IP");
            lblStatus.Click += (s, e) =>
            {
                if (!string.IsNullOrEmpty(myVirtualIp))
                {
                    try
                    {
                        Clipboard.SetText(myVirtualIp);
                        AppendLog("[GUI] 已复制本机虚拟 IP: " + myVirtualIp);
                    }
                    catch { }
                }
            };
            pnlStatus.Controls.Add(lblStatus);

            btnAbout = new Button
            {
                Text = "关于",
#if LITE
                Location = new Point(402, 9),
#else
                Location = new Point(494, 9),
#endif
                Size = new Size(64, 34)
            };
            btnAbout.Click += (s, e) => ShowAboutDialog();

#if LITE
            pnlTop.Controls.AddRange(new Control[] { btnToggle, btnToggleConfig, btnScanPorts, btnClearLog, btnAbout });
#else
            pnlTop.Controls.AddRange(new Control[] { btnToggle, btnToggleConfig, btnScanPorts, btnPortCfg, btnClearLog, btnAbout });
#endif

            // 2) Collapsible Configuration Panel
            pnlConfig = new Panel
            {
                Dock = DockStyle.Top,
#if LITE
                Height = 296,
#else
                Height = 330,
#endif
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
#if !LITE
            y += rowH;

            chkRdpEnabled = new CheckBox
            {
                Text = "允许被控远程桌面（输入密码免同意）",
                Location = new Point(156, y + 1),
                Size = new Size(256, 24)
            };
            var lblRdpPass = new Label { Text = "被控密码:", Location = new Point(416, y + 4), Size = new Size(64, 20) };
            txtRdpPass = new TextBox
            {
                Location = new Point(480, y + 1),
                Size = new Size(116, 23),
                UseSystemPasswordChar = true
            };
            var lblRdpPort = new Label { Text = "桌面端口:", Location = new Point(602, y + 4), Size = new Size(62, 20) };
            txtRdpPort = new TextBox
            {
                Location = new Point(664, y + 1),
                Size = new Size(48, 23),
                Text = "5980"
            };
            chkRdpEnabled.CheckedChanged += (s, e) =>
            {
                if (suppressRdpAutoRestart) return;
                SaveConfig();
                if (IsAgentRunning())
                {
                    if (chkRdpEnabled.Checked && string.IsNullOrWhiteSpace(txtRdpPass.Text))
                    {
                        AppendLog("[GUI] 已保存配置，请先填写被控密码后再重连（密码为空会自动禁用被控）。");
                        return;
                    }
                    AppendLog("[GUI] 被控远程桌面设置已更改，已保存配置并自动重连...");
                    StopAgent();
                    var restartTimer = new System.Windows.Forms.Timer { Interval = 400 };
                    restartTimer.Tick += (ts, te) =>
                    {
                        restartTimer.Stop();
                        restartTimer.Dispose();
                        StartAgent();
                    };
                    restartTimer.Start();
                }
                else
                {
                    AppendLog("[GUI] 已保存被控远程桌面设置到 agent.json。");
                }
            };
            pnlConfig.Controls.Add(chkRdpEnabled);
            pnlConfig.Controls.Add(lblRdpPass);
            pnlConfig.Controls.Add(txtRdpPass);
            pnlConfig.Controls.Add(lblRdpPort);
            pnlConfig.Controls.Add(txtRdpPort);
#endif

            // 3) Main Split View: Large Neighbor Table (top) + Resizable Logs (bottom)
            splitMain = new SplitContainer
            {
                Dock = DockStyle.Fill,
                Orientation = Orientation.Horizontal,
                SplitterWidth = 6,
                Panel1MinSize = 140,
                Panel2MinSize = 26
            };

            lblPeers = new Label
            {
                Dock = DockStyle.Top,
                Height = 32,
#if LITE
                Text = "在线邻居节点 (0)  —  双击 IP 复制地址，双击其他列检测端口，右键切换直连 / 中继",
#else
                Text = "在线邻居节点 (0)  —  双击 IP 复制地址，双击其他列触发默认规则，右键可设默认 / 切换直连中继",
#endif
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
            lvPeers.Columns.Add("模式", 84);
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
            lvPeers.MouseDoubleClick += (s, e) =>
            {
                var hit = lvPeers.HitTest(e.Location);
                if (hit.Item != null && hit.SubItem != null)
                {
                    int colIdx = hit.Item.SubItems.IndexOf(hit.SubItem);
                    string val = (hit.SubItem.Text ?? "").Trim();
                    if ((colIdx == 1 || colIdx == 3 || colIdx == 4) && !string.IsNullOrEmpty(val))
                    {
                        try
                        {
                            Clipboard.SetText(val);
                            AppendLog("[GUI] 已复制地址: " + val);
                            lblPeers.Text = "已复制: " + val + "  （在线邻居节点 " + lvPeers.Items.Count + "）";
                        }
                        catch (Exception ex)
                        {
                            AppendLog("[WARN] 复制地址失败: " + ex.Message);
                        }
                        return;
                    }
                }
#if !LITE
                if (hit.Item != null)
                {
                    string peerId = hit.Item.SubItems[0].Text;
                    string peerVip = hit.Item.SubItems[1].Text;
                    int defPort = GetPeerDefaultPort(peerId);
                    if (defPort > 0)
                    {
                        AppendLog("[GUI] 触发 " + peerId + " 双击默认规则: 端口 " + defPort + " (" + GetPortLabel(peerId, defPort) + ")");
                        LaunchForPort(peerId, peerVip, defPort);
                        return;
                    }
                    AppendLog("[GUI] " + peerId + " 尚未设置双击默认规则，已执行端口检测（右键邻居可设置默认规则）");
                }
#endif
                ScanSelectedPeerPorts();
            };
            var pnlExtraPort = new Panel
            {
                Dock = DockStyle.Top,
                Height = 40,
                BackColor = Color.FromArgb(248, 250, 252),
                Padding = new Padding(10, 6, 10, 6)
            };
            var lblExtra = new Label
            {
                Text = "检测端口:",
                Location = new Point(10, 9),
                Size = new Size(88, 22),
                TextAlign = ContentAlignment.MiddleLeft,
                ForeColor = Color.FromArgb(71, 85, 105)
            };
            cmbExtraPorts = new ComboBox
            {
                Location = new Point(100, 8),
                Size = new Size(190, 26),
                DropDownStyle = ComboBoxStyle.DropDown
            };
            cmbExtraPorts.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; ScanSelectedPeerPorts(0); } };

            var btnScanInline = new Button
            {
                Text = "检测",
                Location = new Point(298, 6),
                Size = new Size(72, 28),
                BackColor = Color.FromArgb(37, 99, 235),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnScanInline.FlatAppearance.BorderSize = 0;
            btnScanInline.Click += (s, e) => ScanSelectedPeerPorts(0);

            btnClearExtra = new Button
            {
                Text = "清除",
                Location = new Point(378, 6),
                Size = new Size(72, 28)
            };
            btnClearExtra.Click += (s, e) => { cmbExtraPorts.Text = ""; cmbExtraPorts.Focus(); };

            var btnClearHist = new Button
            {
                Text = "清空记忆",
                Location = new Point(458, 6),
                Size = new Size(104, 28)
            };
            btnClearHist.Click += (s, e) =>
            {
                cmbExtraPorts.Items.Clear();
                cmbExtraPorts.Text = "";
                try { if (File.Exists(portHistoryPath)) File.Delete(portHistoryPath); } catch { }
                AppendLog("[GUI] 已清空手动端口记忆列表");
            };

            pnlExtraPort.Controls.AddRange(new Control[] { lblExtra, cmbExtraPorts, btnScanInline, btnClearExtra, btnClearHist });

            splitMain.Panel1.Controls.Add(lvPeers);
            splitMain.Panel1.Controls.Add(pnlExtraPort);
            splitMain.Panel1.Controls.Add(lblPeers);

            var pnlLogHeader = new Panel
            {
                Dock = DockStyle.Top,
                Height = 32,
                BackColor = Color.FromArgb(30, 41, 59)
            };

            var lblLogTitle = new Label
            {
                Dock = DockStyle.Left,
                Width = 100,
                Text = "运行日志",
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(10, 0, 0, 0),
                ForeColor = Color.FromArgb(226, 232, 240),
                Font = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Bold)
            };

            var btnRefreshLog = new Button
            {
                Text = "↻",
                Dock = DockStyle.Right,
                Width = 34,
                FlatStyle = FlatStyle.Flat,
                ForeColor = Color.FromArgb(203, 213, 225),
                BackColor = Color.FromArgb(30, 41, 59),
                Cursor = Cursors.Hand
            };
            btnRefreshLog.FlatAppearance.BorderSize = 0;
            btnRefreshLog.Click += (s, e) =>
            {
                txtLogs.SelectionStart = txtLogs.TextLength;
                txtLogs.ScrollToCaret();
                txtLogs.Refresh();
            };

            var btnCopyLogInline = new Button
            {
                Text = "复制",
                Dock = DockStyle.Right,
                Width = 56,
                FlatStyle = FlatStyle.Flat,
                ForeColor = Color.FromArgb(203, 213, 225),
                BackColor = Color.FromArgb(30, 41, 59),
                Font = new Font("Microsoft YaHei UI", 8.5F),
                Cursor = Cursors.Hand
            };
            btnCopyLogInline.FlatAppearance.BorderSize = 0;
            btnCopyLogInline.Click += (s, e) =>
            {
                try
                {
                    if (string.IsNullOrEmpty(txtLogs.Text))
                    {
                        AppendLog("[GUI] 当前没有可复制的日志");
                        return;
                    }
                    Clipboard.SetText(txtLogs.Text);
                    AppendLog("[GUI] 已一键复制全部运行日志到剪贴板");
                }
                catch (Exception ex)
                {
                    AppendLog("[WARN] 复制日志失败: " + ex.Message);
                }
            };

            var btnClearLogInline = new Button
            {
                Text = "清空",
                Dock = DockStyle.Right,
                Width = 56,
                FlatStyle = FlatStyle.Flat,
                ForeColor = Color.FromArgb(203, 213, 225),
                BackColor = Color.FromArgb(30, 41, 59),
                Font = new Font("Microsoft YaHei UI", 8.5F),
                Cursor = Cursors.Hand
            };
            btnClearLogInline.FlatAppearance.BorderSize = 0;
            btnClearLogInline.Click += (s, e) => txtLogs.Clear();

            btnToggleLog = new Button
            {
                Text = "▾",
                Dock = DockStyle.Right,
                Width = 34,
                FlatStyle = FlatStyle.Flat,
                ForeColor = Color.FromArgb(203, 213, 225),
                BackColor = Color.FromArgb(30, 41, 59),
                Cursor = Cursors.Hand
            };
            btnToggleLog.FlatAppearance.BorderSize = 0;
            btnToggleLog.Click += (s, e) => ToggleLogPanel();

            var ttLog = new ToolTip();
            ttLog.SetToolTip(btnRefreshLog, "刷新并滚到底部");
            ttLog.SetToolTip(btnCopyLogInline, "一键复制全部日志");
            ttLog.SetToolTip(btnClearLogInline, "清空日志");
            ttLog.SetToolTip(btnToggleLog, "收起/展开日志窗口");

            pnlLogHeader.Controls.Add(lblLogTitle);
            pnlLogHeader.Controls.Add(btnRefreshLog);
            pnlLogHeader.Controls.Add(btnCopyLogInline);
            pnlLogHeader.Controls.Add(btnClearLogInline);
            pnlLogHeader.Controls.Add(btnToggleLog);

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
            splitMain.Panel2.Controls.Add(pnlLogHeader);

            pnlStats = new Panel
            {
                Dock = DockStyle.Top,
                Height = 164,
                BackColor = Color.FromArgb(241, 245, 249),
                Padding = new Padding(10, 6, 10, 4)
            };
            var statsGrid = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 3,
                RowCount = 1,
                BackColor = Color.FromArgb(241, 245, 249),
                Margin = new Padding(0),
                Padding = new Padding(0)
            };
            statsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.33F));
            statsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.34F));
            statsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.33F));
            statsGrid.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            cardSpeed = new DoubleBufferedPanel { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0), BackColor = Color.FromArgb(241, 245, 249) };
            cardQuality = new DoubleBufferedPanel { Dock = DockStyle.Fill, Margin = new Padding(3, 0, 3, 0), BackColor = Color.FromArgb(241, 245, 249) };
            cardTraffic = new DoubleBufferedPanel { Dock = DockStyle.Fill, Margin = new Padding(6, 0, 0, 0), BackColor = Color.FromArgb(241, 245, 249) };
            cardSpeed.Paint += PaintSpeedCard;
            cardQuality.Paint += PaintQualityCard;
            cardTraffic.Paint += PaintTrafficCard;
            cardSpeed.Resize += (s, e) => cardSpeed.Invalidate();
            cardQuality.Resize += (s, e) => cardQuality.Invalidate();
            cardTraffic.Resize += (s, e) => cardTraffic.Invalidate();
            statsGrid.Controls.Add(cardSpeed, 0, 0);
            statsGrid.Controls.Add(cardQuality, 1, 0);
            statsGrid.Controls.Add(cardTraffic, 2, 0);
            pnlStats.Controls.Add(statsGrid);

            // Docking order: Fill first, then Top panels bottom-to-top
            Controls.Add(splitMain);
            Controls.Add(pnlStats);
            Controls.Add(pnlConfig);
            Controls.Add(pnlStatus);
            Controls.Add(pnlTop);

            Shown += (s, e) => AdjustSplitter();
            FormClosing += MainForm_FormClosing;
        }

        private void ToggleLogPanel()
        {
            try
            {
                int h = splitMain.ClientSize.Height;
                if (!logCollapsed)
                {
                    savedSplitterDist = splitMain.SplitterDistance;
                    logCollapsed = true;
                    txtLogs.Visible = false;
                    int maxDist = h - 26 - splitMain.SplitterWidth;
                    if (maxDist > splitMain.Panel1MinSize) splitMain.SplitterDistance = maxDist;
                    btnToggleLog.Text = "▴";
                }
                else
                {
                    logCollapsed = false;
                    txtLogs.Visible = true;
                    if (savedSplitterDist > splitMain.Panel1MinSize && savedSplitterDist < h - 80)
                    {
                        splitMain.SplitterDistance = savedSplitterDist;
                    }
                    else
                    {
                        AdjustSplitter();
                    }
                    btnToggleLog.Text = "▾";
                }
            }
            catch { }
        }

        private void AdjustSplitter()
        {
            try
            {
                int h = splitMain.ClientSize.Height;
                if (logCollapsed)
                {
                    int maxDist = h - 26 - splitMain.SplitterWidth;
                    if (maxDist > splitMain.Panel1MinSize) splitMain.SplitterDistance = maxDist;
                    return;
                }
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
                SafeInvoke(() =>
                {
                    lvPeers.Items.Clear();
#if LITE
                    lblPeers.Text = "在线邻居节点 (0)  —  双击 IP 复制地址，双击其他列检测端口，右键切换直连 / 中继";
#else
                    lblPeers.Text = "在线邻居节点 (0)  —  双击 IP 复制地址，双击其他列触发默认规则，右键可设默认 / 切换直连中继";
#endif
                });
                UpdateRunningState(false);
            }
        }

        private void ShowAboutDialog()
        {
            using (var dlg = new Form())
            {
#if LITE
                dlg.Text = "关于 DF-5C P2P 清爽版";
#else
                dlg.Text = "关于 DF-5C P2P";
#endif
                dlg.Size = new Size(430, 235);
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.BackColor = Color.White;

                var lblTitle = new Label
                {
#if LITE
                    Text = "DF-5C P2P 清爽版",
#else
                    Text = "DF-5C P2P",
#endif
                    Location = new Point(22, 18),
                    Size = new Size(370, 28),
                    Font = new Font("Microsoft YaHei UI", 14F, FontStyle.Bold),
                    ForeColor = Color.FromArgb(15, 23, 42)
                };
                var lblVer = new Label
                {
                    Text = "版本：1.0.0",
                    Location = new Point(24, 48),
                    Size = new Size(360, 20),
                    Font = new Font("Microsoft YaHei UI", 9F),
                    ForeColor = Color.FromArgb(100, 116, 139)
                };
                var lblDesc = new Label
                {
#if LITE
                    Text = "清爽版仅保留 P2P 打洞/中继组网、端口检测与实时流量质量图表，不含应用连接与远程桌面。",
#else
                    Text = "轻量级跨平台 P2P 加密组网客户端，支持 HTTPS/WSS 信令、STUN 打洞直连、中继回退与实时流量质量监测。",
#endif
                    Location = new Point(24, 74),
                    Size = new Size(366, 44),
                    Font = new Font("Microsoft YaHei UI", 9F),
                    ForeColor = Color.FromArgb(51, 65, 85)
                };
                var lblUrlPrefix = new Label
                {
                    Text = "项目地址：",
                    Location = new Point(24, 124),
                    Size = new Size(68, 20),
                    Font = new Font("Microsoft YaHei UI", 9F),
                    ForeColor = Color.FromArgb(51, 65, 85)
                };
                var lnkRepo = new LinkLabel
                {
                    Text = "https://github.com/a52948/DF5Cp2pvpn",
                    Location = new Point(92, 124),
                    Size = new Size(300, 20),
                    Font = new Font("Microsoft YaHei UI", 9F)
                };
                lnkRepo.LinkClicked += (s, e) =>
                {
                    try { Process.Start(new ProcessStartInfo("https://github.com/a52948/DF5Cp2pvpn") { UseShellExecute = true }); }
                    catch { }
                };
                var btnOk = new Button
                {
                    Text = "确定",
                    DialogResult = DialogResult.OK,
                    Location = new Point(308, 158),
                    Size = new Size(82, 30)
                };
                dlg.AcceptButton = btnOk;
                dlg.Controls.AddRange(new Control[] { lblTitle, lblVer, lblDesc, lblUrlPrefix, lnkRepo, btnOk });
                dlg.ShowDialog(this);
            }
        }

        private void RefreshStatusLabel()
        {
            if (!statRunning)
            {
                lblStatus.Text = "● 状态：未连接";
                lblStatus.ForeColor = Color.FromArgb(100, 116, 139);
                trayIcon.Text = "DF-5C P2P - 未连接";
                if (ttStatus != null) ttStatus.SetToolTip(lblStatus, "未连接");
                return;
            }
            string statusText = string.IsNullOrEmpty(myVirtualIp) ? "● 运行中" : ("● 运行中 · " + myVirtualIp);
            if (!string.IsNullOrEmpty(myPublicIp))
            {
                statusText += " · 公网 " + myPublicIp;
            }
            Color statusColor = Color.FromArgb(22, 163, 74);
#if !LITE
            if (rdpListening)
            {
                if (rdpActiveViewers > 0)
                {
                    statusText += " · 正在被控(" + rdpActiveViewers + ")";
                    statusColor = Color.FromArgb(217, 119, 6);
                    trayIcon.Text = "DF-5C P2P - 运行中（正在被控）";
                }
                else
                {
                    statusText += " · 允许被控";
                    statusColor = Color.FromArgb(22, 163, 74);
                    trayIcon.Text = "DF-5C P2P - 运行中（允许被控）";
                }
            }
            else
            {
                trayIcon.Text = "DF-5C P2P - 运行中";
            }
#else
            trayIcon.Text = "DF-5C P2P - 运行中";
#endif
            lblStatus.Text = statusText;
            lblStatus.ForeColor = statusColor;
            if (ttStatus != null)
            {
                string tip = string.IsNullOrEmpty(myVirtualIp) ? "点击复制本机虚拟 IP" : ("点击复制本机虚拟 IP: " + myVirtualIp);
                if (!string.IsNullOrEmpty(myPublicIp)) tip += "\r\n本机公网 IP: " + myPublicIp;
                ttStatus.SetToolTip(lblStatus, tip);
            }
        }

        private void UpdateRunningState(bool running)
        {
            statRunning = running;
            if (running)
            {
                RefreshStatusLabel();
                btnToggle.Text = "断开 VPN";
                btnToggle.BackColor = Color.FromArgb(220, 38, 38);
                trayToggleItem.Text = "断开 VPN";
            }
            else
            {
                statTxBps = 0;
                statRxBps = 0;
                statRttMs = -1;
                statLossPct = 0;
                statOnlinePeers = 0;
                myVirtualIp = "";
                myPublicIp = "";
                rdpListening = false;
                rdpActiveViewers = 0;
                RefreshStatusLabel();
                btnToggle.Text = "连接 VPN";
                btnToggle.BackColor = Color.FromArgb(37, 99, 235);
                trayToggleItem.Text = "连接 VPN";
            }
            if (cardSpeed != null) cardSpeed.Invalidate();
            if (cardQuality != null) cardQuality.Invalidate();
            if (cardTraffic != null) cardTraffic.Invalidate();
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
            int sIdx = line.IndexOf("[STATS] ");
            if (sIdx >= 0)
            {
                string json = line.Substring(sIdx + "[STATS] ".Length).Trim();
                SafeInvoke(() => UpdateStats(json));
                return;
            }
            var vipMatch = Regex.Match(line, @"tunnel UP on [^\(]+\(([^/,\s]+)");
            if (vipMatch.Success)
            {
                string vip = vipMatch.Groups[1].Value.Trim();
                if (!string.IsNullOrEmpty(vip))
                {
                    SafeInvoke(() =>
                    {
                        myVirtualIp = vip;
                        RefreshStatusLabel();
                    });
                }
            }
            if (line.IndexOf("[RDP] built-in remote desktop listening", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                SafeInvoke(() =>
                {
                    rdpListening = true;
                    RefreshStatusLabel();
                });
            }
            else if (line.IndexOf("[RDP] viewer connected from ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     line.IndexOf("[RDP] viewer disconnected from ", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                var mAct = Regex.Match(line, @"active=(\d+)");
                bool isConn = line.IndexOf("viewer connected from ", StringComparison.OrdinalIgnoreCase) >= 0;
                SafeInvoke(() =>
                {
                    int parsed;
                    if (mAct.Success && int.TryParse(mAct.Groups[1].Value, out parsed))
                        rdpActiveViewers = parsed;
                    else
                        rdpActiveViewers = isConn ? (rdpActiveViewers + 1) : Math.Max(0, rdpActiveViewers - 1);
                    RefreshStatusLabel();
                });
            }
            var stunMatch = Regex.Match(line, @"\[STUN\] public endpoint:\s*(\[[^\]]+\]|[0-9a-fA-F\.:]+?):\d+");
            if (stunMatch.Success)
            {
                string epIp = stunMatch.Groups[1].Value.Trim('[', ']', ' ');
                if (!string.IsNullOrEmpty(epIp) && epIp != myPublicIp)
                {
                    SafeInvoke(() =>
                    {
                        myPublicIp = epIp;
                        RefreshStatusLabel();
                    });
                }
            }
            else if (line.IndexOf("[RDP] remote_desktop_enabled=true but password is empty", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     line.IndexOf("[RDP] failed to listen", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     line.IndexOf("[RDP] server stopped", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                SafeInvoke(() =>
                {
                    rdpListening = false;
                    rdpActiveViewers = 0;
                    RefreshStatusLabel();
                });
            }
            AppendLog(line);
        }

        private void UpdateStats(string json)
        {
            statRunning = true;
            statTxBps = ExtractJsonDouble(json, "tx_bps", 0);
            statRxBps = ExtractJsonDouble(json, "rx_bps", 0);
            statTxTotal = (long)ExtractJsonDouble(json, "tx_total", 0);
            statRxTotal = (long)ExtractJsonDouble(json, "rx_total", 0);
            statRttMs = (long)ExtractJsonDouble(json, "rtt_ms", -1);
            statLossPct = ExtractJsonDouble(json, "loss_pct", 0);
            if (statLossPct < 0) statLossPct = 0;
            if (statLossPct > 100) statLossPct = 100;
            statOnlinePeers = (int)ExtractJsonDouble(json, "online_peers", 0);
            string vipFromStats = ExtractJsonString(json, "virtual_ip", "");
            if (!string.IsNullOrEmpty(vipFromStats) && vipFromStats != myVirtualIp)
            {
                myVirtualIp = vipFromStats;
                RefreshStatusLabel();
            }

            txSpeedHist.Add(statTxBps);
            rxSpeedHist.Add(statRxBps);
            while (txSpeedHist.Count > 40) txSpeedHist.RemoveAt(0);
            while (rxSpeedHist.Count > 40) rxSpeedHist.RemoveAt(0);

            if (cardSpeed != null) cardSpeed.Invalidate();
            if (cardQuality != null) cardQuality.Invalidate();
            if (cardTraffic != null) cardTraffic.Invalidate();
        }

        private static double ExtractJsonDouble(string json, string key, double defVal)
        {
            var m = Regex.Match(json, "\"" + Regex.Escape(key) + "\"\\s*:\\s*(-?[0-9]+(?:\\.[0-9]+)?)");
            if (m.Success)
            {
                double v;
                if (double.TryParse(m.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out v))
                    return v;
            }
            return defVal;
        }

        private static string FormatBytes(double bytes)
        {
            if (bytes < 0) bytes = 0;
            if (bytes < 1024) return ((long)bytes).ToString() + " B";
            if (bytes < 1024 * 1024) return (bytes / 1024.0).ToString("0.0", CultureInfo.InvariantCulture) + " KB";
            if (bytes < 1024.0 * 1024.0 * 1024.0) return (bytes / (1024.0 * 1024.0)).ToString("0.00", CultureInfo.InvariantCulture) + " MB";
            return (bytes / (1024.0 * 1024.0 * 1024.0)).ToString("0.00", CultureInfo.InvariantCulture) + " GB";
        }

        private static GraphicsPath RoundedRect(Rectangle r, int radius)
        {
            var gp = new GraphicsPath();
            int d = radius * 2;
            gp.AddArc(r.X, r.Y, d, d, 180, 90);
            gp.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            gp.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            gp.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            gp.CloseFigure();
            return gp;
        }

        private static void DrawCardBackground(Graphics g, Rectangle bounds, string title, int iconType)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.CompositingQuality = CompositingQuality.HighQuality;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            var rect = new Rectangle(bounds.X + 1, bounds.Y + 1, Math.Max(10, bounds.Width - 3), Math.Max(10, bounds.Height - 3));
            using (var gp = RoundedRect(rect, 9))
            using (var bg = new SolidBrush(Color.White))
            using (var border = new Pen(Color.FromArgb(226, 232, 240), 1f))
            {
                g.FillPath(bg, gp);
                g.DrawPath(border, gp);
            }

            Color teal = Color.FromArgb(20, 184, 166);
            using (var p = new Pen(teal, 1.8f))
            using (var br = new SolidBrush(teal))
            {
                if (iconType == 0) // gauge
                {
                    g.DrawArc(p, 14, 12, 14, 12, 180, 180);
                    g.DrawLine(p, 21, 18, 25, 14);
                }
                else if (iconType == 1) // bars
                {
                    g.FillRectangle(br, 14, 18, 3, 6);
                    g.FillRectangle(br, 19, 15, 3, 9);
                    g.FillRectangle(br, 24, 12, 3, 12);
                }
                else // pie
                {
                    g.FillPie(br, 14, 12, 12, 12, 90, 180);
                    g.FillPie(br, 15, 11, 12, 12, 270, 90);
                    g.FillPie(br, 15, 13, 12, 12, 0, 90);
                }
            }
            using (var fTitle = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Bold))
            using (var bTitle = new SolidBrush(Color.FromArgb(15, 23, 42)))
            {
                g.DrawString(title, fTitle, bTitle, 32, 10);
            }
        }

        private void PaintSpeedCard(object sender, PaintEventArgs e)
        {
            var g = e.Graphics;
            DrawCardBackground(g, cardSpeed.ClientRectangle, "网络速度", 0);
            int w = cardSpeed.ClientSize.Width;
            int h = cardSpeed.ClientSize.Height;
            var chartRect = new Rectangle(14, 42, Math.Max(40, w - 28), Math.Max(28, h - 94));

            double maxVal = 1024;
            for (int i = 0; i < txSpeedHist.Count; i++) if (txSpeedHist[i] > maxVal) maxVal = txSpeedHist[i];
            for (int i = 0; i < rxSpeedHist.Count; i++) if (rxSpeedHist[i] > maxVal) maxVal = rxSpeedHist[i];
            maxVal *= 1.15;

            using (var gridPen = new Pen(Color.FromArgb(241, 245, 249), 1f))
            {
                gridPen.DashStyle = DashStyle.Dash;
                for (int gi = 1; gi <= 2; gi++)
                {
                    int gy = chartRect.Top + (int)(chartRect.Height * gi / 3.0);
                    g.DrawLine(gridPen, chartRect.Left, gy, chartRect.Right, gy);
                }
            }
            using (var basePen = new Pen(Color.FromArgb(226, 232, 240), 1f))
            {
                g.DrawLine(basePen, chartRect.Left, chartRect.Bottom, chartRect.Right, chartRect.Bottom);
            }

            int n = Math.Max(txSpeedHist.Count, rxSpeedHist.Count);
            if (n >= 2)
            {
                PointF[] txPts = new PointF[txSpeedHist.Count];
                PointF[] rxPts = new PointF[rxSpeedHist.Count];
                float step = txSpeedHist.Count > 1 ? (float)chartRect.Width / (txSpeedHist.Count - 1) : 0;
                for (int i = 0; i < txSpeedHist.Count; i++)
                {
                    float x = chartRect.Left + i * step;
                    float y = chartRect.Bottom - (float)(txSpeedHist[i] / maxVal) * (chartRect.Height - 2);
                    txPts[i] = new PointF(x, y);
                }
                float stepR = rxSpeedHist.Count > 1 ? (float)chartRect.Width / (rxSpeedHist.Count - 1) : 0;
                for (int i = 0; i < rxSpeedHist.Count; i++)
                {
                    float x = chartRect.Left + i * stepR;
                    float y = chartRect.Bottom - (float)(rxSpeedHist[i] / maxVal) * (chartRect.Height - 2);
                    rxPts[i] = new PointF(x, y);
                }
                if (rxPts.Length >= 2)
                {
                    using (var path = new GraphicsPath())
                    {
                        path.AddLines(rxPts);
                        path.AddLine(rxPts[rxPts.Length - 1].X, chartRect.Bottom, rxPts[0].X, chartRect.Bottom);
                        path.CloseFigure();
                        using (var fill = new LinearGradientBrush(chartRect, Color.FromArgb(46, 34, 197, 94), Color.FromArgb(4, 34, 197, 94), LinearGradientMode.Vertical))
                            g.FillPath(fill, path);
                    }
                }
                if (txPts.Length >= 2)
                {
                    using (var path = new GraphicsPath())
                    {
                        path.AddLines(txPts);
                        path.AddLine(txPts[txPts.Length - 1].X, chartRect.Bottom, txPts[0].X, chartRect.Bottom);
                        path.CloseFigure();
                        using (var fill = new LinearGradientBrush(chartRect, Color.FromArgb(40, 239, 68, 68), Color.FromArgb(4, 239, 68, 68), LinearGradientMode.Vertical))
                            g.FillPath(fill, path);
                    }
                }
                if (rxPts.Length >= 2)
                    using (var pRx = new Pen(Color.FromArgb(34, 197, 94), 2.0f) { LineJoin = LineJoin.Round, StartCap = LineCap.Round, EndCap = LineCap.Round })
                        g.DrawLines(pRx, rxPts);
                if (txPts.Length >= 2)
                    using (var pTx = new Pen(Color.FromArgb(239, 68, 68), 2.0f) { LineJoin = LineJoin.Round, StartCap = LineCap.Round, EndCap = LineCap.Round })
                        g.DrawLines(pTx, txPts);
            }
            else
            {
                using (var pTx = new Pen(Color.FromArgb(240, 90, 78), 1.4f)) g.DrawLine(pTx, chartRect.Left, chartRect.Bottom - 1, chartRect.Right, chartRect.Bottom - 1);
                using (var pRx = new Pen(Color.FromArgb(92, 184, 92), 1.4f)) g.DrawLine(pRx, chartRect.Left, chartRect.Bottom, chartRect.Right, chartRect.Bottom);
            }

            using (var fVal = new Font("Microsoft YaHei UI", 8.5F))
            using (var bText = new SolidBrush(Color.FromArgb(71, 85, 105)))
            using (var bUp = new SolidBrush(Color.FromArgb(240, 90, 78)))
            using (var bDn = new SolidBrush(Color.FromArgb(92, 184, 92)))
            {
                int y1 = h - 42;
                int y2 = h - 23;
                g.DrawString("↑", fVal, bUp, 14, y1);
                g.DrawString("上传: " + FormatBytes(statTxBps) + "/s", fVal, bText, 27, y1);
                g.DrawString("↓", fVal, bDn, 14, y2);
                g.DrawString("下载: " + FormatBytes(statRxBps) + "/s", fVal, bText, 27, y2);
            }
        }

        private void PaintQualityCard(object sender, PaintEventArgs e)
        {
            var g = e.Graphics;
            DrawCardBackground(g, cardQuality.ClientRectangle, "网络质量", 1);
            int w = cardQuality.ClientSize.Width;
            int h = cardQuality.ClientSize.Height;
            int ringSize = Math.Max(58, Math.Min(72, h - 82));
            int ringY = 32 + Math.Max(2, (h - 32 - 48 - ringSize) / 2);
            int ringX = Math.Max(20, Math.Min(36, (w - 140) / 2));
            var ringRect = new Rectangle(ringX, ringY, ringSize, ringSize);
            bool active = statRunning && statOnlinePeers > 0 && statRttMs >= 0;

            using (var pGray = new Pen(Color.FromArgb(226, 232, 240), 9.0f))
            using (var pGreen = new Pen(Color.FromArgb(34, 197, 94), 9.0f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
            using (var pRed = new Pen(Color.FromArgb(239, 68, 68), 9.0f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
            {
                g.DrawEllipse(pGray, ringRect);
                if (active)
                {
                    float lossSweep = (float)(statLossPct * 3.6);
                    if (lossSweep < 0) lossSweep = 0;
                    if (lossSweep > 360) lossSweep = 360;
                    float okSweep = 360f - lossSweep;
                    if (okSweep > 0) g.DrawArc(pGreen, ringRect, -90, okSweep);
                    if (lossSweep > 0) g.DrawArc(pRed, ringRect, -90 + okSweep, lossSweep);
                }
            }
            using (var sfC = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center, FormatFlags = StringFormatFlags.NoWrap })
            using (var fCtr = new Font("Microsoft YaHei UI", ringSize >= 64 ? 8.5F : 7.8F, FontStyle.Bold))
            using (var bCtr = new SolidBrush(active ? Color.FromArgb(15, 23, 42) : Color.FromArgb(148, 163, 184)))
            {
                g.DrawString(active ? (statRttMs.ToString() + "ms") : "--", fCtr, bCtr, ringRect, sfC);
            }

            int lx = ringRect.Right + 20;
            int cy = ringY + ringSize / 2;
            using (var fLeg = new Font("Microsoft YaHei UI", 8.2F))
            using (var bGray = new SolidBrush(Color.FromArgb(203, 213, 225)))
            using (var bGreen = new SolidBrush(Color.FromArgb(103, 194, 58)))
            using (var bRed = new SolidBrush(Color.FromArgb(245, 108, 108)))
            {
                g.FillEllipse(bGray, lx, cy - 22, 8, 8);
                g.DrawString("未连接", fLeg, bGray, lx + 12, cy - 25);
                g.FillEllipse(bGreen, lx, cy - 4, 8, 8);
                g.DrawString("延迟", fLeg, bGreen, lx + 12, cy - 7);
                g.FillEllipse(bRed, lx, cy + 14, 8, 8);
                g.DrawString("丢包", fLeg, bRed, lx + 12, cy + 11);
            }

            using (var fVal = new Font("Microsoft YaHei UI", 8.5F))
            using (var bText = new SolidBrush(Color.FromArgb(71, 85, 105)))
            using (var bGreen = new SolidBrush(Color.FromArgb(103, 194, 58)))
            using (var bRed = new SolidBrush(Color.FromArgb(245, 108, 108)))
            {
                int y1 = h - 42;
                int y2 = h - 23;
                string rttStr = active ? (statRttMs.ToString() + " ms") : "-- ms";
                string lossStr = active ? (statLossPct.ToString("0.00", CultureInfo.InvariantCulture) + "%") : "--";
                g.DrawString("●", fVal, bGreen, 14, y1);
                g.DrawString("延迟: " + rttStr, fVal, bText, 27, y1);
                g.DrawString("▲", fVal, bRed, 14, y2);
                g.DrawString("丢包: " + lossStr, fVal, bText, 27, y2);
            }
        }

        private void PaintTrafficCard(object sender, PaintEventArgs e)
        {
            var g = e.Graphics;
            DrawCardBackground(g, cardTraffic.ClientRectangle, "流量统计", 2);
            int w = cardTraffic.ClientSize.Width;
            int h = cardTraffic.ClientSize.Height;
            int ringSize = Math.Max(58, Math.Min(72, h - 82));
            int ringY = 32 + Math.Max(2, (h - 32 - 48 - ringSize) / 2);
            int ringX = Math.Max(20, Math.Min(36, (w - 140) / 2));
            var ringRect = new Rectangle(ringX, ringY, ringSize, ringSize);
            double total = (double)statTxTotal + (double)statRxTotal;

            using (var pTrack = new Pen(Color.FromArgb(226, 232, 240), 9.0f))
            using (var pUp = new Pen(Color.FromArgb(6, 182, 212), 9.0f))
            using (var pDn = new Pen(Color.FromArgb(59, 130, 246), 9.0f))
            {
                g.DrawEllipse(pTrack, ringRect);
                if (total > 0)
                {
                    float upSweep = (float)(statTxTotal / total * 360.0);
                    float dnSweep = 360f - upSweep;
                    if (upSweep > 3 && dnSweep > 3)
                    {
                        g.DrawArc(pUp, ringRect, -90, upSweep - 2);
                        g.DrawArc(pDn, ringRect, -90 + upSweep, dnSweep - 2);
                    }
                    else if (upSweep >= dnSweep)
                    {
                        g.DrawEllipse(pUp, ringRect);
                    }
                    else
                    {
                        g.DrawEllipse(pDn, ringRect);
                    }
                }
            }
            string totalText = total > 0 ? FormatBytes(total).Replace(" ", "") : "0B";
            float tFontSize = totalText.Length >= 7 ? 6.8F : (totalText.Length >= 5 ? 7.6F : 8.2F);
            var textRect = new Rectangle(ringRect.X - 4, ringRect.Y, ringRect.Width + 8, ringRect.Height);
            using (var sfC = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center, FormatFlags = StringFormatFlags.NoWrap })
            using (var fCtr = new Font("Microsoft YaHei UI", tFontSize, FontStyle.Bold))
            using (var bCtr = new SolidBrush(total > 0 ? Color.FromArgb(15, 23, 42) : Color.FromArgb(148, 163, 184)))
            {
                g.DrawString(totalText, fCtr, bCtr, textRect, sfC);
            }

            int lx = ringRect.Right + 20;
            int cy = ringY + ringSize / 2;
            using (var fLeg = new Font("Microsoft YaHei UI", 8.2F))
            using (var bUp = new SolidBrush(Color.FromArgb(38, 198, 218)))
            using (var bDn = new SolidBrush(Color.FromArgb(66, 165, 245)))
            {
                g.FillEllipse(bUp, lx, cy - 13, 8, 8);
                g.DrawString("上传", fLeg, bUp, lx + 12, cy - 16);
                g.FillEllipse(bDn, lx, cy + 5, 8, 8);
                g.DrawString("下载", fLeg, bDn, lx + 12, cy + 2);
            }

            using (var fVal = new Font("Microsoft YaHei UI", 8.5F))
            using (var bText = new SolidBrush(Color.FromArgb(71, 85, 105)))
            using (var bUp = new SolidBrush(Color.FromArgb(38, 198, 218)))
            using (var bDn = new SolidBrush(Color.FromArgb(66, 165, 245)))
            {
                int y1 = h - 42;
                int y2 = h - 23;
                g.DrawString("↑", fVal, bUp, 14, y1);
                g.DrawString("上传: " + FormatBytes(statTxTotal), fVal, bText, 27, y1);
                g.DrawString("↓", fVal, bDn, 14, y2);
                g.DrawString("下载: " + FormatBytes(statRxTotal), fVal, bText, 27, y2);
            }
        }

        private static bool IsPrivateIpEndpoint(string ep)
        {
            if (string.IsNullOrEmpty(ep)) return false;
            string host = ep;
            if (host.StartsWith("["))
            {
                int end = host.IndexOf(']');
                if (end > 1) host = host.Substring(1, end - 1);
            }
            else
            {
                int colon = host.LastIndexOf(':');
                if (colon > 0) host = host.Substring(0, colon);
            }
            if (host.StartsWith("10.") || host.StartsWith("192.168.") || host.StartsWith("127.")) return true;
            if (host.StartsWith("172."))
            {
                var parts = host.Split('.');
                int second;
                if (parts.Length >= 2 && int.TryParse(parts[1], out second) && second >= 16 && second <= 31) return true;
            }
            return false;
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
                if (!string.IsNullOrEmpty(direct) && !string.IsNullOrEmpty(stun) && IsPrivateIpEndpoint(direct) && direct != stun)
                {
                    pubAddr = stun + " (直连 " + direct + ")";
                }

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

                string modeText;
                Color modeColor;
                if (string.Equals(mode, "DIRECT", StringComparison.OrdinalIgnoreCase))
                {
                    modeText = "直连";
                    modeColor = Color.FromArgb(22, 163, 74);
                }
                else if (mode == "RELAY*" || (cmbMode != null && cmbMode.SelectedIndex == 1))
                {
                    modeText = "手动中继";
                    modeColor = Color.FromArgb(217, 119, 6);
                }
                else
                {
                    modeText = "自动中继";
                    modeColor = Color.FromArgb(71, 85, 105);
                }

                string ports = openPortsCache.ContainsKey(vip) ? openPortsCache[vip] : "未检测";
                var lvi = new ListViewItem(new[] { id, vip, modeText, pubAddr, lanText, ports });
                lvi.UseItemStyleForSubItems = false;
                lvi.SubItems[2].ForeColor = modeColor;
                if (selectedId != null && id == selectedId) lvi.Selected = true;
                lvPeers.Items.Add(lvi);
            }
            lvPeers.EndUpdate();
#if LITE
            lblPeers.Text = "在线邻居节点 (" + lvPeers.Items.Count + ")  —  双击 IP 复制地址，双击其他列检测端口，右键切换直连 / 中继";
#else
            lblPeers.Text = "在线邻居节点 (" + lvPeers.Items.Count + ")  —  双击 IP 复制地址，双击其他列触发默认规则，右键可设默认 / 切换直连中继";
#endif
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

        // scanMode: 0 = current input only (inline "检测"), 1 = rules only (right-click "检测应用端口"), 2 = rules + all dropdown history + current input (top "检测端口")
        private void ScanSelectedPeerPorts(int scanMode = 0)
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
            if (scanMode == 1 || scanMode == 2)
            {
                lock (portRules)
                {
                    foreach (var r in portRules)
                    {
                        bool isPeerScope = !string.IsNullOrEmpty(r.Scope) && string.Equals(r.Scope, id, StringComparison.OrdinalIgnoreCase);
                        bool match = (scanMode == 1) ? isPeerScope : (string.IsNullOrEmpty(r.Scope) || isPeerScope);
                        if (r.Port >= 1 && r.Port <= 65535 && match)
                        {
                            if (!scanSet.Contains(r.Port)) scanSet.Add(r.Port);
                        }
                    }
                }
            }

            if ((scanMode == 0 || scanMode == 2) && cmbExtraPorts != null)
            {
                string extraExpr = cmbExtraPorts.Text.Trim();
                var extraPorts = ParsePortExpression(extraExpr);
                if (extraPorts.Count > 0)
                {
                    RememberPortInput(extraExpr);
                    foreach (int ep in extraPorts)
                    {
                        if (!scanSet.Contains(ep)) scanSet.Add(ep);
                    }
                }
                if (scanMode == 2)
                {
                    foreach (var obj in cmbExtraPorts.Items)
                    {
                        string itemExpr = (obj ?? "").ToString().Trim();
                        foreach (int hp in ParsePortExpression(itemExpr))
                        {
                            if (!scanSet.Contains(hp)) scanSet.Add(hp);
                        }
                    }
                }
            }
            scanSet.Sort();
            if (scanSet.Count == 0)
            {
                string msg = scanMode == 1
                    ? "当前没有为该邻居配置任何专属应用端口。\n请先通过右键「自定义连接 / 添加专属应用...」添加。"
                    : (scanMode == 0
                        ? "请在「检测端口」输入框中填写要检测的端口（如 22, 3389 或 8080-8090）。"
                        : "当前没有配置端口规则，且下拉列表与输入框为空。\n请输入端口或先在「端口规则」中添加。");
                MessageBox.Show(msg, "未指定端口", MessageBoxButtons.OK, MessageBoxIcon.Information);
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

        private int GetRemoteDesktopPort()
        {
            int p;
            if (txtRdpPort != null && int.TryParse(txtRdpPort.Text.Trim(), out p) && p >= 1 && p <= 65535)
                return p;
            return 5980;
        }

        private void LaunchBuiltinRemoteDesktop(string id, string vip)
        {
            if (string.IsNullOrWhiteSpace(vip))
            {
                AppendLog("[WARN] 目标节点 " + id + " 暂无虚拟 IP，无法启动远程桌面。");
                return;
            }
            string url = "http://" + vip.Trim() + ":" + GetRemoteDesktopPort() + "/";
            AppendLog("[GUI] 正在打开 " + id + " 内置远程桌面: " + url);
            try
            {
                string[] browserCandidates = new[]
                {
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft\Edge\Application\msedge.exe"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Microsoft\Edge\Application\msedge.exe"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Google\Chrome\Application\chrome.exe"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Google\Chrome\Application\chrome.exe")
                };
                foreach (var exe in browserCandidates)
                {
                    if (File.Exists(exe))
                    {
                        Process.Start(new ProcessStartInfo
                        {
                            FileName = exe,
                            Arguments = "--app=" + url,
                            UseShellExecute = true
                        });
                        return;
                    }
                }
                Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
            }
            catch (Exception ex)
            {
                AppendLog("[ERR] 启动内置远程桌面窗口失败: " + ex.Message);
            }
        }

        private void BuildPeerContextMenu(ListViewItem item)
        {
            peerMenu.Items.Clear();
            string id = item.SubItems[0].Text;
            string vip = item.SubItems[1].Text;
            string portsText = item.SubItems[5].Text;

#if !LITE
            var rdpItem = new ToolStripMenuItem("远程桌面（内置免确认）");
            rdpItem.Click += (s, e) => LaunchBuiltinRemoteDesktop(id, vip);
            peerMenu.Items.Add(rdpItem);

            bool hasSSHPort22 = Regex.IsMatch(portsText ?? "", @"(?<!\d)22(?!\d)");
            int sshRulePort = 0;
            lock (portRules)
            {
                foreach (var r in portRules)
                {
                    if (string.Equals(r.Scope ?? "", id, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(r.Protocol ?? "", "SSH", StringComparison.OrdinalIgnoreCase))
                    {
                        sshRulePort = r.Port;
                        break;
                    }
                }
            }
            if (hasSSHPort22 || sshRulePort > 0)
            {
                int targetSSHPort = sshRulePort > 0 ? sshRulePort : 22;
                var sshItem = new ToolStripMenuItem("SSH 终端连接（" + targetSSHPort + "）");
                sshItem.Click += (s, e) => LaunchForPort(id, vip, targetSSHPort);
                peerMenu.Items.Add(sshItem);
            }
            peerMenu.Items.Add(new ToolStripSeparator());
#endif

            var scanItem = new ToolStripMenuItem("检测 " + id + " 端口");
#if LITE
            scanItem.Click += (s, e) => ScanSelectedPeerPorts(2);
#else
            scanItem.Text = "检测 " + id + " 应用端口";
            scanItem.Click += (s, e) => ScanSelectedPeerPorts(1);
#endif
            peerMenu.Items.Add(scanItem);

            var relayItem = new ToolStripMenuItem("切换 " + id + " 为中继");
            relayItem.Click += (s, e) => SendPeerMode(id, "relay");
            var p2pItem = new ToolStripMenuItem("恢复 " + id + " 为 P2P 直连");
            p2pItem.Click += (s, e) => SendPeerMode(id, "p2p");
#if !LITE
            var customItem = new ToolStripMenuItem("自定义连接 / 添加 " + id + " 专属应用...");
            customItem.Click += (s, e) => OpenCustomConnectDialog(id, vip);
            var cfgItem = new ToolStripMenuItem("管理 " + id + " 专属应用...");
            cfgItem.Click += (s, e) => OpenPortRulesDialog(id);
            peerMenu.Items.Add(new ToolStripSeparator());
            peerMenu.Items.Add(customItem);
            peerMenu.Items.Add(cfgItem);
#endif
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

#if !LITE
            if (launchList.Count > 0)
            {
                peerMenu.Items.Add(new ToolStripSeparator());
                int currentDefPort = GetPeerDefaultPort(id);
                foreach (int port in launchList)
                {
                    int pCopy = port;
                    var r = FindPortRule(id, pCopy);
                    string scopeTag = (r != null && !string.IsNullOrEmpty(r.Scope)) ? " [专属]" : "";
                    string onlineTag = openList.Contains(pCopy) ? " [在线]" : "";
                    string defTag = (pCopy == currentDefPort) ? " [默认]" : "";
                    var mi = new ToolStripMenuItem("连接 " + pCopy + " (" + GetPortLabel(id, pCopy) + ")" + defTag + scopeTag + onlineTag);
                    mi.Click += (s, e) => LaunchForPort(id, vip, pCopy);
                    peerMenu.Items.Add(mi);
                }

                var defMenu = new ToolStripMenuItem("设为双击默认应用");
                foreach (int port in launchList)
                {
                    int pCopy = port;
                    var r = FindPortRule(id, pCopy);
                    string scopeTag = (r != null && !string.IsNullOrEmpty(r.Scope)) ? " [专属]" : "";
                    var sub = new ToolStripMenuItem(pCopy + " (" + GetPortLabel(id, pCopy) + ")" + scopeTag)
                    {
                        Checked = (pCopy == currentDefPort)
                    };
                    sub.Click += (s, e) =>
                    {
                        SetPeerDefaultPort(id, pCopy);
                        AppendLog("[GUI] 已设置 " + id + " 的双击默认应用: " + pCopy + " (" + GetPortLabel(id, pCopy) + ")");
                        lblPeers.Text = "已设置 " + id + " 默认连接端口: " + pCopy + "  （双击其他列直接连接）";
                    };
                    defMenu.DropDownItems.Add(sub);
                }
                if (currentDefPort > 0)
                {
                    defMenu.DropDownItems.Add(new ToolStripSeparator());
                    var clrItem = new ToolStripMenuItem("清除默认应用（恢复双击检测端口）");
                    clrItem.Click += (s, e) =>
                    {
                        SetPeerDefaultPort(id, 0);
                        AppendLog("[GUI] 已清除 " + id + " 的双击默认应用");
                    };
                    defMenu.DropDownItems.Add(clrItem);
                }
                peerMenu.Items.Add(defMenu);
            }
#endif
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
            string argsTpl = "";
            string user = (rule != null) ? (rule.User ?? "").Trim() : "";
            LaunchWithProtocol(vip, port, proto, exe, argsTpl, user);
        }

        private void LaunchWithProtocol(string vip, int port, string proto, string customExe, string argsTpl, string user = "")
        {
            try
            {
                proto = (proto ?? "TCP").ToUpperInvariant();
                user = (user ?? "").Trim();
                string target = string.IsNullOrEmpty(user) ? vip : (user + "@" + vip);
                if (!string.IsNullOrEmpty(customExe))
                {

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
                        string exeName = Path.GetFileName(customExe).ToLowerInvariant();
                        switch (proto)
                        {
                            case "SSH":
                                if (exeName.Contains("mobaxterm"))
                                    args = "-newtab \"ssh -p " + port + " " + target + "\"";
                                else if (exeName.Contains("putty"))
                                    args = "-ssh -P " + port + " " + target;
                                else if (exeName.Contains("xshell"))
                                    args = "ssh://" + target + ":" + port;
                                else if (exeName.Contains("securecrt"))
                                    args = string.IsNullOrEmpty(user)
                                        ? ("/SSH2 /P " + port + " " + vip)
                                        : ("/SSH2 /P " + port + " /L " + user + " " + vip);
                                else
                                    args = "-p " + port + " " + target;
                                break;
                            case "RDP": args = "/v:" + vip + ":" + port; break;
                            case "HTTP": args = "http://" + vip + ":" + port; break;
                            case "HTTPS": args = "https://" + vip + ":" + port; break;
                            case "SMB": args = @"\\" + vip + @"\"; break;
                            case "VNC": args = vip + ":" + port; break;
                            default: args = vip + " " + port; break;
                        }
                    }
                    Process.Start(new ProcessStartInfo(customExe, args) { UseShellExecute = true });
                    AppendLog("[GUI] 已用自定义程序连接 " + proto + " " + vip + ":" + port + " -> " + Path.GetFileName(customExe) + " " + args);
                    return;
                }

                switch (proto)
                {
                    case "RDP":
                        Process.Start("mstsc.exe", "/v:" + vip + (port == 3389 ? "" : (":" + port)));
                        AppendLog("[GUI] 已拉起远程桌面: " + vip + ":" + port);
                        break;
                    case "SSH":
                        string cmdArgs = port == 22 ? ("/k ssh " + target) : ("/k ssh -p " + port + " " + target);
                        Process.Start(new ProcessStartInfo("cmd.exe", cmdArgs) { UseShellExecute = true });
                        AppendLog("[GUI] 已拉起 cmd 执行: ssh " + (port == 22 ? "" : ("-p " + port + " ")) + target);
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

        private int GetPeerDefaultPort(string peerId)
        {
            if (string.IsNullOrEmpty(peerId)) return 0;
            lock (peerDefaultPorts)
            {
                int p;
                if (peerDefaultPorts.TryGetValue(peerId, out p) && p >= 1 && p <= 65535) return p;
            }
            return 0;
        }

        private void SetPeerDefaultPort(string peerId, int port)
        {
            if (string.IsNullOrEmpty(peerId)) return;
            lock (peerDefaultPorts)
            {
                if (port >= 1 && port <= 65535) peerDefaultPorts[peerId] = port;
                else peerDefaultPorts.Remove(peerId);
            }
            SaveDefaultRules();
        }

        private void LoadDefaultRules()
        {
            lock (peerDefaultPorts) { peerDefaultPorts.Clear(); }
            if (!File.Exists(defaultRulesPath)) return;
            try
            {
                foreach (var raw in File.ReadAllLines(defaultRulesPath, Encoding.UTF8))
                {
                    if (string.IsNullOrWhiteSpace(raw) || raw.StartsWith("#")) continue;
                    var parts = raw.Split('|');
                    if (parts.Length < 2) continue;
                    string pid = parts[0].Trim();
                    int p;
                    if (string.IsNullOrEmpty(pid) || !int.TryParse(parts[1].Trim(), out p) || p < 1 || p > 65535) continue;
                    lock (peerDefaultPorts) { peerDefaultPorts[pid] = p; }
                }
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 读取 default-rules.ini 失败: " + ex.Message);
            }
        }

        private void SaveDefaultRules()
        {
            try
            {
                var lines = new List<string> { "# peer_id|default_port" };
                lock (peerDefaultPorts)
                {
                    foreach (var kv in peerDefaultPorts)
                    {
                        lines.Add(kv.Key.Replace("|", "") + "|" + kv.Value);
                    }
                }
                File.WriteAllLines(defaultRulesPath, lines.ToArray(), new UTF8Encoding(false));
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 保存 default-rules.ini 失败: " + ex.Message);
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
                        Scope = parts.Length > 4 ? parts[4].Trim() : "",
                        User = parts.Length > 5 ? parts[5].Trim() : ""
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
                var lines = new List<string> { "# port|protocol|exe_path|args_template|scope(empty=global, or node_id)|user(optional)" };
                lock (portRules)
                {
                    foreach (var r in portRules)
                    {
                        lines.Add(r.Port + "|" + r.Protocol + "|" + (r.ExePath ?? "").Replace("|", "") + "|" + (r.Args ?? "").Replace("|", "") + "|" + (r.Scope ?? "").Replace("|", "") + "|" + (r.User ?? "").Replace("|", ""));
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
                dlg.Size = new Size(440, 285);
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

                var lblUser = new Label { Text = "帐号(选填):", Left = 16, Top = 94, Width = 80 };
                var txtUser = new TextBox { Left = 104, Top = 91, Width = 140 };
                var lblUserTip = new Label { Text = "可留空，拉起时不再弹窗询问", Left = 252, Top = 94, Width = 160, ForeColor = Color.FromArgb(100, 116, 139) };
                var lblTip = new Label { Text = "留空主程序则使用系统默认协议；SSH 会自动适配 MobaXterm/PuTTY/Xshell 等", Left = 16, Top = 126, Width = 400, ForeColor = Color.FromArgb(90, 100, 115) };
                var chkSave = new CheckBox { Text = "保存为仅 " + peerId + " 生效的专属应用（不影响其他邻居）", Left = 16, Top = 154, Width = 390, Checked = true };

                var btnOk = new Button { Text = "立即连接", Left = 228, Top = 190, Width = 88, Height = 30, DialogResult = DialogResult.OK };
                var btnCancel = new Button { Text = "取消", Left = 324, Top = 190, Width = 84, Height = 30, DialogResult = DialogResult.Cancel };
                dlg.Controls.AddRange(new Control[] { lblP, txtP, lblProto, cmbProto, lblExe, txtExe, btnBrowse, lblUser, txtUser, lblUserTip, lblTip, chkSave, btnOk, btnCancel });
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
                string user = txtUser.Text.Trim();

                if (chkSave.Checked)
                {
                    lock (portRules)
                    {
                        portRules.RemoveAll(r => r.Port == port && string.Equals(r.Scope ?? "", peerId ?? "", StringComparison.OrdinalIgnoreCase));
                        portRules.Add(new PortRule { Port = port, Protocol = proto, ExePath = exe, Args = "", Scope = peerId ?? "", User = user });
                    }
                    SavePortRules();
                }
                LaunchWithProtocol(vip, port, proto, exe, "", user);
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
                lv.Columns.Add("范围", 78);
                lv.Columns.Add("端口", 52);
                lv.Columns.Add("协议", 58);
                lv.Columns.Add("帐号", 74);
                lv.Columns.Add("自定义主程序（留空用系统默认）", 340);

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
                                r.User ?? "",
                                string.IsNullOrEmpty(r.ExePath) ? "(系统默认)" : r.ExePath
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

                var lblUser = new Label { Text = "帐号(选填):", Left = 14, Top = 260, Width = 72 };
                var txtUser = new TextBox { Left = 88, Top = 257, Width = 140 };
                var lblUserTip = new Label { Text = "可留空，双击拉起程序时不再弹窗询问", Left = 240, Top = 260, Width = 360, ForeColor = Color.FromArgb(100, 116, 139) };

                var lblNote = new Label
                {
                    Text = "说明：主程序留空使用系统默认协议；SSH 会自动匹配 MobaXterm/PuTTY/Xshell/SecureCRT 参数。",
                    Left = 14, Top = 290, Width = 596, ForeColor = Color.FromArgb(90, 100, 115)
                };

                lv.SelectedIndexChanged += (s, e) =>
                {
                    if (lv.SelectedItems.Count == 0) return;
                    var item = lv.SelectedItems[0];
                    txtP.Text = item.SubItems[1].Text;
                    cmbProto.SelectedItem = item.SubItems[2].Text;
                    txtUser.Text = item.SubItems[3].Text;
                    txtExe.Text = item.SubItems[4].Text == "(系统默认)" ? "" : item.SubItems[4].Text;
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
                            Args = "",
                            Scope = scope,
                            User = txtUser.Text.Trim()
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
                dlg.Controls.AddRange(new Control[] { lv, lblP, txtP, lblProto, cmbProto, lblExe, txtExe, btnBrowse, lblUser, txtUser, lblUserTip, lblNote, btnAdd, btnDel, btnClose });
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
            string tunName = string.IsNullOrWhiteSpace(txtTunName.Text) ? "df5cp2p0" : txtTunName.Text.Trim();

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
#if LITE
            sb.AppendLine("  \"debug\": " + (chkDebug.Checked ? "true" : "false"));
#else
            sb.AppendLine("  \"debug\": " + (chkDebug.Checked ? "true" : "false") + ",");
            sb.AppendLine("  \"remote_desktop_enabled\": " + (chkRdpEnabled.Checked ? "true" : "false") + ",");
            sb.AppendLine("  \"remote_desktop_password\": \"" + EscJson(txtRdpPass.Text) + "\",");
            sb.AppendLine("  \"remote_desktop_port\": " + GetRemoteDesktopPort());
#endif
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
            txtTunName.Text = "df5cp2p0";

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
#if !LITE
                suppressRdpAutoRestart = true;
                try
                {
                    chkRdpEnabled.Checked = Regex.IsMatch(json, "\"remote_desktop_enabled\"\\s*:\\s*true");
                    txtRdpPass.Text = ExtractJsonString(json, "remote_desktop_password", "");
                    var pm = Regex.Match(json, "\"remote_desktop_port\"\\s*:\\s*(\\d+)");
                    txtRdpPort.Text = pm.Success ? pm.Groups[1].Value : "5980";
                }
                finally
                {
                    suppressRdpAutoRestart = false;
                }
#endif
            }
            catch (Exception ex)
            {
                AppendLog("[WARN] 读取 agent.json 失败: " + ex.Message);
            }
        }
    }
}
