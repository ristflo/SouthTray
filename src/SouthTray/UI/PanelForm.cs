using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace SouthTray
{
    sealed class Choice
    {
        public string Text; public Target Target;
        public Choice(string text, Target target) { Text = text; Target = target; }
        public override string ToString() { return Text; }
    }

    sealed class PanelForm : Form
    {
        readonly Tray tray;
        readonly Panel dot = new Panel();
        readonly Label lblVia = new Label();     // under the state: the client and protocol in use (or next in use)
        readonly Label lblState = new Label(), lblDetail = new Label(), lblSelf = new Label(), lblPeers = new Label(), lblStatus = new Label();
        readonly Button btnToggle = new Button(), btnConnect = new Button();
        readonly ComboBox cbWhere = new ComboBox();
        readonly CheckBox chkMesh = new CheckBox(), chkClose = new CheckBox(), chkAuto = new CheckBox(), chkBlock = new CheckBox();
        readonly CheckBox chkThreat = new CheckBox(), chkDarkWeb = new CheckBox(), chkUpdater = new CheckBox(), chkAnalytics = new CheckBox();     // NordVPN's extras: ticked = may run
        readonly Button btnAnalysis = new Button();
        string action = "", actionShown = "";  // what the button in the box under the status line does, see RefreshView
        string resetAction = "";               // what the reset button does, as its caption says (Tray.ResetAction)
        readonly ListView lvPeers = new ListView();
        readonly Button btnOpenApp = new Button(), btnExit = new Button(), btnRefresh = new Button(), btnReset = new Button(), btnAction = new Button();
        // under the status line: what needs doing, with its button ("Action needed" in amber when only the user can do it)
        readonly Panel actionBox = new Panel();
        readonly Label lblAction = new Label();
        readonly ComboBox cbProtocol = new ComboBox();
        bool protocolFilled, protocolForOvpn;
        // read when the window opens and after each action, not at every refresh (registry, OpenVPN's service, DPAPI)
        bool envOvpnInstalled, envOvpnExe, envCred, envAutostart;
        string envOvpnVersion = "", envOvpnMissing = "";
        ToolTip resetTips, actionTips;

        // NordVPN's settings keys, as the features are called in its app
        public static string ExtrasNames(List<string> keys)
        {
            List<string> r = new List<string>();
            foreach (string key in keys)
            {
                bool again = key.StartsWith("on again: ", StringComparison.Ordinal);
                string k = again ? key.Substring(10) : key;
                string n = again ? null : k == "protocol" ? "the protocol" : k == "CyberSec" ? "CyberSec" : k.IndexOf("DarkWeb", StringComparison.Ordinal) >= 0 || k.IndexOf("Monitor", StringComparison.Ordinal) >= 0 ? (k.IndexOf("Pro", StringComparison.Ordinal) >= 0 ? "Dark Web Monitor Pro" : "Dark Web Monitor") : "Threat Protection";
                if (n == null) n = (k.IndexOf("DarkWeb", StringComparison.Ordinal) >= 0 ? "Dark Web Monitor" : "Threat Protection") + " on again";
                if (!r.Contains(n)) r.Add(n);
            }
            return string.Join(", ", r.ToArray());
        }
        CountryList countries;
        bool filling, countriesRequested;
        // client choice and the OpenVPN options
        readonly RadioButton rbNord = new RadioButton(), rbOvpn = new RadioButton();
        // the networks that can bypass the tunnel: one tick box per entry of bypass-networks.txt, made in BuildBypassBoxes
        readonly TableLayoutPanel bypassBoxes = new TableLayoutPanel();
        readonly List<CheckBox> bypassChecks = new List<CheckBox>();
        readonly Label lblNoBypass = new Label();
        // which traffic the tunnel carries: everything except the ticked networks, or only those
        readonly RadioButton rbExcept = new RadioButton(), rbOnly = new RadioButton();
        readonly ToolTip bypassTips = new ToolTip();
        readonly ToolTip connectionTips = new ToolTip();
        string lastVpnProtocol = "";
        string bypassBuiltFor;                 // the names and the way to route the tick boxes were made for
        readonly TextBox tbName = new TextBox(), tbNets = new TextBox();
        readonly Button btnAdd = new Button(), btnRemove = new Button();
        readonly Button btnCred = new Button(), btnInstall = new Button();
        readonly Label lblOvpn = new Label(), lblBypass = new Label();
        readonly TableLayoutPanel ovpnBox = new TableLayoutPanel();
        readonly System.Windows.Forms.Timer bypassDelay = new System.Windows.Forms.Timer();     // see the bypass check boxes
        readonly System.Windows.Forms.Timer switchDelay = new System.Windows.Forms.Timer();     // see SwitchSoon
        // what was saved when the first change was made: if another process ("--do") changes that before the switch, its choice counts
        string switchFrom = "";
        string SavedChoice { get { return tray.Preferences.Last + "|" + tray.Preferences.Client; } }
        void SwitchSoon() { if (filling) return; if (!switchDelay.Enabled) switchFrom = SavedChoice; switchDelay.Stop(); switchDelay.Start(); }
        // closes by itself after 10 s without use (no click, no key, the mouse not over it)
        readonly System.Windows.Forms.Timer idle = new System.Windows.Forms.Timer();
        DateTime lastUse = DateTime.Now;
        public bool DialogOpen;
#if TESTHOOKS
        public static bool IgnoreDeactivate;   // only for "--idle-test"
#else
        const bool IgnoreDeactivate = false;
#endif

        const string Dot = "\u00B7";
        static Label Rule() { Label l = new Label(); l.AutoSize = false; l.Height = 1; l.Dock = DockStyle.Fill; l.BackColor = SystemColors.ControlDark; l.Margin = new Padding(0, 8, 0, 8); return l; }

        public PanelForm(Tray owner)
        {
            tray = owner;
            Text = "SouthTray " + AppInfo.Version; Font = new Font("Segoe UI", 9f);
            AutoScaleDimensions = new SizeF(7f, 15f); AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedToolWindow; ShowInTaskbar = false; TopMost = true; StartPosition = FormStartPosition.Manual;
            AutoSize = true; AutoSizeMode = AutoSizeMode.GrowAndShrink; Padding = new Padding(12, 10, 12, 10); KeyPreview = true;
            int line = Font.Height;     // one line of text in pixels (16 at 100 %, 20 at 125 %): the fixed heights below count in lines

            TableLayoutPanel root = new TableLayoutPanel();
            root.AutoSize = true; root.AutoSizeMode = AutoSizeMode.GrowAndShrink; root.ColumnCount = 1;
            root.Location = new Point(Padding.Left, Padding.Top); root.Margin = Padding.Empty;     // not docked: the window can scroll it
            content = root;
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 372f));

            // state
            TableLayoutPanel head = new TableLayoutPanel();
            head.AutoSize = true; head.ColumnCount = 3; head.Dock = DockStyle.Fill; head.Margin = Padding.Empty;
            head.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 26f)); head.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); head.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            dot.Size = new Size(16, 16); dot.Margin = new Padding(2, 6, 0, 0);
            dot.Paint += delegate(object s, PaintEventArgs e) { e.Graphics.SmoothingMode = SmoothingMode.AntiAlias; using (SolidBrush b = new SolidBrush(Tray.StateColor(tray.Busy || (tray.State.RouteWarning && !tray.Unhealthy), tray.State.HasTunnel, tray.Unhealthy))) e.Graphics.FillEllipse(b, 1, 1, dot.Width - 3, dot.Height - 3); };
            lblState.AutoSize = true; lblState.Font = new Font("Segoe UI Semibold", 11.5f); lblState.Margin = new Padding(0, 0, 0, 0);
            // fixed sizes for everything whose text changes, so that the window keeps its size and nothing moves (two lines here)
            lblDetail.AutoSize = false; lblDetail.Size = new Size(240, 2 * line + 2); lblDetail.AutoEllipsis = true; lblDetail.ForeColor = SystemColors.GrayText; lblDetail.Margin = new Padding(2, 0, 0, 0);
            FlowLayoutPanel texts = new FlowLayoutPanel(); texts.FlowDirection = FlowDirection.TopDown; texts.AutoSize = true; texts.WrapContents = false; texts.Margin = Padding.Empty;
            lblVia.AutoSize = true; lblVia.Padding = new Padding(5, 1, 5, 1); lblVia.Margin = new Padding(2, 1, 0, 3); lblVia.Font = new Font(Font, FontStyle.Bold);
            texts.Controls.Add(lblState); texts.Controls.Add(lblVia); texts.Controls.Add(lblDetail);
            btnToggle.AutoSize = true; btnToggle.MinimumSize = new Size(96, 30); btnToggle.Anchor = AnchorStyles.Right | AnchorStyles.Top; btnToggle.Margin = new Padding(0, 2, 0, 0);
            btnToggle.Click += delegate { tray.Toggle(); };
            head.Controls.Add(dot, 0, 0); head.Controls.Add(texts, 1, 0); head.Controls.Add(btnToggle, 2, 0);
            root.Controls.Add(head);
            root.Controls.Add(Rule());

            // client
            FlowLayoutPanel client = new FlowLayoutPanel(); client.AutoSize = true; client.WrapContents = false; client.Margin = new Padding(0, 0, 0, 6); client.Dock = DockStyle.Fill;
            Label lc = new Label(); lc.Text = "Connect with"; lc.AutoSize = true; lc.Margin = new Padding(0, 5, 10, 0);
            rbNord.Text = "NordVPN app"; rbNord.AutoSize = true; rbNord.Margin = new Padding(0, 2, 12, 0);
            rbOvpn.Text = "OpenVPN"; rbOvpn.AutoSize = true; rbOvpn.Margin = new Padding(0, 2, 0, 0);
            EventHandler clientChanged = delegate
            {
                if (filling) return;
                string c = rbOvpn.Checked ? "openvpn" : "nordvpn";
                if (c == (tray.Preferences.OpenVpnMode ? "openvpn" : "nordvpn")) return;
                // connected: only tried until the switch has begun, so that a cancelled question leaves the working client
                if (tray.State.HasTunnel || OpenVpn.Running) tray.Preferences.Trying = c == tray.Preferences.Client ? "" : c;
                else { tray.Preferences.Trying = ""; tray.Preferences.Client = c; tray.Preferences.Save(); }
                Log.Write("client: " + c);
                RefreshView(); SwitchSoon();
            };
            rbNord.CheckedChanged += clientChanged; rbOvpn.CheckedChanged += clientChanged;
            client.Controls.Add(lc); client.Controls.Add(rbNord); client.Controls.Add(rbOvpn);
            root.Controls.Add(client);

            // the protocol: of the NordVPN app (NordLynx, OpenVPN UDP or TCP, or NordVPN's own choice), or of OpenVPN (UDP, TCP)
            TableLayoutPanel proto = new TableLayoutPanel(); proto.AutoSize = true; proto.ColumnCount = 2; proto.Dock = DockStyle.Fill; proto.Margin = new Padding(0, 0, 0, 6);
            proto.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); proto.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            Label lp = new Label(); lp.Text = "Protocol"; lp.AutoSize = true; lp.Anchor = AnchorStyles.Left; lp.Margin = new Padding(0, 0, 10, 0);
            cbProtocol.DropDownStyle = ComboBoxStyle.DropDownList; cbProtocol.Dock = DockStyle.Fill; cbProtocol.Margin = new Padding(0, 2, 0, 0);
            cbProtocol.SelectedIndexChanged += delegate { if (!filling) { tray.ProtocolChosen(cbProtocol.SelectedIndex); SwitchSoon(); } };
            proto.Controls.Add(lp, 0, 0); proto.Controls.Add(cbProtocol, 1, 0);
            root.Controls.Add(proto);

            // where
            TableLayoutPanel where = new TableLayoutPanel();
            where.AutoSize = true; where.ColumnCount = 3; where.Dock = DockStyle.Fill; where.Margin = Padding.Empty;
            where.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); where.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); where.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            Label l1 = new Label(); l1.Text = "Location"; l1.AutoSize = true; l1.Anchor = AnchorStyles.Left; l1.Margin = new Padding(0, 0, 10, 0);
            cbWhere.DropDownStyle = ComboBoxStyle.DropDownList; cbWhere.Dock = DockStyle.Fill; cbWhere.MaxDropDownItems = 18; cbWhere.Margin = new Padding(0, 4, 8, 0);
            btnConnect.Text = "Connect"; btnConnect.AutoSize = true; btnConnect.MinimumSize = new Size(96, 30); btnConnect.Anchor = AnchorStyles.Right; btnConnect.Margin = Padding.Empty;
            btnConnect.Click += delegate { switchDelay.Stop(); Choice c = cbWhere.SelectedItem as Choice; if (c != null) tray.ConnectTo(c.Target); };
            cbWhere.SelectionChangeCommitted += delegate
            {
                Choice c = cbWhere.SelectedItem as Choice;
                if (c != null && !tray.State.HasTunnel && !OpenVpn.Running && c.Target.ToString() != tray.Preferences.Last.ToString())
                {   // not connected: keep it for the next connection (Connect, the double-click on the icon, sign-in)
                    tray.Preferences.Last = c.Target; tray.Preferences.Save(); Log.Write("location for the next connection: " + c.Target.Label);
                }
                SwitchSoon();
            };
            where.Controls.Add(l1, 0, 0); where.Controls.Add(cbWhere, 1, 0); where.Controls.Add(btnConnect, 2, 0);
            root.Controls.Add(where);

            // OpenVPN: what bypasses the tunnel, credentials, installation
            ovpnBox.AutoSize = true; ovpnBox.ColumnCount = 1; ovpnBox.Dock = DockStyle.Fill; ovpnBox.Margin = new Padding(0, 8, 0, 0);
            // always shown; with the NordVPN app unticked and grey (it sends everything through the tunnel) - the saved choice
            // stays and comes back with OpenVPN
            lblBypass.Text = "Through the tunnel (only with OpenVPN):"; lblBypass.AutoSize = true; lblBypass.Margin = new Padding(0, 0, 0, 2);
            rbExcept.Text = "Everything, except the networks ticked here:"; rbOnly.Text = "Only the networks ticked here:";
            foreach (RadioButton rb in new RadioButton[] { rbExcept, rbOnly }) { rb.AutoSize = true; rb.Margin = new Padding(8, 0, 0, 1); }
            // one handler: changing the choice fires for both buttons
            rbOnly.CheckedChanged += delegate
            {
                if (filling || rbOnly.Checked == tray.Preferences.OnlyListed) return;
                tray.Preferences.OnlyListed = rbOnly.Checked; tray.Preferences.Save();
                Log.Write("OpenVPN routing: " + (tray.Preferences.OnlyListed ? "only the ticked networks" : "everything except the ticked networks") + " through the tunnel");
                tray.Message = ConnectionCoordinator.OnlyNote(tray.Preferences);
                BypassListChanged(true);
            };
            Label lb = lblBypass;
            bypassBoxes.AutoSize = true; bypassBoxes.ColumnCount = 1; bypassBoxes.Dock = DockStyle.Fill; bypassBoxes.Margin = Padding.Empty;
            bypassTips.AutoPopDelay = 20000;
            lblNoBypass.AutoSize = true; lblNoBypass.ForeColor = SystemColors.GrayText; lblNoBypass.Margin = new Padding(24, 0, 0, 2);
            lblNoBypass.Text = "None yet: add one below (name, then networks).";
            BuildBypassBoxes();
            FlowLayoutPanel credRow = new FlowLayoutPanel(); credRow.AutoSize = true; credRow.WrapContents = false; credRow.Margin = new Padding(0, 4, 0, 0);
            lblOvpn.AutoSize = true; lblOvpn.ForeColor = SystemColors.GrayText; lblOvpn.Margin = new Padding(0, 0, 8, 0);
            btnCred.Text = "Service credentials"; btnCred.AutoSize = true; btnCred.Margin = new Padding(0, 0, 12, 0);
            btnCred.Click += delegate { DialogOpen = true; try { tray.EditCredentials(); } finally { DialogOpen = false; lastUse = DateTime.Now; } ReadEnvironment(); RefreshView(); };
            btnInstall.Text = "Install OpenVPN"; btnInstall.AutoSize = true; btnInstall.Margin = Padding.Empty;
            btnInstall.Click += delegate { DialogOpen = true; try { tray.InstallOpenVpn(null); } finally { DialogOpen = false; lastUse = DateTime.Now; } };
            credRow.Controls.Add(lblOvpn); credRow.Controls.Add(btnCred); credRow.Controls.Add(btnInstall);
            // a new entry: its name and its networks (and DNS domains); Add puts it into the list, ticked
            TableLayoutPanel addRow = new TableLayoutPanel(); addRow.AutoSize = true; addRow.ColumnCount = 4; addRow.Dock = DockStyle.Fill; addRow.Margin = new Padding(8, 2, 0, 0);
            addRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 92f)); addRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            addRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); addRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tbName.Dock = DockStyle.Fill; tbName.Margin = new Padding(0, 2, 4, 0); tbName.MaxLength = RouteList.MaxName;
            tbNets.Dock = DockStyle.Fill; tbNets.Margin = new Padding(0, 2, 6, 0);
            btnAdd.Text = "Add"; btnAdd.AutoSize = true; btnAdd.MinimumSize = new Size(48, 26); btnAdd.Margin = new Padding(0, 0, 4, 0);
            btnRemove.Text = "Remove ..."; btnRemove.AutoSize = true; btnRemove.MinimumSize = new Size(48, 26); btnRemove.Margin = Padding.Empty;
            btnAdd.Click += delegate { AddBypass(); };
            btnRemove.Click += delegate { RemoveBypass(); };
            KeyEventHandler enter = delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; AddBypass(); } };
            tbName.KeyDown += enter; tbNets.KeyDown += enter;
            // grey hints inside the empty fields (EM_SETCUEBANNER)
            tbName.HandleCreated += delegate { SendMessage(tbName.Handle, 0x1501, (IntPtr)1, "Name"); };
            tbNets.HandleCreated += delegate { SendMessage(tbNets.Handle, 0x1501, (IntPtr)1, "a.b.c.d/n, ..."); };
            addRow.Controls.Add(tbName, 0, 0); addRow.Controls.Add(tbNets, 1, 0); addRow.Controls.Add(btnAdd, 2, 0); addRow.Controls.Add(btnRemove, 3, 0);
            ovpnBox.Controls.Add(lb); ovpnBox.Controls.Add(rbExcept); ovpnBox.Controls.Add(rbOnly); ovpnBox.Controls.Add(bypassBoxes); ovpnBox.Controls.Add(addRow); ovpnBox.Controls.Add(credRow);
            root.Controls.Add(ovpnBox);
            root.Controls.Add(Rule());
            ToolTip otips = connectionTips; otips.AutoPopDelay = 20000;
            const string addTip = "A new entry for the list above: its name, and its addresses or networks -\n" +
                                  "IPv4 as a.b.c.d or a.b.c.d/n, separated by commas, for example\n" +
                                  "Office | 198.51.100.7, 203.0.113.0/24\n" +
                                  "Domain names among them are kept in the list, but change nothing: with \"Everything, except\",\n" +
                                  "names under the DNS domain of the network you are on are answered by its DNS servers anyway.\n" +
                                  "Add (or Enter) puts it into the list, ticked; the same name again changes that entry.\n" +
                                  "The list is the file bypass-networks.txt next to settings.txt.";
            otips.SetToolTip(tbName, addTip); otips.SetToolTip(tbNets, addTip); otips.SetToolTip(btnAdd, addTip);
            otips.SetToolTip(rbExcept, "All traffic goes through the tunnel; the ticked networks and private networks (10.x, 172.16-31.x,\n" +
                                       "192.168.x - NordVPN cannot reach them) go out directly. Names are answered by NordVPN's DNS,\n" +
                                       "those under the DNS domain of the network you are on by that network's DNS servers.\n" +
                                       "While connected, a change restarts the tunnel (about 10 seconds).");
            otips.SetToolTip(rbOnly, "Only traffic to the ticked networks goes through the tunnel; everything else goes out directly,\nwith your own address, as without VPN. Names are looked up by the DNS servers of the network you are on.\nThe entries are IPv4: a site that also has an IPv6 address may be reached directly over IPv6.\nThis choice has its own ticks. While connected, a change restarts the tunnel (a few seconds).");
            otips.SetToolTip(btnRemove, "Lists the entries to choose which ones to remove; also opens bypass-networks.txt for editing.");
            otips.SetToolTip(rbOvpn, "Connects with the OpenVPN community client and NordVPN's service credentials, without the NordVPN app.\nLets you choose which networks go through the tunnel. Meshnet still works through the NordVPN app.");
            otips.SetToolTip(rbNord, "Connects through the NordVPN app, started in the background for each command.\nEverything goes through the tunnel: the choice of networks below applies only to OpenVPN.");
            otips.SetToolTip(btnCred, "The username and password for manual setups from your Nord account (not your e-mail address and password).");

            // Meshnet
            TableLayoutPanel mesh = new TableLayoutPanel(); mesh.AutoSize = true; mesh.ColumnCount = 3; mesh.Dock = DockStyle.Fill; mesh.Margin = Padding.Empty;
            mesh.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); mesh.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); mesh.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            chkMesh.Text = "Meshnet"; chkMesh.AutoSize = true; chkMesh.AutoCheck = false; chkMesh.Font = new Font(Font, FontStyle.Bold); chkMesh.Margin = new Padding(0, 0, 10, 0);
            chkMesh.Click += delegate { tray.SetMeshnet(!chkMesh.Checked); };
            lblSelf.AutoSize = false; lblSelf.Height = line + 6; lblSelf.Dock = DockStyle.Fill; lblSelf.AutoEllipsis = true; lblSelf.TextAlign = ContentAlignment.MiddleLeft; lblSelf.ForeColor = SystemColors.GrayText; lblSelf.Margin = new Padding(0, 3, 0, 0);
            btnRefresh.Text = "Check again"; btnRefresh.AutoSize = true; btnRefresh.Margin = new Padding(6, 3, 0, 0); btnRefresh.Anchor = AnchorStyles.Right;
            btnRefresh.Click += delegate
            {
                tray.Run("Refreshing Meshnet devices ...", delegate
                {
                    tray.Coordinator.RefreshPeers();
                    tray.PeerStates = new Dictionary<string, string>();
                    tray.PingPeers();
                });
            };
            mesh.Controls.Add(chkMesh, 0, 0); mesh.Controls.Add(lblSelf, 1, 0); mesh.Controls.Add(btnRefresh, 2, 0);
            root.Controls.Add(mesh);
            lvPeers.View = View.Details; lvPeers.FullRowSelect = true; lvPeers.HeaderStyle = ColumnHeaderStyle.Nonclickable; lvPeers.Dock = DockStyle.Fill; lvPeers.Height = 132;
            lvPeers.Margin = new Padding(0, 6, 0, 2); lvPeers.BorderStyle = BorderStyle.FixedSingle; lvPeers.ShowItemToolTips = true;
            lvPeers.Columns.Add("Device", 140); lvPeers.Columns.Add("Address", 110); lvPeers.Columns.Add("State", 100);
            lvPeers.Resize += delegate { FitColumns(); };
            root.Controls.Add(lvPeers);
            lblPeers.AutoSize = false; lblPeers.Size = new Size(372, line + 2); lblPeers.AutoEllipsis = true; lblPeers.ForeColor = SystemColors.GrayText; lblPeers.Margin = Padding.Empty;
            root.Controls.Add(lblPeers);
            root.Controls.Add(Rule());

            // options
            chkClose.Text = "Close the NordVPN app automatically"; chkClose.AutoSize = true; chkClose.Margin = new Padding(0, 0, 0, 2);
            ToolTip tips = new ToolTip(); tips.AutoPopDelay = 20000;
            tips.SetToolTip(chkClose, "The NordVPN app is ended whenever it runs without an open window:\nafter each command sent from here, and when it sits in the tray.\nThe VPN and Meshnet stay as they are. While its window is open it is left alone.");
            tips.SetToolTip(btnConnect, "NordVPN picks the server in that location. While connected, choosing another location,\nclient or protocol switches the connection by itself; Reconnect connects anew.\nA double-click on the icon connects to the location used last, or disconnects.");
            tips.SetToolTip(chkMesh, "Changes the Meshnet setting of the NordVPN app and lets the app apply it.\nTakes about 20 seconds.");
            chkClose.CheckedChanged += delegate { if (!filling) { tray.Preferences.CloseNordApp = chkClose.Checked; tray.Preferences.Save(); Log.Write("close the NordVPN app automatically: " + (chkClose.Checked ? "yes" : "no")); } };
            chkAuto.Text = "Start with Windows"; chkAuto.AutoSize = true; chkAuto.Margin = new Padding(0, 0, 0, 2);
            tips.SetToolTip(chkAuto, "SouthTray brings Meshnet and the VPN back at sign-in. Meanwhile it keeps NordVPN's own start\nat sign-in off, and gives it back when this is unticked.");
            chkAuto.CheckedChanged += delegate
            {
                if (filling) return;
                try { Autostart.Enabled = chkAuto.Checked; tray.AutostartChanged(); } catch (Exception ex) { tray.Message = ex.Message; }
                try { envAutostart = Autostart.Enabled; } catch { }
                RefreshView();
            };
            chkBlock.Text = "Block traffic while the VPN is interrupted"; chkBlock.AutoSize = true; chkBlock.Margin = new Padding(0, 0, 0, 2);
            tips.SetToolTip(chkBlock, "After you connected, what belongs into the tunnel may leave this PC only through it. While the VPN is\ninterrupted or being restored, the PC is offline until it is back, or until you press \"" + Tray.AllowCaption + "\"\nor Disconnect. Local and excluded networks and security tools stay reachable. Programs may have to\nconnect again afterwards. WSL and Hyper-V machines are not blocked. Needs SouthTray running, and one administrator prompt the first time.");
            chkBlock.CheckedChanged += delegate { if (!filling) tray.BlockChosen(chkBlock.Checked); };
            // NordVPN's extras: ticked = SouthTray leaves it as NordVPN has it (and gives back what it changed); unticked = SouthTray
            // keeps it off (disables and stops its service, switches it off in NordVPN's settings). By default Threat Protection
            // and Dark Web Monitor are ticked, NordVPN's updater and analytics are not. The task for it is set up on request.
            // header: the explanation, and on the right the analysis of NordVPN's load
            TableLayoutPanel extrasHead = new TableLayoutPanel(); extrasHead.AutoSize = true; extrasHead.ColumnCount = 2; extrasHead.Dock = DockStyle.Fill; extrasHead.Margin = new Padding(0, 4, 0, 1);
            extrasHead.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); extrasHead.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            Label le = new Label(); le.Text = "NordVPN extras (unticked: kept off)"; le.AutoSize = true; le.Margin = Padding.Empty; le.Anchor = AnchorStyles.Left;
            btnAnalysis.Anchor = AnchorStyles.Right;
            extrasHead.Controls.Add(le, 0, 0); extrasHead.Controls.Add(btnAnalysis, 1, 0);
            FlowLayoutPanel extras = new FlowLayoutPanel(); extras.AutoSize = true; extras.FlowDirection = FlowDirection.TopDown; extras.WrapContents = false; extras.Margin = new Padding(14, 0, 0, 2);
            chkThreat.Text = "Threat Protection (with CyberSec)"; chkDarkWeb.Text = "Dark Web Monitor"; chkUpdater.Text = "NordVPN's updater"; chkAnalytics.Text = "Analytics (telemetry beyond the essential)";
            foreach (CheckBox c in new CheckBox[] { chkThreat, chkDarkWeb, chkUpdater, chkAnalytics })
            {
                c.AutoSize = true; c.Margin = new Padding(0, 0, 0, 1);
                c.CheckedChanged += delegate
                {
                    if (filling) return;
                    tray.Preferences.AllowThreat = chkThreat.Checked; tray.Preferences.AllowDarkWeb = chkDarkWeb.Checked; tray.Preferences.AllowUpdater = chkUpdater.Checked; tray.Preferences.AllowAnalytics = chkAnalytics.Checked;
                    // ticked: what came back on by itself is no longer a question
                    Predicate<string> stillOff = delegate(string k) { return (NordExtras.Of(new string[] { k }) & tray.Preferences.KeepOff) != 0; };
                    tray.Preferences.AccountSwitches = tray.Preferences.AccountSwitches.FindAll(stillOff); tray.Preferences.SwitchWatch = tray.Preferences.SwitchWatch.FindAll(stillOff);
                    tray.Preferences.Save();
                    Log.Write("NordVPN extras kept off by SouthTray: " + (tray.Preferences.KeepOff == Extra.None ? "none" : NordExtras.Names(tray.Preferences.KeepOff)));
                    // the helper is needed for an extra to keep off, or for one ticked again that SouthTray had changed
                    bool needed = tray.Preferences.KeepOff != Extra.None || NordExtras.State().Count > 0;
                    if (needed && !tray.HelperCan())
                        tray.UpdateHelper("SouthTray keeps the unticked NordVPN extras off with its helper, which runs with administrator rights through a scheduled task " +
                                          (ExtrasTask.Exists ? "that is older than this SouthTray." : "that is not set up yet."));
                    else tray.ExtrasChanged();
                };
                extras.Controls.Add(c);
            }
            tips.SetToolTip(chkThreat, "Ticked (the default): SouthTray leaves NordVPN's Threat Protection as it is (web and file protection,\nscanners, ad and tracker blocking; also CyberSec). Switch its parts on or off in the NordVPN app.\nUnticked: SouthTray disables its service, ends its processes and switches it off in NordVPN's settings.\nTicked again: what SouthTray changed comes back.");
            tips.SetToolTip(chkDarkWeb, "Ticked (the default): SouthTray leaves NordVPN's Dark Web Monitor as it is.\nUnticked: SouthTray switches it off in NordVPN's settings. It has no process of its own.\nIt follows your Nord account: if it is on there, the NordVPN app switches it on again at its next start,\nand SouthTray tells you to switch it off in the app instead.\nTicked again: switched on again, if SouthTray had switched it off.");
            tips.SetToolTip(chkAnalytics, "Ticked: NordVPN's data consent stays as chosen in the NordVPN app.\nUnticked (the default): SouthTray sets it to \"essential only\" - what the most restrictive choice in the app stores -\nso that NordVPN's telemetry sends only the events it calls essential. Applies at NordVPN's next start.\nTicked again: the value from before comes back.");
            tips.SetToolTip(chkUpdater, "Ticked: NordVPN's updater service runs and updates NordVPN by itself, also while SouthTray is closed.\nUnticked (the default): SouthTray disables it and looks for NordVPN updates itself while it runs (\"Update NordVPN\") -\nwith SouthTray closed, NordVPN then gets no updates.");
            tips.SetToolTip(le, "Unticked extras are kept off by SouthTray (the first untick sets up its task: one administrator prompt).\nChanging NordVPN's settings restarts its service, so that happens only while the VPN is off (or with \"Apply now\").");
            root.Controls.Add(chkClose); root.Controls.Add(chkAuto); root.Controls.Add(chkBlock); root.Controls.Add(extrasHead); root.Controls.Add(extras);
            // the status line, and under it the box with what needs doing and its button. One area of fixed height: the
            // window keeps its size whether either is shown, the button always sits at the same place; text that does
            // not fit ends in "..." and is shown whole as the tool tip.
            // room for two lines of status and three of action, with the button
            int buttonRow = Math.Max(26, line + 8) + 4, actionHeight = 3 * line + 2 + buttonRow + 12;
            Panel statusBox = new Panel(); statusBox.Size = new Size(372, 2 * line + 2 + 6 + actionHeight); statusBox.Margin = new Padding(0, 6, 0, 6);
            lblStatus.AutoSize = false; lblStatus.Dock = DockStyle.Fill; lblStatus.AutoEllipsis = true; lblStatus.Padding = new Padding(0, 0, 0, 6);
            lblAction.AutoSize = false; lblAction.Dock = DockStyle.Fill; lblAction.AutoEllipsis = true;
            Panel actionButtons = new Panel(); actionButtons.Dock = DockStyle.Bottom; actionButtons.Height = buttonRow;
            btnAction.Location = new Point(0, 4);
            actionButtons.Controls.Add(btnAction);
            actionBox.Dock = DockStyle.Bottom; actionBox.Height = actionHeight; actionBox.Padding = new Padding(8, 6, 8, 6); actionBox.Visible = false;
            actionBox.Controls.Add(lblAction); actionBox.Controls.Add(actionButtons);       // added last = docked first: the button row at the bottom
            btnAction.Click += delegate
            {
                if (action == "blocked") tray.AllowTraffic();
                else if (action == "blocksetup") tray.SetUpBlock();
                else if (action == "setup" || action == "tasks" || action == "conflict") tray.SetupReset();
                else if (action == "helper") tray.UpdateHelper("SouthTray keeps the unticked NordVPN extras off with its helper, which runs with administrator rights through a scheduled task " + (ExtrasTask.Exists ? "that is older than this SouthTray." : "that is not set up yet."));
                else if (action == "resetnow") tray.DoReset(resetAction);
                else if (action == "pipes") tray.ResetNord();
                else if (action == "extras") tray.RunExtras(true);
                else if (action == "leftover") tray.EndLeftovers();
                else if (action == "update") tray.UpdateNordVpnAsk();
            };
            actionTips = tips;
            statusBox.Controls.Add(lblStatus); statusBox.Controls.Add(actionBox);
            root.Controls.Add(statusBox);
            TableLayoutPanel foot = new TableLayoutPanel(); foot.AutoSize = true; foot.ColumnCount = 3; foot.Dock = DockStyle.Fill; foot.Margin = Padding.Empty;
            foot.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); foot.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); foot.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            FlowLayoutPanel middle = new FlowLayoutPanel(); middle.AutoSize = true; middle.WrapContents = false; middle.Margin = Padding.Empty; middle.Anchor = AnchorStyles.Left;
            btnOpenApp.Text = "Open NordVPN"; btnOpenApp.AutoSize = true; btnOpenApp.Margin = Padding.Empty; tips.SetToolTip(btnOpenApp, "Opens the NordVPN app with its window (its logo included).\nWhile its window is open, SouthTray leaves it alone.");
            btnAnalysis.Text = "Analysis"; btnAnalysis.AutoSize = true; btnAnalysis.Margin = Padding.Empty;
            btnAnalysis.Click += delegate { Hide(); tray.ShowAnalysis(); };
            tips.SetToolTip(btnAnalysis, "Measures the load of NordVPN's processes and services (and of SouthTray and OpenVPN):\nprocessor, memory, I/O operations and data read and written per hour.");
            btnOpenApp.Click += delegate
            {
                try
                {
                    if (!Nord.Installed) return;
                    if (Nord.OpenForUser()) Hide();
                    else { tray.Message = "SouthTray is working with the NordVPN app right now. Open it again in a moment."; RefreshView(); }
                }
                catch (Exception ex) { tray.Message = ex.Message; RefreshView(); }
            };
            btnReset.Text = "Reset connection"; btnReset.AutoSize = true; btnReset.Margin = new Padding(8, 0, 0, 0); btnReset.Anchor = AnchorStyles.Left;
            btnReset.Click += delegate { tray.DoReset(resetAction); };
            resetTips = tips;
            btnExit.Text = "Exit"; btnExit.AutoSize = true; btnExit.Margin = Padding.Empty; btnExit.Anchor = AnchorStyles.Right;
            btnExit.Click += delegate { tray.Quit(); };
            middle.Controls.Add(btnReset);
            foot.Controls.Add(btnOpenApp, 0, 0); foot.Controls.Add(middle, 1, 0); foot.Controls.Add(btnExit, 2, 0);
            root.Controls.Add(foot);
            Controls.Add(root);

            foreach (Button b in new Button[] { btnAnalysis, btnOpenApp, btnExit, btnRefresh, btnReset, btnAction, btnCred, btnInstall })
            {
                b.AutoSize = true; b.AutoSizeMode = AutoSizeMode.GrowAndShrink; b.MinimumSize = new Size(0, 26); b.Padding = new Padding(6, 0, 6, 0); b.UseVisualStyleBackColor = true;
            }
            KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) Hide(); };
            // behaves like a flyout: closes when another window is used, also while an action runs (a notification shows that
            // then, see Tray.UpdateNotices). Only a question of its own keeps it open - but not in front, see LeaveFront.
            Deactivate += delegate { if (!DialogOpen && !IgnoreDeactivate && Visible && Opacity > 0) { Log.Write("window closed: another window was activated"); Hide(); } };
            VisibleChanged += delegate { if (!Visible) tray.PanelWasHidden(); };
            FormClosing += delegate(object s, FormClosingEventArgs e) { if (e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); } };
            // a changed client, protocol or location switches the connection - after a short pause, so that going through
            // the choices with the arrow keys, or changing two of them, costs one switch
            switchDelay.Interval = 1500;
            switchDelay.Tick += delegate
            {
                if (cbWhere.DroppedDown || cbProtocol.DroppedDown || tray.Busy) return;     // try again at the next tick
                switchDelay.Stop();
                if (SavedChoice != switchFrom && (tray.State.HasTunnel || OpenVpn.Running))
                {
                    Log.Write("the change in the window was dropped: another SouthTray action chose something else meanwhile");
                    tray.Preferences.Trying = ""; FillLocations(null); RefreshView();
                    return;
                }
                Choice c = cbWhere.SelectedItem as Choice;
                if (c != null) tray.ApplyChoices(c.Target);
            };
            bypassDelay.Interval = 1500;
            bypassDelay.Tick += delegate { bypassDelay.Stop(); tray.ApplyBypass(); };
            idle.Interval = 500;
            idle.Tick += delegate
            {
                if (!Visible || Opacity == 0) return;
                if (LeaveFront()) return;
                bool editing = (tbName.Focused || tbNets.Focused) && (tbName.Text.Trim().Length > 0 || tbNets.Text.Trim().Length > 0);     // a new entry being typed
                if (DialogOpen || editing || cbWhere.DroppedDown || cbProtocol.DroppedDown || switchDelay.Enabled || Bounds.Contains(Cursor.Position)) { lastUse = DateTime.Now; return; }
                if ((DateTime.Now - lastUse).TotalSeconds > 10) { Log.Write("window closed: 10 s without use"); Hide(); }
            };
            HookUse(this);
            VisibleChanged += delegate { if (Visible) { lastUse = DateTime.Now; idle.Start(); } else idle.Stop(); };
            FillLocations(null);
        }

        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, string lParam);

        // Windows tells the window itself when it loses the focus, but not while one of its questions (a message, the
        // credentials) has it. So every half second: another program is in front, after this one was - then the window closes,
        // or with a question open, both go behind that program. A click on the tray icon brings them back (BringBack).
        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
        [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr window);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr window, int index);
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int cx, int cy, uint flags);
        delegate bool EachWindow(IntPtr window, IntPtr p);
        [DllImport("user32.dll")] static extern bool EnumThreadWindows(uint thread, EachWindow each, IntPtr p);
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
        [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
        const uint KeepPlace = 0x1 | 0x2 | 0x10 | 0x200;       // no size, no move, no activation, owner's order untouched
        bool wasInFront;
        bool LeaveFront()
        {
            IntPtr front = GetForegroundWindow(); uint process = 0;
            if (front == IntPtr.Zero) return false;
            GetWindowThreadProcessId(front, out process);
            if (process == GetCurrentProcessId()) { wasInFront = true; return false; }
            if (!wasInFront || IgnoreDeactivate) return false;
            if (!DialogOpen) { Log.Write("window closed: another program is in front"); Hide(); return true; }
            bool frontOnTop = (GetWindowLong(front, -20) & 0x8) != 0;
            foreach (IntPtr w in MyWindows())
            {
                if ((GetWindowLong(w, -20) & 0x8) == 0) continue;                  // went behind before; a question that came later did not
                SetWindowPos(w, (IntPtr)(-2), 0, 0, 0, 0, KeepPlace);              // not topmost any more
                if (!frontOnTop) SetWindowPos(w, front, 0, 0, 0, 0, KeepPlace);    // right behind the window in front
            }
            return true;
        }
        // the window and its questions, the lowest first; not the notifications and tool tips
        List<IntPtr> MyWindows()
        {
            List<IntPtr> r = new List<IntPtr>();
            EnumThreadWindows(GetCurrentThreadId(), delegate(IntPtr w, IntPtr p)
            {
                Control c = FromHandle(w);
                if (IsWindowVisible(w) && !(c is Notice) && (c is Form || (GetWindowLong(w, -16) & 0xC00000) == 0xC00000)) r.Insert(0, w);      // WS_CAPTION: a message box
                return true;
            }, IntPtr.Zero);
            return r;
        }
        public void BringBack()
        {
            wasInFront = false;            // stays up until it had the focus, also when Windows does not give it at once
            IntPtr top = Handle;
            foreach (IntPtr w in MyWindows()) { SetWindowPos(w, (IntPtr)(-1), 0, 0, 0, 0, KeepPlace); top = w; }
            SetForegroundWindow(top);      // the question, not the window that waits for its answer
        }

        // ---- the networks with their own route under OpenVPN (bypass-networks.txt, see RouteList)
        string BoxesFor() { return (tray.Preferences.OnlyListed ? "only|" : "except|") + NamesOf(tray.Preferences.Bypass); }
        static string NamesOf(List<RouteEntry> l) { return string.Join("|", l.ConvertAll(delegate(RouteEntry e) { return e.Name; }).ToArray()); }

        // one tick box per entry, in the order of the file; made again when entries were added, removed or edited by hand
        void BuildBypassBoxes()
        {
            List<RouteEntry> list = tray.Preferences.Bypass; bool only = tray.Preferences.OnlyListed;
            bypassBoxes.SuspendLayout();
            foreach (CheckBox c in bypassChecks) { bypassTips.SetToolTip(c, null); c.Dispose(); }
            bypassChecks.Clear(); bypassBoxes.Controls.Clear(); bypassBoxes.RowStyles.Clear();
            if (list.Count == 0) bypassBoxes.Controls.Add(lblNoBypass);
            int width = (int)content.ColumnStyles[0].Width - 24;
            foreach (RouteEntry entry in list)
            {
                RouteEntry e = entry;
                CheckBox c = new CheckBox();
                c.AutoSize = false; c.AutoEllipsis = true; c.Size = new Size(width, Font.Height + 4); c.Margin = new Padding(24, 0, 0, 1);
                c.Text = e.Name + " (" + e.NetworksText + ")"; c.Tag = e.Name;
                if (only) bypassTips.SetToolTip(c, e.Name + ": traffic to " + e.NetworksText + " goes through the tunnel." +
                    (e.Networks.Exists(OpenVpn.IsPrivate) ? "\nPrivate networks cannot be reached through NordVPN: while connected, they would not answer." : ""));
                else bypassTips.SetToolTip(c, e.Name + ": traffic to " + e.NetworksText + " goes out directly, not through the tunnel." +
                    (e.Networks.TrueForAll(OpenVpn.AlwaysDirect) ? "\nA private network: it goes out directly also when unticked (NordVPN cannot reach it)." : ""));
                c.CheckedChanged += delegate
                {
                    if (filling) return;
                    e.Tick(only, c.Checked); tray.Preferences.SaveBypass();
                    Log.Write("OpenVPN " + (only ? "only" : "bypass") + ": " + e.Name + (c.Checked ? " on" : " off") + " (" + e.NetworksText + ")");
                    if (only) tray.Message = ConnectionCoordinator.OnlyNote(tray.Preferences);
                    // connected: apply it right away - after a short pause, so that several quick clicks cost one restart
                    if (OpenVpn.Running) { bypassDelay.Stop(); bypassDelay.Start(); }
                    RefreshView();
                };
                c.MouseDown += delegate { lastUse = DateTime.Now; };
                bypassChecks.Add(c); bypassBoxes.Controls.Add(c);
            }
            bypassBoxes.ResumeLayout();
            bypassBuiltFor = BoxesFor();
        }
        // after the list changed while the window is open: the window grows or shrinks, and stays inside the screen
        void BypassListChanged(bool applyNow)
        {
            BuildBypassBoxes(); RefreshView();
            if (Visible) FitInto(Screen.FromControl(this).WorkingArea);
            if (applyNow && OpenVpn.Running) { bypassDelay.Stop(); bypassDelay.Start(); }
        }

        // "Add": a name and networks (and DNS domains) become a ticked entry; the name of an existing entry changes that one
        void AddBypass()
        {
            string name = tbName.Text.Trim();
            List<string> nets, domains; string bad, why;
            if (!RouteList.ParseInput(tbNets.Text, out nets, out domains, out bad))
            {
                tray.Message = "Not an IPv4 address, network or domain: \"" + bad + "\". Examples: 198.51.100.7, 203.0.113.0/24 (/2 to /32).";
                RefreshView(); tbNets.Focus(); return;
            }
            if (nets.Count == 0) { tray.Message = "Enter the networks of the new entry, e.g. 203.0.113.0/24."; RefreshView(); tbNets.Focus(); return; }
            if (name.Length == 0) name = nets[0] + (nets.Count > 1 ? " and " + (nets.Count - 1) + " more" : "");
            List<RouteEntry> list = tray.Preferences.Bypass.ConvertAll(delegate(RouteEntry x) { return x.Copy(); });
            RouteEntry e = list.Find(delegate(RouteEntry x) { return string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase); });
            bool changed = e != null;
            if (e == null)
            {
                if (!RouteList.ValidName(name, list, null, out why)) { tray.Message = "Not added: " + why + "."; RefreshView(); tbName.Focus(); return; }
                e = new RouteEntry(); e.Name = name; list.Add(e);
            }
            e.Networks = nets; e.Domains = domains; e.Tick(tray.Preferences.OnlyListed, true);
            tray.Preferences.Bypass = list; tray.Preferences.SaveBypass();
            Log.Write("OpenVPN bypass: " + (changed ? "changed " : "added ") + e.Name + " (" + e.Details + ")");
            tray.Message = (changed ? "Changed: " : "Added: ") + e.Name + " (" + e.NetworksText + ")" + (OpenVpn.Running || !tray.Preferences.OpenVpnMode ? "." : " - applies at the next OpenVPN connection.") +
                           (e.Networks.Exists(OpenVpn.IsPrivate) && tray.Preferences.OnlyListed ? " " + ConnectionCoordinator.OnlyNote(tray.Preferences) : "");
            tbName.Text = ""; tbNets.Text = "";
            BypassListChanged(true);
        }

        // "Remove ...": the entries listed to choose from; the chosen ones leave the list
        void RemoveBypass()
        {
            List<RouteEntry> list = tray.Preferences.Bypass;
            DialogOpen = true;
            List<string> gone;
            try
            {
                using (BypassRemoveForm f = new BypassRemoveForm(list, tray.Preferences.OnlyListed))
                {
                    if (f.ShowDialog(this) != DialogResult.OK) return;
                    gone = f.Chosen;
                }
            }
            finally { DialogOpen = false; lastUse = DateTime.Now; }
            if (gone.Count == 0) return;
            bool wasOn = false;
            List<RouteEntry> keep = new List<RouteEntry>();
            foreach (RouteEntry e in list) if (gone.Contains(e.Name)) wasOn |= e.IsSelected(tray.Preferences.OnlyListed); else keep.Add(e.Copy());
            tray.Preferences.Bypass = keep; tray.Preferences.SaveBypass();
            Log.Write("OpenVPN bypass: removed " + string.Join(", ", gone.ToArray()));
            tray.Message = "Removed: " + string.Join(", ", gone.ToArray()) + ".";
            BypassListChanged(wasOn);
        }
        // the file changed outside SouthTray (edited by hand): read it again, before the window shows
        void ReloadBypass()
        {
            if (!tray.Preferences.ReloadBypassIfChanged()) return;
            BuildBypassBoxes();
            if (OpenVpn.Running) tray.ApplyBypass();
        }

        // every click and key press in the window counts as use
        void HookUse(Control c)
        {
            c.MouseDown += delegate { lastUse = DateTime.Now; };
            c.KeyDown += delegate { lastUse = DateTime.Now; };
            foreach (Control child in c.Controls) HookUse(child);
        }
        public void Touch() { lastUse = DateTime.Now; }

        // address and state as wide as their text, the device name gets the rest; never a horizontal scroll bar
        void FitColumns()
        {
            int a = TextRenderer.MeasureText("100.100.100.100", lvPeers.Font).Width + 22, s = TextRenderer.MeasureText("online  999 ms", lvPeers.Font).Width + 22;
            int rest = lvPeers.ClientSize.Width - a - s - (lvPeers.Items.Count > 5 ? SystemInformation.VerticalScrollBarWidth : 0) - 2;
            if (rest > 40) { lvPeers.Columns[0].Width = rest; lvPeers.Columns[1].Width = a; lvPeers.Columns[2].Width = s; }
        }

        int environmentRevision;
        public void ReadEnvironment()
        {
            int revision = ++environmentRevision;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    OpenVpnSetup.Readiness readiness = OpenVpn.Ready();
                    bool credentials = OpenVpn.Credentials(tray.Preferences)[0].Length > 0;
                    bool startupEnabled = Autostart.Enabled;
                    string protocol = NordExtras.LastVpnProtocol.ToLowerInvariant();
                    BeginInvoke((MethodInvoker)delegate
                    {
                        if (revision != environmentRevision || IsDisposed) return;
                        envOvpnInstalled = readiness.Ready;
                        envOvpnExe = readiness.Exe;
                        envOvpnVersion = readiness.Version;
                        envOvpnMissing = readiness.Ready ? "" : readiness.Missing;
                        envCred = credentials;
                        envAutostart = startupEnabled;
                        lastVpnProtocol = protocol;
                        RefreshView();
                    });
                }
                catch (Exception ex) { if (!IsDisposed) Log.Write("Environment check failed: " + ex.Message); }
            });
        }

        // The window has a fixed layout (see the fixed sizes). On a screen lower than that (a laptop with 768 pixels), it
        // becomes as high as the screen allows and scrolls; on a high enough screen it is its full size again. Either way
        // it lies inside the screen, in the corner above the tray.
        TableLayoutPanel content;
        bool scrolling;
        void FitInto(Rectangle wa)
        {
            int frame = Height - ClientSize.Height, full = content.PreferredSize.Height + Padding.Vertical + frame, max = wa.Height - 20;
            if (!scrolling && full > max)
            {
                int w = Width;
                AutoSize = false; AutoScroll = true;
                Size = new Size(w + SystemInformation.VerticalScrollBarWidth, max);
                scrolling = true;
                Log.Write("window: the screen is lower than the window (" + full + " > " + max + " px) - it scrolls");
            }
            else if (scrolling && full <= max) { AutoScroll = false; AutoSize = true; scrolling = false; }
            else if (scrolling && Height != max) Height = max;
            Point want = new Point(Math.Max(wa.Left + 10, wa.Right - Width - 10), Math.Max(wa.Top + 10, wa.Bottom - Height - 10));
            if (Location != want) Location = want;
        }

#if TESTHOOKS
        public void FitTest(Rectangle wa) { FitInto(wa); }
#endif
        public void ShowNearTray()
        {
            CreateControl();
            if (!switchDelay.Enabled) FillLocations(null);             // the saved location, which "--do" may have changed
            ReloadBypass();
            RefreshView();
            Rectangle wa = Screen.FromPoint(Cursor.Position).WorkingArea;
            wasInFront = false;
            Show();
            ReadEnvironment();
            FitInto(wa);
            if (Opacity > 0) { SetWindowPos(Handle, (IntPtr)(-1), 0, 0, 0, 0, KeepPlace); Activate(); }
            if (!countriesRequested)
            {   // the list of countries is read once, in the background
                countriesRequested = true;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    CountryList l = null;
                    try { l = tray.Coordinator.Countries(); } catch (Exception ex) { Log.Write("country list not readable: " + ex.Message); }
                    try { BeginInvoke((MethodInvoker)delegate { if (l != null && l.Countries.Count > 0) FillLocations(l); else countriesRequested = false; }); } catch { }
                });
            }
        }

        // "Fastest server" and the countries: in both cases NordVPN picks the server itself (see the note at class Target)
        public void FillLocations(CountryList list)
        {
            countries = list ?? countries;
            Choice chosen = cbWhere.SelectedItem as Choice;                 // a choice the user just made stays selected
            Target last = chosen != null && switchDelay.Enabled ? chosen.Target : tray.Preferences.Last;
            filling = true;
            cbWhere.BeginUpdate(); cbWhere.Items.Clear();
            cbWhere.Items.Add(new Choice("Fastest server", new Target()));
            if (countries != null) foreach (string c in countries.Countries) { Target t = new Target(); t.Kind = "group"; t.Value = c; cbWhere.Items.Add(new Choice(c, t)); }
            int sel = 0;
            if (last.Kind == "group") for (int i = 1; i < cbWhere.Items.Count; i++) if (string.Equals(((Choice)cbWhere.Items[i]).Target.Value, last.Value, StringComparison.OrdinalIgnoreCase)) sel = i;
            if (last.Kind == "group" && sel == 0) sel = cbWhere.Items.Add(new Choice(last.Value, last));
            cbWhere.SelectedIndex = sel; cbWhere.EndUpdate();
            filling = false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                environmentRevision++;
                idle.Dispose(); switchDelay.Dispose(); bypassDelay.Dispose(); bypassTips.Dispose();
                connectionTips.Dispose();
                if (actionTips != null) actionTips.Dispose();
            }
            base.Dispose(disposing);
        }

        public void RefreshView()
        {
            bool busy = tray.Busy; NetState st = tray.State;
            btnExit.Enabled = !busy;
            bool stale = tray.Stale && st.HasTunnel, bad = st.HasTunnel && tray.Unhealthy, past = (st.RouteWarning || stale) && !bad;
            bool ovpnMode = tray.Preferences.OpenVpnMode, ovpnRunning = st.OpenVpnState.Length > 0;
            string where = tray.WhereText("");
            Insights w = tray.Where;
            int left = OpenVpn.LeftoverCount;
            if (busy) { lblState.Text = "Working ..."; lblDetail.Text = tray.BusyText; }
            else if (bad)
            {
                lblState.Text = "No traffic";
                lblDetail.Text = "The tunnel is up, but nothing gets through" + (st.SelectiveRouting ? " it." : ".");
            }
            else if (past) { lblState.Text = st.Changing ? "Connecting" : "Tunnel up"; lblDetail.Text = stale ? tray.StaleText : st.RouteMessage; }
            else
            {
                lblState.Text = st.HasTunnel ? "Connected" : ovpnRunning ? "OpenVPN: " + st.OpenVpnState.ToLowerInvariant() : "Not connected";
                if (st.SelectiveRouting) lblDetail.Text = "only the ticked networks use the tunnel";
                else if (where.Length > 0 && (st.HasTunnel || left == 0))
                    lblDetail.Text = where + (w != null && w.Ip.Length > 0 ? "\nIP " + w.Ip : "");
                else if (st.OpenVpnTunnelUp) lblDetail.Text = "through NordVPN, with OpenVPN";
                else if (st.NordTunnelUp) lblDetail.Text = "through NordVPN";
                else if (left > 0) lblDetail.Text = "an openvpn left behind may carry the traffic";
                else if (!ovpnMode && !Nord.Installed) lblDetail.Text = "NordVPN is not installed";
                else lblDetail.Text = tray.TrafficText;
            }
            // the client and protocol: while connected what carries the tunnel (green), otherwise what connects next (grey)
            string via, viaTip; bool live = st.HasTunnel || ovpnRunning;
            if (st.OpenVpnTunnelUp || (ovpnRunning && !st.NordTunnelUp))
            {
                bool? tcp = OpenVpn.ConfigTcp;
                string transport = tcp.HasValue ? (tcp.Value ? "TCP" : "UDP") : "protocol unknown";
                via = "OpenVPN client  " + Dot + "  " + transport;
                viaTip = "OpenVPN community client, " + transport + "." + (st.SelectiveRouting ? "\nOnly the ticked networks go through the tunnel." : "");
            }
            else if (st.NordTunnelUp)
            {
                string p = st.Tap ? lastVpnProtocol : "";
                via = "NordVPN app  " + Dot + "  " + (!st.Tap ? "NordLynx" : p == "tcp" ? "OpenVPN TCP" : p == "udp" ? "OpenVPN UDP" : "OpenVPN");
                viaTip = "Connected with the NordVPN app, over " + (st.Tap ? "its OpenVPN adapter" + (p == "tcp" || p == "udp" ? " (" + p.ToUpperInvariant() + ", from NordVPN's settings)" : "") : "its NordLynx adapter (WireGuard)") + ".";
            }
            else
            {
                via = ovpnMode ? "OpenVPN client  " + Dot + "  " + (tray.Preferences.OpenVpnTcp ? "TCP" : "UDP")
                               : "NordVPN app  " + Dot + "  " + (tray.Preferences.NordProtocol == "auto" || !Array.Exists(NordExtras.Protocols, x => x == tray.Preferences.NordProtocol) ? "Automatic" : NordExtras.ProtocolName(tray.Preferences.NordProtocol));
                viaTip = "Not connected. The next connection uses this client and protocol (\"Connect with\" and \"Protocol\" below).";
            }
            if (lblVia.Text != via) lblVia.Text = via;
            bool connecting = live && !st.HasTunnel;          // openvpn runs, but has no connection (yet)
            if (connecting) viaTip = "OpenVPN runs but is not connected (" + st.OpenVpnState.ToLowerInvariant() + ").";
            if (past) { connecting = true; viaTip = stale ? tray.StaleText : st.RouteMessage; }
            Color viaBack = bad ? Color.FromArgb(253, 222, 222) : connecting ? Color.FromArgb(255, 241, 204) : live ? Color.FromArgb(218, 242, 224) : SystemColors.ControlLight;
            Color viaFore = bad ? Color.FromArgb(160, 30, 30) : connecting ? Color.FromArgb(130, 60, 0) : live ? Color.FromArgb(20, 100, 45) : SystemColors.GrayText;
            if (lblVia.BackColor != viaBack) lblVia.BackColor = viaBack;
            if (lblVia.ForeColor != viaFore) lblVia.ForeColor = viaFore;
            if (actionTips != null && actionTips.GetToolTip(lblVia) != viaTip) actionTips.SetToolTip(lblVia, viaTip);
            // caption, tool tip and what a click does come from one place (Tray.ResetAction)
            if (resetAction != tray.ResetAction)
            {
                resetAction = tray.ResetAction;
                btnReset.Text = resetAction == "openvpn" ? "Reconnect OpenVPN" : resetAction == "nord" ? "Reset connection" : "Set up reset";
                if (resetTips != null) resetTips.SetToolTip(btnReset, resetAction == "openvpn"
                    ? "Press when nothing gets through OpenVPN: ends openvpn, which takes its routes back, and connects again.\nNordVPN's service and Meshnet are left alone."
                    : resetAction == "nord"
                    ? "Press when the VPN is stuck or nothing gets through.\nRestarts NordVPN's service: the tunnel goes, the PC gets its normal network back, the VPN stays disconnected afterwards.\nSouthTray also does it by itself, and connects again if the VPN was connected from here: after about 40 seconds without traffic,\n2 minutes while the NordVPN app runs, 5 minutes when the local network does not answer either."
                    : "Sets up the scheduled task that restarts NordVPN's service when the VPN is stuck.\nAsks for administrator rights once.");
            }
            btnReset.Visible = Nord.Installed || resetAction == "openvpn"; btnReset.Enabled = !busy;
            // the one thing that needs doing now, in the box under the status line, with its button. "Action needed" (amber)
            // only for what SouthTray cannot do without the user.
            bool extrasPending = tray.ExtrasTaskReady && tray.ExtrasOn.Count > 0 && st.NordTunnelUp && !switchDelay.Enabled;     // not while a switch is due: it applies them
            bool conflict = !tray.ResetReady && tray.ResetChecked && tray.ResetProblem.Length > 0;
            bool needSetup = !tray.ResetReady && tray.ResetChecked && Nord.Installed && !conflict;
            bool ovpnTrouble = OpenVpn.Running && !st.NordTunnelUp;      // the OpenVPN client: its reset needs no task
            string act = "";
            bool notBlocked = tray.Preferences.BlockInterrupted && tray.BlockProblem.Length > 0;
            if (tray.Blocked) act = "blocked";
            else if (bad && (tray.ResetReady || ovpnTrouble)) act = "resetnow";
            else if (left > 0) act = "leftover";
            else if (conflict) act = "conflict";
            else if (needSetup) act = "setup";
            else if (notBlocked) act = "blocksetup";
            else if (tray.HelperNeeded && Nord.Installed) act = "helper";
            else if (extrasPending) act = "extras";
            else if (tray.ResetReady && tray.ResetOutdated.Length > 0 && Nord.Installed) act = "tasks";
            else if (tray.UpdateVersion.Length > 0) act = "update";
            else if (tray.Pipes > 80 && tray.ResetReady) act = "pipes";
            string actText = "";
            switch (act)
            {
                case "blocked": actText = "The VPN is not connected. Until it is, its traffic is blocked on this PC."; break;
                case "blocksetup": actText = "Traffic is NOT blocked while the VPN is interrupted: " + tray.BlockProblem + "."; break;
                case "resetnow": actText = ovpnTrouble ? "Nothing gets through OpenVPN. SouthTray reconnects it by itself in a while, or now with:"
                                                       : "Nothing gets through the VPN. SouthTray resets the connection by itself in a while (up to 2 minutes while the NordVPN app runs), or now - the VPN then stays disconnected - with:"; break;
                case "leftover": actText = left + " openvpn process" + (left == 1 ? "" : "es") + " of earlier attempts still run" + (left == 1 ? "s" : "") + " without control and may carry this PC's traffic. Connecting with OpenVPN also ends " + (left == 1 ? "it." : "them."); break;
                case "setup": actText = "Action needed: press \"Set up reset\" once (one administrator prompt). Until then SouthTray cannot reset a stuck VPN."; break;
                case "conflict": actText = tray.ResetProblem + ". SouthTray leaves it alone, so it cannot free the network when the VPN gets stuck."; break;
                case "helper": actText = "SouthTray needs a current extras task for this account" +
                                         ": " + (tray.Preferences.KeepOff != Extra.None ? NordExtras.Names(tray.Preferences.KeepOff) + " " + (tray.Preferences.KeepOff == Extra.ThreatProtection || tray.Preferences.KeepOff == Extra.DarkWebMonitor || tray.Preferences.KeepOff == Extra.Updater || tray.Preferences.KeepOff == Extra.Analytics ? "is" : "are") + " not kept off until it is set up." : "what SouthTray changed is not given back until it is set up."); break;
                case "extras": actText = "Applied when the VPN is off: " + ExtrasNames(tray.ExtrasOn) + ". Or now, about a minute without VPN:"; break;
                case "tasks": actText = "The reset task works, but should be renewed (one administrator prompt): " + tray.ResetOutdated + "."; break;
                case "update": actText = "NordVPN " + tray.UpdateVersion + " is available (installed: " + NordFeed.Installed + ")."; break;
                case "pipes": actText = "NordVPN's service holds " + tray.Pipes + " leftover connections from earlier app runs. A restart of the service clears them" + (st.NordTunnelUp ? "; the VPN is disconnected by it and stays so." : st.Mesh ? "; Meshnet goes off briefly." : "."); break;
            }
            string actTip = act == "extras" ? actText + "\nNordVPN's service restarts for it: the VPN is disconnected and connected again." : actText;
            if (actionTips != null && actionTips.GetToolTip(lblAction) != actTip) actionTips.SetToolTip(lblAction, actTip);
            string shown = act == "resetnow" ? act + resetAction : act;
            if (shown != actionShown)
            {
                action = act; actionShown = shown;
                btnAction.Text = act == "blocked" ? Tray.AllowCaption : act == "blocksetup" ? "Set up (administrator)" : act == "resetnow" ? (ovpnTrouble ? "Reconnect OpenVPN now" : "Reset connection now") : act == "leftover" ? "End now" : act == "setup" ? "Set up reset" : act == "conflict" ? "Details" : act == "helper" ? "Set up (administrator)" : act == "extras" ? "Apply now (VPN reconnects)" : act == "tasks" ? "Renew tasks (administrator)" :
                                 act == "update" ? "Update NordVPN to " + tray.UpdateVersion : act == "pipes" ? "Restart NordVPN's service" : "";
                if (actionTips != null) actionTips.SetToolTip(btnAction, act == "blocked" ? "Lets traffic out without the VPN, until the VPN is connected again." : act == "blocksetup" ? "Sets up SouthTray's helper and its task for the block.\nAsks for administrator rights once."
                    : act == "setup" ? "Sets up the reset task with the helper of this SouthTray.\nAsks for administrator rights once. Also sets up the extras task when required by your choices."
                    : act == "helper" ? "Sets up SouthTray's helper and its task for NordVPN's extras.\nAsks for administrator rights once."
                    : act == "tasks" ? "Sets up the tasks again with the helper of this SouthTray and removes the old helper.\nAsks for administrator rights once."
                    : act == "conflict" ? "What the task of that name runs, and what to do about it."
                    : act == "extras" ? "Disconnects the VPN, changes NordVPN's settings (its service restarts), connects again.\nAbout a minute without VPN."
                    : act == "leftover" ? "Ends these openvpn processes; OpenVPN's service takes back their routes.\nTraffic then goes out directly, until you connect again."
                    : act == "update" ? "Downloads NordVPN's installer from its update server, checks its signature and installs it.\nAsks for administrator rights once."
                    : act == "resetnow" && ovpnTrouble ? "Ends openvpn, which takes its routes back, and connects again."
                    : "Restarts NordVPN's service: the tunnel goes, the PC gets its normal network back.");
                bool urgent = act == "blocked" || act == "blocksetup" || act == "setup" || act == "resetnow" || act == "leftover" || act == "conflict";
                actionBox.BackColor = urgent ? Color.FromArgb(255, 241, 204) : SystemColors.ControlLight;
                lblAction.ForeColor = urgent ? Color.FromArgb(130, 60, 0) : SystemColors.ControlText;
                lblAction.Font = urgent ? lblVia.Font : Font;
            }
            if (lblAction.Text != actText) lblAction.Text = actText;
            actionBox.Visible = act.Length > 0 && (!busy || act == "blocked"); btnAction.Enabled = act == "blocked" ? tray.CanAllow : !busy;
            btnToggle.Text = "Disconnect"; btnToggle.Visible = st.HasTunnel || ovpnRunning; btnToggle.Enabled = !busy;
            btnConnect.Text = st.HasTunnel ? "Reconnect" : "Connect"; btnConnect.Enabled = !busy && (ovpnMode || Nord.Installed); cbWhere.Enabled = !busy;
            dot.Invalidate();

            filling = true;
            rbNord.Checked = !ovpnMode; rbOvpn.Checked = ovpnMode; rbNord.Enabled = rbOvpn.Enabled = !busy;
            if (!protocolFilled || protocolForOvpn != ovpnMode)
            {   // the choices of the client that connects
                protocolFilled = true; protocolForOvpn = ovpnMode;
                cbProtocol.Items.Clear();
                if (ovpnMode) cbProtocol.Items.AddRange(new object[] { "UDP", "TCP" });
                else foreach (string p in NordExtras.Protocols) cbProtocol.Items.Add(NordExtras.ProtocolName(p));
                if (actionTips != null) actionTips.SetToolTip(cbProtocol, ovpnMode
                    ? "How OpenVPN talks to NordVPN's servers. UDP: faster. TCP (port 443): gets through stricter firewalls.\nWhile connected, OpenVPN connects again with it."
                    : "The protocol of the NordVPN app. Automatic: NordVPN chooses (SouthTray leaves its setting alone).\nSouthTray changes it in NordVPN's settings (its service restarts); while connected it disconnects, changes it and connects again.");
            }
            int pi = ovpnMode ? (tray.Preferences.OpenVpnTcp ? 1 : 0) : Math.Max(0, Array.IndexOf(NordExtras.Protocols, tray.Preferences.NordProtocol));
            if (cbProtocol.SelectedIndex != pi) cbProtocol.SelectedIndex = pi;
            cbProtocol.Enabled = !busy;
            // the OpenVPN options are always there; with the NordVPN app unticked and grey. Only the boxes show that: the saved
            // choice (tray.Preferences) is not touched - "filling" keeps the handlers from saving - and comes back with OpenVPN.
            if (BoxesFor() != bypassBuiltFor) BuildBypassBoxes();
            rbOnly.Checked = tray.Preferences.OnlyListed; rbExcept.Checked = !tray.Preferences.OnlyListed; rbOnly.Enabled = rbExcept.Enabled = ovpnMode && !busy;
            foreach (CheckBox c in bypassChecks)
            {
                RouteEntry e = tray.Preferences.Bypass.Find(delegate(RouteEntry x) { return x.Name == (string)c.Tag; });
                c.Checked = ovpnMode && e != null && e.IsSelected(tray.Preferences.OnlyListed); c.Enabled = ovpnMode && !busy && tray.Preferences.BypassProblem.Length == 0;
            }
            // adding and removing work with either client: the list is kept for OpenVPN
            lblBypass.Enabled = lblNoBypass.Enabled = ovpnMode;
            btnAdd.Enabled = !busy && tray.Preferences.BypassProblem.Length == 0; btnRemove.Enabled = !busy && (tray.Preferences.Bypass.Count > 0 || tray.Preferences.BypassProblem.Length > 0);
            {
                bool inst = envOvpnInstalled, cred = envCred;
                lblOvpn.Text = !inst ? (envOvpnExe ? "OpenVPN " + envOvpnVersion + ": missing " + envOvpnMissing + "." : "OpenVPN is not installed.") : !cred ? "Service credentials missing:" : "OpenVPN " + envOvpnVersion + ";";
                lblOvpn.Enabled = ovpnMode;
                if (actionTips != null && actionTips.GetToolTip(lblOvpn) != lblOvpn.Text) actionTips.SetToolTip(lblOvpn, lblOvpn.Text);
                btnInstall.Text = envOvpnExe ? "Repair OpenVPN" : "Install OpenVPN";
                btnInstall.Visible = !inst; btnInstall.Enabled = btnCred.Enabled = ovpnMode && !busy;
                btnCred.Text = cred ? "Service credentials" : "Enter them";
            }
            chkMesh.Checked = st.Mesh; chkMesh.Enabled = !busy && tray.MeshSetting != null;
            chkClose.Checked = tray.Preferences.CloseNordApp;
            chkThreat.Checked = tray.Preferences.AllowThreat; chkDarkWeb.Checked = tray.Preferences.AllowDarkWeb; chkUpdater.Checked = tray.Preferences.AllowUpdater; chkAnalytics.Checked = tray.Preferences.AllowAnalytics;
            chkThreat.Enabled = chkDarkWeb.Enabled = chkUpdater.Enabled = chkAnalytics.Enabled = !busy;
            chkAuto.Checked = envAutostart;
            chkBlock.Checked = tray.Preferences.BlockInterrupted; chkBlock.Enabled = !busy;
            filling = false;
            lblSelf.Text = tray.MeshSetting == null ? "not set up in the NordVPN app" : st.Mesh ? "this PC: " + (tray.Preferences.Self.Length > 0 ? tray.Preferences.Self + "  " : "") + st.MeshIp : "off";

            // devices that have an address; the others are only counted
            int without = 0;
            lvPeers.BeginUpdate(); lvPeers.Items.Clear();
            foreach (Peer p in tray.Preferences.Peers)
            {
                if (p.Ip.Length == 0) { without++; continue; }
                string state;
                if (!tray.PeerStates.TryGetValue(p.Ip, out state)) state = st.Mesh ? "checking ..." : "";
                ListViewItem it = new ListViewItem(new string[] { p.Name.Length > 0 ? p.Name : "(" + (p.Os.Length > 0 ? p.Os + " device" : "device") + ")", p.Ip, state });
                it.ToolTipText = (p.Name.Length > 0 ? p.Name + ".nord  " : "") + p.Ip + (p.Os.Length > 0 ? "  (" + p.Os + ")" : "");
                if (state.StartsWith("online")) it.ForeColor = Color.FromArgb(20, 120, 50); else if (state == "no answer" || !st.Mesh) it.ForeColor = SystemColors.GrayText;
                lvPeers.Items.Add(it);
            }
            lvPeers.EndUpdate(); FitColumns();
            lblPeers.Text = tray.Preferences.Peers.Count == 0 ? "No device list yet: it comes from the NordVPN app." : "Device list of " + tray.Preferences.PeersTime + (without > 0 ? "; " + without + " without address." : ".");
            if (actionTips != null && actionTips.GetToolTip(lblPeers) != lblPeers.Text) actionTips.SetToolTip(lblPeers, lblPeers.Text + (without > 0 ? "\nDevices without a Meshnet address are not listed." : ""));
            if (actionTips != null && actionTips.GetToolTip(lblSelf) != lblSelf.Text) actionTips.SetToolTip(lblSelf, lblSelf.Text);
            btnRefresh.Enabled = tray.Preferences.Peers.Count > 0 && st.Mesh;      // greyed, not hidden: the row keeps its height
            string note = tray.MessageNow();
            if (!busy && tray.Preferences.BypassProblem.Length > 0) note = "Routing file not applied. Fix bypass-networks.txt and reopen the panel. " + tray.Preferences.BypassProblem;
            if (!busy && note.Length == 0 && tray.ExtrasFromAccount.Count > 0)
                note = "Turned on again after SouthTray had switched it off: " + ExtrasNames(tray.ExtrasFromAccount) + ", probably from your Nord account. SouthTray leaves it. Switch it off in the NordVPN app (Dark Web Monitor: its settings open Nord's account page).";
            // openvpn runs with other networks than the ones ticked: a change that failed, or that waits
            if (!busy && note.Length == 0 && !bypassDelay.Enabled && st.OpenVpnTunnelUp && OpenVpn.AppliedBypass().Length > 0 && OpenVpn.AppliedBypass() != OpenVpn.BypassKey(tray.Preferences))
                note = "The networks ticked here are not in effect yet: OpenVPN still runs with the ones from before. Reconnect to apply them.";
            if (!busy && note.Length == 0 && tray.ExtrasOn.Count > 0 && tray.ExtrasTaskReady && !st.NordTunnelUp && !tray.ExtrasSettingsAllowed())
                note = "NordVPN switched on again: " + ExtrasNames(tray.ExtrasOn) + ". SouthTray changes NordVPN's settings at most once a day; change them in the NordVPN app.";
            if (!busy && note.Length == 0 && tray.ExtrasProblem.Length > 0)
                note = "NordVPN's settings cannot be read (" + tray.ExtrasProblem + "): SouthTray changes nothing in them.";
            if (!busy && note.Length == 0 && tray.UpdateProblem.Length > 0)
                note = "The check for NordVPN updates keeps failing (" + tray.UpdateProblem + "). SouthTray tries again; NordVPN's own updater is kept off.";
            string status = busy ? "" : note;
            if (lblStatus.Text != status) { lblStatus.Text = status; if (actionTips != null) actionTips.SetToolTip(lblStatus, status); }
            lblStatus.ForeColor = tray.Message.StartsWith("Connected") || tray.Message.StartsWith("Disconnected") || tray.Message.StartsWith("Meshnet is") || tray.Message.StartsWith("Restored") || tray.Message.StartsWith("OpenVPN 2") || tray.Message.StartsWith("Saved") || tray.Message.StartsWith("No own") || tray.Message.StartsWith("Applied") || tray.Message.StartsWith("Already") ||
                tray.Message.StartsWith("NordVPN's extras:") || tray.Message.StartsWith("NordVPN was updated") || tray.Message.StartsWith("Threat Protection and") || tray.Message.StartsWith("Protocol") ? SystemColors.GrayText : Color.FromArgb(180, 60, 0);
            // the window keeps its size (see the fixed sizes above); should it change anyway (another DPI), keep it in the corner above the tray
            if (Visible) FitInto(Screen.FromControl(this).WorkingArea);
        }
    }
}
