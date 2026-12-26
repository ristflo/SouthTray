using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SouthTray
{
    sealed class Tray : ApplicationContext
    {
        public readonly ConnectionCoordinator Coordinator = new ConnectionCoordinator();
        public Settings Preferences;
        public NetState State = new NetState();
        public Insights Where;
        public bool Busy;
        public string BusyText = "", Message = "";
        public string ResetMessage = "";       // the Message of an action with a reset: shown with the VPN state of the moment
        public bool? MeshSetting;
        public Dictionary<string, string> PeerStates = new Dictionary<string, string>();

        readonly NotifyIcon icon = new NotifyIcon();
        readonly Control ui = new Control();
        readonly System.Windows.Forms.Timer poll = new System.Windows.Forms.Timer();
        readonly System.Windows.Forms.Timer click = new System.Windows.Forms.Timer();
        readonly System.Windows.Forms.Timer startup = new System.Windows.Forms.Timer();
        readonly Dictionary<string, Icon> icons = new Dictionary<string, Icon>();
        PanelForm panel;
        DateTime whereTime = DateTime.MinValue, panelHidden = DateTime.MinValue, lastProbe = DateTime.MinValue, lastRecovery = DateTime.MinValue;
        bool lookupRunning, probing, checking, polling;
        int fails, connectionRevision;
        void InvalidateChecks()
        {
            connectionRevision++;
            fails = pastLooks = 0;
            Unhealthy = false;
            Where = null;
            whereTime = lastProbe = lostAt = ovpnDownSince = DateTime.MinValue;
        }

        void OnAddressChange(object sender, EventArgs args)
        {
            Post(delegate { if (!Busy) UpdateState(false); });
        }
        string leftRunningWhy = "";
        public int Pipes;                      // pipe connections of the NordVPN service, counted when the window opens
        int ticks;
        public bool Unhealthy;                 // the tunnel is up, but traffic does not pass
        public bool ResetReady;                // the scheduled task that restarts the NordVPN service exists
        public bool ResetChecked;              // ... and that has been checked once
        public string ResetOutdated = "";      // why the task should be set up again ("" when it is current), see ResetSetup.Check
        public string ResetProblem = "";       // a task of that name that is not SouthTray's, or one that cannot be read
        bool ovpnWasRunning;
        DateTime ovpnDownSince = DateTime.MinValue;

        [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr handle);

        public Tray()
        {
            Preferences = Settings.Load(); Coordinator.Preferences = Preferences;
            IntPtr h = ui.Handle;                                   // creates the window that carries calls back to this thread
            Coordinator.Progress = delegate(string text) { Post(delegate { BusyText = text; RefreshVisuals(); }); };
            icon.MouseClick += OnClick;
            icon.MouseDoubleClick += delegate(object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left) { click.Stop(); Toggle(); } };
            click.Tick += delegate { click.Stop(); ShowPanel(); };
            poll.Interval = 5000; poll.Tick += delegate { Tick(); }; poll.Start();
            NetworkChange.NetworkAddressChanged += OnAddressChange;
            SystemEvents.UserPreferenceChanged += OnUserPreference;
            MeshSetting = Nord.MeshSetting();
            UpdateState(true);
            icon.Visible = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool ready; string outdated, problem;
                ResetSetup.Check(out ready, out outdated, out problem);
                Post(delegate { ResetReady = ready; ResetOutdated = outdated; ResetProblem = problem; ResetChecked = true; RefreshVisuals(); });
                Log.Write("started " + AppInfo.Version + " (close the NordVPN app automatically: " + (Preferences.CloseNordApp ? "yes" : "no") + "; reset task: " +
                          (ready ? "ready" + (outdated.Length > 0 ? ", but " + outdated : "") : problem.Length > 0 ? problem : "MISSING - \"Set up reset\" in the window") +
                          "; helper: " + ResetSetup.HelperText() + "; extras task: " + (ExtrasTask.TakesWishes ? "ready" : ExtrasTask.Exists ? "not usable (not SouthTray's, or older)" : "not set up") +
                          "; extras kept off: " + (Preferences.KeepOff == Extra.None ? "none (SouthTray leaves NordVPN's extras alone)" : NordExtras.Names(Preferences.KeepOff)) + (Paths.Portable ? "; portable, settings in " + Paths.DataDirectory : "") + ")");
            });
            // At sign-in: bring back what was there before the restart.
            //  - Meshnet only comes up when the NordVPN app has run once: do that here if the app is not started by Windows.
            //  - the VPN, if it was connected by choice (want_vpn), with the client and location used last
            startup.Interval = 12000;
            startup.Tick += delegate
            {
                if (Busy || polling || !Nord.TakeAppControl(0)) return;
                try { Preferences.RefreshPreferences(); }
                finally { Nord.ReleaseAppControl(); }
                startup.Stop();
                Tick(true);
            };
            startup.Start();
            // NordVPN's extras and updates: a minute after the start, then every 10 minutes (updates: once a day)
            maint.Interval = 60000;
            maint.Tick += delegate { maint.Interval = 10 * 60000; Maintain(); };
            maint.Start();
        }

        // ---- NordVPN's extras and updates
        public List<string> ExtrasOn = new List<string>();     // switches on in NordVPN's settings, of the extras that are to stay off
        public List<string> ExtrasFromAccount = new List<string>();     // ... of those, the ones the NordVPN app takes from the Nord account (left alone)
        public bool ExtrasTaskReady;                            // the task exists and takes SouthTray's wishes
        public bool HelperNeeded;                               // something to keep off or give back, but no task or an older helper
        public string ExtrasProblem = "";                       // NordVPN's settings cannot be read (unknown layout ...)
        public string UpdateVersion = "";                       // a newer NordVPN, if there is one (only looked for while its updater is off)
        public string UpdateProblem = "";                       // the update check failed three times in a row
        readonly System.Windows.Forms.Timer maint = new System.Windows.Forms.Timer();
        DateTime nextUpdateCheck = DateTime.MinValue;           // once a day; after a failed check sooner: 30 min, 1 h, 2 h ... up to a day
        int updateFails;
        bool maintaining, maintenancePending, immediatePending;

        // SouthTray changes NordVPN's settings by itself at most once a day: if NordVPN switches them on again, it does
        // not restart NordVPN's service over and over
        public bool ExtrasSettingsAllowed()
        {
            DateTime t;
            return !DateTime.TryParseExact(Preferences.ExtrasTried, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out t) || (DateTime.Now - t).TotalHours >= 24;
        }

        public void Maintain() { Maintain(false, false); }
        // a tick box in the window changed: act on it now
        public void ExtrasChanged() { Maintain(true, true); }
        void Maintain(bool skipUpdate, bool now)
        {
            if (maintaining) { maintenancePending = true; immediatePending |= now; return; }
            maintaining = true;
            Extra off = Preferences.KeepOff;
            string protocol = Preferences.NordProtocol;
            bool checkUpdate = !skipUpdate && (off & Extra.Updater) != 0 && DateTime.Now >= nextUpdateCheck;
            ThreadPool.QueueUserWorkItem(delegate
            {
                List<string> on = new List<string>(), fromAccount = new List<string>(), accountOff = new List<string>();
                bool services = false, giveBack = false, task = false; string update = null, updateProblem = "", installed = "", settingsProblem = "";
                if (!skipUpdate) KeepAppStartLocked();
                try
                {
                    string state;
                    // a service of an extra that is to stay off still runs or may start; or one that may run again is still
                    // disabled by SouthTray
                    services = ((off & Extra.ThreatProtection) != 0 && NordExtras.ServiceOn(NordExtras.TpService, out state)) ||
                               ((off & Extra.Updater) != 0 && NordExtras.ServiceOn(NordExtras.Updater, out state));
                    Dictionary<string, int> mine = NordExtras.State();
                    giveBack = ((off & Extra.ThreatProtection) == 0 && mine.ContainsKey(NordExtras.TpService)) || ((off & Extra.Updater) == 0 && mine.ContainsKey(NordExtras.Updater)) ||
                               ((off & Extra.Analytics) == 0 && mine.ContainsKey(NordExtras.ConsentKey));
                    // analytics: a registry value, no restart needed - so it counts like a service
                    if ((off & Extra.Analytics) != 0 && NordExtras.Consent != NordExtras.EssentialOnly) services = true;
                    on = NordExtras.SwitchesOn(off, out settingsProblem);
                    if ((off & (Extra.ThreatProtection | Extra.DarkWebMonitor)) == 0) settingsProblem = "";
                    // switches the NordVPN app takes from the Nord account: shown, not changed. Off now (in the account, or
                    // the extra is ticked): forgotten.
                    List<string> account = Preferences.AccountSwitches;
                    fromAccount = on.FindAll(account.Contains);
                    on.RemoveAll(account.Contains);
                    if (settingsProblem.Length == 0) accountOff = account.FindAll(delegate(string k) { return !fromAccount.Contains(k); });
                    // switches SouthTray switched off, of extras that may run again now: they are switched on again
                    foreach (string k in NordExtras.SwitchedOffBySouthTray(Extra.All & ~off)) on.Add("on again: " + k);
                    if (NordExtras.ProtocolPending(protocol)) on.Add("protocol");
                    // only a helper of this version: it changes NordVPN's settings at known keys only, in one transaction
                    task = ExtrasTask.TakesWishes && ResetSetup.HelperLevel() >= AppInfo.HelperLevel;
                }
                catch (Exception ex) { settingsProblem = ex.Message; Log.Write("check of NordVPN's extras failed: " + ex.Message); }
                if (checkUpdate)
                {
                    try { NordFeed.Release r = NordFeed.Newer(out installed); update = r == null ? "" : r.Version; }
                    catch (Exception ex) { updateProblem = ex.Message; }
                }
                Post(delegate
                {
                    maintaining = false;
                    if (maintenancePending || off != Preferences.KeepOff || protocol != Preferences.NordProtocol)
                    {
                        bool immediate = immediatePending || now;
                        maintenancePending = immediatePending = false;
                        Maintain(false, immediate);
                        return;
                    }
                    ExtrasOn = on; ExtrasFromAccount = fromAccount; ExtrasTaskReady = task; ExtrasProblem = settingsProblem;
                    if (accountOff.Count > 0 && !Busy)
                    {
                        Preferences.AccountSwitches = Preferences.AccountSwitches.FindAll(delegate(string k) { return !accountOff.Contains(k); });
                        try { Preferences.Save(); Log.Write("off now, no longer left to the Nord account: " + string.Join(", ", accountOff.ToArray())); }
                        catch (Exception ex) { Log.Write("switches from the Nord account not saved: " + ex.Message); }
                    }
                    HelperNeeded = !task && (Preferences.KeepOff != Extra.None || giveBack || on.Count > 0);
                    if ((Preferences.KeepOff & Extra.Updater) == 0) { UpdateVersion = ""; UpdateProblem = ""; }          // NordVPN's updater does it
                    if (checkUpdate)
                    {
                        if (updateProblem.Length > 0)
                        {
                            updateFails++;
                            nextUpdateCheck = DateTime.Now.AddMinutes(Math.Min(24 * 60, 30 * Math.Pow(2, Math.Min(updateFails - 1, 6))));
                            if (updateFails >= 3) UpdateProblem = updateProblem;
                            Log.Write("NordVPN update check failed (" + updateFails + " in a row, next try at " + nextUpdateCheck.ToString("HH:mm") + "): " + updateProblem);
                        }
                        else
                        {
                            updateFails = 0; UpdateProblem = ""; nextUpdateCheck = DateTime.Now.AddHours(24);
                            UpdateVersion = update;
                            if (update.Length > 0 && Preferences.UpdateNotified != update)
                            {
                                Preferences.UpdateNotified = update; Preferences.Save();
                                Log.Write("NordVPN " + update + " is available (installed: " + installed + ")");
                                icon.ShowBalloonTip(10000, "SouthTray", "NordVPN " + update + " is available (installed: " + installed + "). Click the shield, then \"Update NordVPN\".", ToolTipIcon.Info);
                            }
                        }
                    }
                    // the services at once; the settings only while NordVPN's VPN is off. By itself at most every 10 minutes,
                    // so that a step that keeps failing does not run over and over; at once after a change in the window.
                    if (task && !Busy && (now || (DateTime.Now - lastExtrasRun).TotalMinutes >= 10))
                    {
                        bool settings = on.Count > 0 && !State.NordTunnelUp && (now || ExtrasSettingsAllowed());
                        if (services || giveBack || settings) RunExtras(false, settings);
                    }
                    RefreshVisuals();
                });
            });
        }

        // the protocol drop-down saves the choice; while connected, ApplyChoices (from the window) connects anew with it.
        // OpenVPN: 0 UDP, 1 TCP. NordVPN app (NordExtras.Protocols): through the extras task, which changes NordVPN's settings.
        public void ProtocolChosen(int index)
        {
            if (Busy) return;
            if (Preferences.OpenVpnMode)
            {
                bool tcp = index == 1;
                if (tcp == Preferences.OpenVpnTcp) return;
                Preferences.OpenVpnTcp = tcp; Preferences.Save(); Log.Write("OpenVPN protocol: " + (tcp ? "TCP" : "UDP"));
                if (!OpenVpn.Running) { Message = "Saved: OpenVPN connects with " + (tcp ? "TCP" : "UDP") + " from now on."; RefreshVisuals(); }
                return;
            }
            string p = NordExtras.Protocols[Math.Max(0, Math.Min(index, NordExtras.Protocols.Length - 1))];
            if (p == Preferences.NordProtocol) return;
            Preferences.NordProtocol = p; Preferences.Save(); Log.Write("NordVPN protocol: " + NordExtras.ProtocolName(p));
            Message = "";
            RefreshVisuals();
            if (NordExtras.ProtocolPending(p) && !HelperCan())
                UpdateHelper("NordVPN's protocol (" + NordExtras.ProtocolName(p) + ") is changed in NordVPN's settings by SouthTray's helper and its task \"" + ResetPaths.ExtrasTaskName + "\", which " + (ExtrasTask.Exists ? "are older than this SouthTray." : "are not set up yet."));
            else ExtrasChanged();
        }

        // the analysis window (Analysis.cs): one at a time; it measures as long as it is open
        AnalysisForm analysis;
        public void ShowAnalysis()
        {
            if (analysis == null || analysis.IsDisposed) { analysis = new AnalysisForm(Paths.DataDirectory, Preferences, delegate { return Busy ? BusyText : ""; }); analysis.Show(); }
            else { if (analysis.WindowState == FormWindowState.Minimized) analysis.WindowState = FormWindowState.Normal; analysis.Activate(); }
        }

        // disconnectFirst: also when NordVPN's VPN is connected ("Apply now")
        DateTime lastExtrasRun = DateTime.MinValue;
        public void RunExtras(bool disconnectFirst, bool allowSettings = true)
        {
            if (Busy) return;
            lastExtrasRun = DateTime.Now;
            bool settings = ExtrasOn.Count > 0 && (disconnectFirst || !State.NordTunnelUp);
            Run("NordVPN's extras ...", delegate { Coordinator.ApplyExtras(disconnectFirst, allowSettings); }, settings);
        }

        public void UpdateNordVpnAsk()
        {
            bool owned = panel != null && panel.Visible;
            if (owned) panel.DialogOpen = true;
            DialogResult answer;
            try
            {
                answer = MessageBox.Show(owned ? (IWin32Window)panel : null, "NordVPN " + UpdateVersion + " is available (installed: " + NordFeed.Installed + ").\n\n" +
                    "SouthTray downloads it from NordVPN's update server, checks that it is NordVPN's signed installer and installs it. " +
                    (State.NordTunnelUp ? "The VPN is disconnected for the update and connected again afterwards. " : "") +
                    "Windows asks for administrator rights once. A few minutes.\n\nUpdate now?", "SouthTray", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            }
            finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
            if (answer != DialogResult.OK) return;
            Run("Updating NordVPN ...", delegate { Coordinator.UpdateNordVpn(); Post(delegate { UpdateVersion = ""; nextUpdateCheck = DateTime.MinValue; }); }, true);
        }

        void Restore()
        {
            // At sign-in (see the constructor), once openvpn has been looked for
            if (Busy) { startup.Start(); return; }
            bool mesh = Preferences.CloseNordApp && MeshSetting == true && !State.Mesh && !Nord.AppRunning() && Nord.Installed;
            bool vpn = Preferences.RestoreOnStartup && !State.HasTunnel && !OpenVpn.Running;
            if (!mesh && !vpn) return;
            Target last = Preferences.Last;
            Action<string, Action> run = Run; if (vpn) run = RunConnecting;
            run(vpn ? "Restoring the VPN connection ..." : "Restoring Meshnet ...", delegate
            {
                Preferences.RefreshPreferences();
                vpn = vpn && Preferences.RestoreOnStartup;
                if (!vpn && !mesh) return;
                last = Preferences.Last;
                if (!Coordinator.WaitForNetwork(180)) throw new Exception("No network after the start: the " + (vpn ? "VPN" : "Meshnet") + " was not restored. Connect by hand.");
                List<string> done = new List<string>();
                // NordVPN's own connect starts the app, which brings Meshnet back too; for OpenVPN, Meshnet goes first
                if (mesh && (!vpn || Preferences.OpenVpnMode)) { try { Coordinator.Meshnet(null); done.Add(Coordinator.Result); } catch (Exception ex) { done.Add("Meshnet not restored: " + ex.Message); } }
                if (vpn && !Nord.GetState().NordTunnelUp && !OpenVpn.Connected)
                {
                    Coordinator.ConnectAny(last);
                    done.Add("Restored after the start: " + Coordinator.Result);
                }
                Coordinator.Result = string.Join(" ", done.ToArray());
            });
        }

        void Post(MethodInvoker action) { try { if (ui.IsHandleCreated) ui.BeginInvoke(action); } catch { } }

        // the message of the last action; after a reset with the VPN state as it is now, not as it was then
        public string MessageNow() { return Message.Length > 0 && Message == ResetMessage ? Message + ConnectionCoordinator.VpnNow(State) : Message; }

        // ---- icon (icons\tray.svg, drawn on a 16 grid): the outline of a shield with a four-point star in the colour of the
        //      state, and a blue dot cut in at the bottom right while Meshnet is on. Black lines, white on a dark taskbar.
        bool darkTaskbar = TaskbarDark();
        static bool TaskbarDark()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    object v = k == null ? null : k.GetValue("SystemUsesLightTheme");
                    return !(v is int && (int)v != 0);              // missing: Windows 10 before 1903, whose taskbar is dark
                }
            }
            catch { return true; }
        }
        // a theme change: the icons again in the colours of the taskbar
        void OnUserPreference(object sender, UserPreferenceChangedEventArgs e)
        {
            Post(delegate
            {
                bool dark = TaskbarDark();
                if (dark == darkTaskbar) return;
                darkTaskbar = dark;
                List<Icon> old = new List<Icon>(icons.Values); icons.Clear();
                RefreshVisuals();
                foreach (Icon i in old) i.Dispose();
            });
        }
        Icon MakeIcon(bool busy, bool vpn, bool unhealthy, bool mesh)
        {
            return MakeIcon(StateColor(busy, vpn, unhealthy, darkTaskbar), mesh, Math.Max(16, SystemInformation.SmallIconSize.Width), darkTaskbar);
        }
        static Icon MakeIcon(Color fill, bool mesh, int n, bool dark)
        {
            using (Bitmap bmp = new Bitmap(n, n, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
            {
                using (Graphics g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias; g.PixelOffsetMode = PixelOffsetMode.HighQuality; g.Clear(Color.Transparent);
                    g.ScaleTransform(n / 16f, n / 16f);
                    Color line = dark ? Color.White : Color.Black;
                    using (GraphicsPath p = new GraphicsPath())
                    {
                        p.AddBezier(8f, 1.5f, 9.8f, 2.4f, 11.8f, 2.9f, 13.7f, 2.9f);
                        p.AddLine(13.7f, 2.9f, 13.7f, 7.4f);
                        p.AddBezier(13.7f, 7.4f, 13.7f, 10.9f, 11.4f, 13.4f, 8f, 14.6f);
                        p.AddBezier(8f, 14.6f, 4.6f, 13.4f, 2.3f, 10.9f, 2.3f, 7.4f);
                        p.AddLine(2.3f, 7.4f, 2.3f, 2.9f);
                        p.AddBezier(2.3f, 2.9f, 4.2f, 2.9f, 6.2f, 2.4f, 8f, 1.5f);
                        p.CloseFigure();
                        using (Pen pen = new Pen(line, 1.3f)) { pen.LineJoin = LineJoin.Round; g.DrawPath(pen, p); }
                    }
                    using (GraphicsPath star = Star(8f, 8.6f, 4.6f)) using (SolidBrush b = new SolidBrush(fill)) g.FillPath(b, star);
                    using (SolidBrush b = new SolidBrush(line)) g.FillEllipse(b, 7.1f, 3.5f, 1.8f, 1.8f);
                }
                if (mesh)
                {
                    // cut a round gap of radius 3.1 into the picture (with soft edges), then put the dot of radius 2.3 into it
                    float scale = n / 16f, cx = 12.6f * scale, cy = 12.6f * scale, gap = 3.1f * scale;
                    for (int y = 0; y < n; y++)
                        for (int x = 0; x < n; x++)
                        {
                            double d = Math.Sqrt((x + 0.5 - cx) * (x + 0.5 - cx) + (y + 0.5 - cy) * (y + 0.5 - cy));
                            double keep = Math.Min(1, Math.Max(0, d - gap + 0.5));
                            if (keep >= 1) continue;
                            Color c = bmp.GetPixel(x, y);
                            bmp.SetPixel(x, y, Color.FromArgb((int)Math.Round(c.A * keep), c.R, c.G, c.B));
                        }
                    using (Graphics g = Graphics.FromImage(bmp))
                    using (SolidBrush b = new SolidBrush(dark ? Color.FromArgb(0x60, 0xB5, 0xFF) : Color.FromArgb(0x16, 0x70, 0xD0)))
                    {
                        g.SmoothingMode = SmoothingMode.AntiAlias; g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        g.ScaleTransform(scale, scale); g.FillEllipse(b, 12.6f - 2.3f, 12.6f - 2.3f, 4.6f, 4.6f);
                    }
                }
                IntPtr h = bmp.GetHicon();
                try { using (Icon tmp = Icon.FromHandle(h)) return (Icon)tmp.Clone(); }
                finally { DestroyIcon(h); }
            }
        }
        // a four-point star with slightly hollow sides, as the sparkles in icons\app-icon.svg
        static GraphicsPath Star(float cx, float cy, float r)
        {
            float k = r * 0.09f;
            PointF[] tip = { new PointF(cx, cy - r), new PointF(cx + r, cy), new PointF(cx, cy + r), new PointF(cx - r, cy) };
            PointF[] bend = { new PointF(cx + k, cy - k), new PointF(cx + k, cy + k), new PointF(cx - k, cy + k), new PointF(cx - k, cy - k) };
            GraphicsPath p = new GraphicsPath();
            for (int i = 0; i < 4; i++)
            {
                PointF a = tip[i], c = bend[i], b = tip[(i + 1) % 4];   // the quadratic curve a-c-b of the SVG as a cubic one
                p.AddBezier(a, new PointF(a.X + 2f / 3f * (c.X - a.X), a.Y + 2f / 3f * (c.Y - a.Y)),
                            new PointF(b.X + 2f / 3f * (c.X - b.X), b.Y + 2f / 3f * (c.Y - b.Y)), b);
            }
            p.CloseFigure();
            return p;
        }
        // the colour of the state; lighter ones for a dark taskbar
        public static Color StateColor(bool busy, bool vpn, bool unhealthy, bool dark = false)
        {
            if (busy) return dark ? Color.FromArgb(0xFB, 0xBF, 0x24) : Color.FromArgb(0xD9, 0x77, 0x06);                   // amber: working
            if (vpn && unhealthy) return dark ? Color.FromArgb(0xF8, 0x71, 0x71) : Color.FromArgb(0xDC, 0x26, 0x26);       // red: tunnel up, but no traffic
            if (vpn) return dark ? Color.FromArgb(0x4A, 0xDE, 0x80) : Color.FromArgb(0x16, 0xA3, 0x4A);                   // green: connected
            return dark ? Color.FromArgb(0x8A, 0x8A, 0x8A) : Color.FromArgb(0x94, 0x94, 0x94);                             // grey: not connected
        }

        public void RefreshVisuals()
        {
            bool bad = State.HasTunnel && Unhealthy, past = State.RouteWarning && !bad;
            string key = (Busy ? "b" : bad ? "x" : past ? "p" : State.HasTunnel ? "c" : "d") + (State.Mesh ? "m" : "");
            Icon ic;
            if (!icons.TryGetValue(key, out ic)) { ic = MakeIcon(Busy || past, State.HasTunnel, Unhealthy, State.Mesh); icons[key] = ic; }
            icon.Icon = ic;
            string tip = Busy ? BusyText : bad ? "VPN: no traffic passes" + (State.SelectiveRouting ? " through the tunnel" : "") : past ? State.RouteMessage : "VPN " + (State.SelectiveRouting ? "connected (OpenVPN, listed networks only)" : State.OpenVpnTunnelUp ? "connected (OpenVPN)" : State.NordTunnelUp ? "connected" : "not connected") + WhereText(" - ") + (State.Mesh ? " - Meshnet on" : "");
            icon.Text = tip.Length > 63 ? tip.Substring(0, 60) + "..." : tip;
            if (panel != null && panel.Visible) panel.RefreshView();
            UpdateNotices();
        }

        // ---- notifications (Notice). While the window is open it says the same itself: they wait until it is closed.
        //   progress   while connecting (yellow), then "Connected ..." for two seconds (green)
        //   alert      the connection broke or could not be set up (red): stays until the user clicks it. When the connection
        //              is back, a line says so; the notification stays
        Notice progress, alert;
        string connecting = "";                                 // the action that connects, while it runs
        string alertText = ""; bool alertOpen;                  // alertOpen: what it reports is not over yet
        bool PanelOpen { get { return panel != null && !panel.IsDisposed && panel.Visible && panel.Opacity > 0; } }
        void UpdateNotices()
        {
#if TESTHOOKS
            if (LookingOnly) return;
#endif
            if (alertOpen && !Busy && State.HasTunnel && !Unhealthy && !State.RouteWarning) { alertOpen = false; if (alertText.Length > 0) alertText += "\nConnected again at " + DateTime.Now.ToString("HH:mm") + "."; }
            if (PanelOpen)
            {
                if (progress != null) progress.Vanish();
                if (alert != null) alert.Vanish();
                return;
            }
            if (alertText.Length > 0)
            {
                if (alert == null) { alert = new Notice(); alert.Clicked = delegate { alertText = ""; alert.Vanish(); UpdateNotices(); }; }
                alert.Set(alertText, NoticeKind.Problem, 0, 0);
            }
            if (connecting.Length > 0 && Busy) ShowProgress(connecting, NoticeKind.Wait, 0);
            else if (progress != null && progress.Visible) { if (progress.Kind == NoticeKind.Wait) progress.Vanish(); else progress.Place(alert != null ? alert.Taken : 0); }
        }
        void ShowProgress(string text, NoticeKind kind, int ms)
        {
            if (progress == null) { progress = new Notice(); progress.Clicked = delegate { if (!PanelOpen) { panelHidden = DateTime.MinValue; ShowPanel(); } }; }
            progress.Set(text, kind, ms, alert != null ? alert.Taken : 0);
        }
        void Alert(string title, string text)
        {
            if (text.Length > 260) text = text.Substring(0, 257) + "...";
            alertText = DateTime.Now.ToString("HH:mm") + "  " + title + (text.Length > 0 ? "\n" + text : ""); alertOpen = true;
            Log.Write("notification: " + title + " " + text);
            UpdateNotices();
        }
        void Broken(string text) { Alert("VPN connection interrupted", text); }
        // the short text for "connected" from the result of the action
        public static string ConnectedText(string what, string result)
        {
            Match m = Regex.Match(result ?? "", "Connected to (.+?)(?: with OpenVPN)? after \\d");
            if (m.Success) return "Connected to " + m.Groups[1].Value;
            m = Regex.Match(result ?? "", "Connected, but in [^:]+");
            return m.Success ? m.Value : what.StartsWith("Changing", StringComparison.Ordinal) ? "VPN connected, routes changed" : "VPN connected";
        }
        // an action that connects has ended
        void ConnectingDone(string what, string error, bool seen)
        {
            connecting = "";
            if (error != null || !State.Verified || Unhealthy)
            {
                bool nothingMeant = error == null && !Preferences.RestoreOnStartup;                  // e.g. only saved, nothing to connect
                if (!nothingMeant && (!seen || alertText.Length > 0)) Alert("VPN not connected", error ?? (State.RouteWarning ? State.RouteMessage : Message));
            }
            else if (!PanelOpen) ShowProgress(ConnectedText(what, Message), NoticeKind.Done, Notice.DoneMs);
            UpdateNotices();
        }

        // The connection was up and is not any more, without an action of SouthTray: told at once while openvpn itself says
        // that it reconnects, otherwise when the next look still finds no connection.
        DateTime lostAt = DateTime.MinValue; bool lostOvpn; int pastLooks;
        void WatchForBreak(NetState before, NetState now)
        {
            if (now.HasTunnel) { lostAt = DateTime.MinValue; return; }
            if (!before.HasTunnel) return;
            if (now.OpenVpnState.Length > 0) Broken("OpenVPN lost its connection and sets it up again. Until then traffic goes out directly.");
            else { lostAt = DateTime.Now; lostOvpn = before.OpenVpnTunnelUp; }
        }
        void ConfirmBreak()
        {
            if (lostAt != DateTime.MinValue && (DateTime.Now - lostAt).TotalSeconds > 3)
            {
                lostAt = DateTime.MinValue;
                if (!(lostOvpn && OpenVpn.EndedOnPurpose)) Broken("The VPN is not connected any more: traffic goes out directly.");      // "--do ovpn-disconnect" meant it
            }
            pastLooks = State.RouteWarning && !Unhealthy ? pastLooks + 1 : 0;
            if (pastLooks == 2) Broken(State.RouteMessage);
        }

        public string WhereText(string prefix)
        {
            Insights w = Where;
            if (w == null || w.Protected != State.HasTunnel) return "";
            string place = w.City.Length > 0 && w.Country.Length > 0 ? w.City + ", " + w.Country : w.Country + w.City;
            return prefix + place;
        }

#if TESTHOOKS
        static NetState TestState = null;                       // a made-up state, set by a test
#endif
        internal static NetState ReadState()
        {
#if TESTHOOKS
            if (TestState != null) return TestState;
#endif
            NetState st = Nord.GetState();
            OpenVpn.Status(out st.OpenVpnTunnelUp, out st.OpenVpnState);
            st.SelectiveRouting = st.OpenVpnTunnelUp && !st.NordTunnelUp && OpenVpn.AppliedOnly;
            if (st.NordTunnelUp && !st.OpenVpnTunnelUp) st.Route = Nord.Route("1.1.1.1", false, st.Tap);
            else if (st.OpenVpnTunnelUp && !st.NordTunnelUp) st.Route = OpenVpn.CheckRoute();
            return st;
        }
        bool actionEnded;                                       // the state after an action: what it did was meant
        void UpdateState(bool force) { UpdateState(ReadState(), force); }
        void UpdateState(NetState st, bool force)
        {
            bool changed = !st.Same(State); NetState before = State;
            if (changed) InvalidateChecks();
            State = st;
            if (!Busy && !actionEnded) WatchForBreak(before, st);
            if (changed || force) { RefreshVisuals(); Lookup(changed ? 2500 : 0); }
        }

        // asks NordVPN's own address service where this PC appears to be; at most once per change or minute
        public void Lookup(int delayMs)
        {
            if (!Preferences.Lookup || lookupRunning) return;
            lookupRunning = true;
            int revision = connectionRevision;
            ThreadPool.QueueUserWorkItem(delegate
            {
                Insights i = null;
                try { if (delayMs > 0) Thread.Sleep(delayMs); i = Nord.GetInsights(); } catch { }
                Post(delegate
                {
                    lookupRunning = false;
                    if (!Preferences.Lookup || Busy) return;
                    if (revision != connectionRevision) { Lookup(0); return; }
                    if (i != null) { Where = i; whereTime = DateTime.Now; }
                    RefreshVisuals();
                });
            });
        }

        // Every 5 s. What may take a while - finding openvpn's management interface (up to 2.5 s when it does not answer),
        // reading the adapters - runs on a worker thread; the rest continues on the window thread with the result.
        DateTime leftoversSeen = DateTime.MinValue; int leftoversShown;      // openvpn processes left behind, looked for every minute
        void Tick(bool restore = false)
        {
            if (Busy || polling) return;
            polling = true;
            int revision = connectionRevision;
            ThreadPool.QueueUserWorkItem(delegate
            {
                NetState st = null; int leftovers = OpenVpn.LeftoverCount, swept = 0;
                bool owned = Nord.TakeAppControl(0);
                try
                {
                    if (!owned) return;
                    OpenVpn.Attach(Preferences);                            // an openvpn started earlier, or by "--do"
                    if ((DateTime.Now - leftoversSeen).TotalSeconds > 60) { leftoversSeen = DateTime.Now; swept = OpenVpn.SweepLeftovers(45); leftovers = OpenVpn.LeftoverCount; }
                    st = ReadState();
                    if (Nord.HiddenStartPending) KeepAppStart(false);       // the app SouthTray started without its window is gone
                }
                catch (Exception ex) { Log.Write("state not readable: " + ex.Message); }
                finally
                {
                    if (owned) Nord.ReleaseAppControl();
                    Post(delegate
                    {
                        polling = false;
                        if (restore && (Busy || st == null || revision != connectionRevision)) startup.Start();
                        if (st == null || Busy || revision != connectionRevision) return;
                        try { Preferences.RefreshPreferences(); }
                        catch (Exception ex) { Log.Write("Cannot reload preferences: " + ex.Message); if (restore) startup.Start(); return; }
                        if (leftovers != leftoversShown) { leftoversShown = leftovers; RefreshVisuals(); }
                        if (swept > 0)
                            icon.ShowBalloonTip(8000, "SouthTray", "Ended " + swept + " openvpn process" + (swept == 1 ? "" : "es") + " left behind without SouthTray's control." + (OpenVpn.Running || State.HasTunnel ? "" : " The VPN is not connected: traffic goes out directly."), ToolTipIcon.Warning);
                        Tick(st);
                        if (restore) Restore();
                    });
                }
            });
        }
        void Tick(NetState st)
        {
            bool ovpnRunning = OpenVpn.Running;
            UpdateState(st, false); ConfirmBreak();
            // openvpn ended by itself while it was wanted: connect again (at most every ten minutes, see Recover)
            if (ovpnWasRunning && !ovpnRunning && !OpenVpn.EndedOnPurpose && Preferences.RestoreOnStartup && Preferences.OpenVpnMode)
            {
                ovpnWasRunning = false;
                Log.Write("openvpn ended by itself: " + OpenVpn.LogTail(2));
                Recover("OpenVPN ended by itself.");
                return;
            }
            ovpnWasRunning = ovpnRunning;
            // openvpn runs but has not been connected for a minute: it may hang in a reconnect (closing the TAP adapter).
            // Traffic passes directly then, so the traffic check does not notice; restart it.
            if (ovpnRunning && !st.OpenVpnTunnelUp && Preferences.RestoreOnStartup && Preferences.OpenVpnMode)
            {
                if (ovpnDownSince == DateTime.MinValue) ovpnDownSince = DateTime.Now;
                else if ((DateTime.Now - ovpnDownSince).TotalSeconds > 60)
                {
                    ovpnDownSince = DateTime.MinValue;
                    Log.Write("openvpn has not been connected for a minute (state " + st.OpenVpnState + ")");
                    Recover("OpenVPN has not been connected for a minute.");
                    return;
                }
            }
            else ovpnDownSince = DateTime.MinValue;
            Watch();
            if (!Preferences.CloseNordApp || checking || ++ticks % 3 != 0) return;      // looking for the app every 15 s is enough
            if (AnalysisForm.IsOpen) return;                                    // the app is being measured: left alone
            bool win; DateTime started;
            if (!Nord.AppRunning(out win, out started) || win) return;
            // No open window: the app only sits in the tray. It is ended - but only in a settled state, see the rule at the top.
            if ((DateTime.Now - started).TotalSeconds < 45) return;
            checking = true;
            ThreadPool.QueueUserWorkItem(delegate { CheckApp(started); });
        }

        // How the NordVPN app starts (see Nord.WindowedStart and Nord.AutostartOff): "start minimized" off while no app
        // runs, so that the user's own start opens the window; and, while SouthTray starts with Windows, NordVPN's own
        // start at sign-in off. The caller holds Nord.TakeAppControl. all: false checks only "start minimized"
        void KeepAppStart(bool all)
        {
            try { if (Nord.WindowedStart()) Log.Write("NordVPN app: \"start minimized\" switched off, so that the app opens its window when started"); }
            catch (Exception ex) { Log.Write("NordVPN app: \"start minimized\" not checked: " + ex.Message); }
            if (!all) return;
            try { if (Autostart.Enabled && Nord.AutostartOff()) Log.Write("NordVPN's own start at sign-in disabled (task \"" + Nord.AutostartTask + "\"): SouthTray restores Meshnet and the VPN at sign-in"); }
            catch (Exception ex) { Log.Write("NordVPN's own start at sign-in not checked: " + ex.Message); }
        }
        void KeepAppStartLocked()
        {
            if (!Nord.TakeAppControl(0)) return;                                // an action works on the app: next time
            try { KeepAppStart(true); }
            finally { Nord.ReleaseAppControl(); }
        }

        // Ends the NordVPN app that runs without a window, if it is safe. Runs on a worker thread, and only while no action
        // controls the app (Nord.TakeAppControl): an action started meanwhile waits until this check is done.
        void CheckApp(DateTime started)
        {
            bool owned = false;
            try
            {
                owned = Nord.TakeAppControl(0);
                if (!owned) return;                                             // an action works on the app: not now
                bool win; DateTime st;
                if (!Nord.AppRunning(out win, out st) || win || st != started) return;     // gone, opened, or started anew meanwhile
                double age = (DateTime.Now - st).TotalSeconds;
                string why = "";
                bool? mesh = Nord.MeshSetting(); NetState now = Nord.GetState();
                List<Nord.AppEvent> ev = Nord.AppStates(st.AddSeconds(-2));
                Nord.AppEvent last = ev.Count > 0 ? ev[ev.Count - 1] : null;
                if (mesh != null && mesh.Value != now.Mesh && age < 120) why = "Meshnet is still being set up";
                else if (last != null && !Nord.IsSettled(last.State)) why = "it reports " + last.State;
                else if (last != null && (DateTime.Now - last.When).TotalSeconds < 10) why = "its state changed a moment ago";
                else if (last == null) why = "it reported no state that can be read";
                else if (!Nord.ProbeTwice()) why = "no traffic passes";
                if (why.Length > 0) { if (why != leftRunningWhy) { leftRunningWhy = why; Log.Write("NordVPN app left running: " + why); } return; }
                leftRunningWhy = "";
                Coordinator.RefreshPeers();
                if (!Preferences.CloseNordApp || !Nord.TryCloseSettled(st, last)) return;
                Log.Write("NordVPN app ended: it was running without a window for " + Math.Round(age) + " s");
                Thread.Sleep(4000);
                if (!Nord.ProbeTwice()) { Log.Write("no traffic after the NordVPN app was ended"); Post(delegate { Recover("Traffic stopped after the NordVPN app was closed."); }); }
            }
            catch (Exception ex) { Log.Write("check of the NordVPN app failed: " + ex.Message); }
            finally
            {
                if (owned) Nord.ReleaseAppControl();
                Post(delegate { checking = false; });
            }
        }

        // While the tunnel is up, nobody else looks after it once the NordVPN app is gone: check that traffic passes.
        // Every 30 s, every 10 s after a failed check.
        void Watch()
        {
            if (!State.HasTunnel) { fails = 0; if (Unhealthy) { Unhealthy = false; RefreshVisuals(); } return; }
            if (probing || (DateTime.Now - lastProbe).TotalSeconds < (fails > 0 ? 10 : 30)) return;
            probing = true; bool only = State.SelectiveRouting;
            int revision = connectionRevision;
            ThreadPool.QueueUserWorkItem(delegate
            {
                // with only the listed networks in the tunnel the usual check would go out directly
                bool ok = only ? OpenVpn.TunnelPasses() : Nord.Probe();
                bool local = ok || Nord.LocalNetworkUp();
                bool app = Nord.AppRunning();
                Post(delegate
                {
                    probing = false;
                    if (revision != connectionRevision || Busy || !State.HasTunnel) return;
                    lastProbe = DateTime.Now;
                    if (ok)
                    {
                        if (fails > 0) Log.Write("traffic passes again");
                        fails = 0;
                        if (Unhealthy) { Unhealthy = false; RefreshVisuals(); }
                        return;
                    }
                    fails++;
                    if (fails == 1) Log.Write("no traffic through the VPN" + (local ? "" : " (the local network does not answer either)"));
                    if (fails >= 2 && !Unhealthy) { Unhealthy = true; RefreshVisuals(); Broken("The tunnel is up, but nothing gets through it" + (local ? "." : " - the local network does not answer either.")); }
                    // The tunnel is to blame when the local network answers. With the NordVPN app running, leave it to the app
                    // for two minutes; when even the local network is silent, wait five minutes: the cable may just be out.
                    int limit = local ? (app ? 12 : 3) : 30;
                    if (fails >= limit) Recover("The VPN connection stopped passing traffic.");
                });
            });
        }

        // Restarts the NordVPN service and sets the connection up again, once. At most every ten minutes by itself.
        DateTime refusedAfter = DateTime.MinValue;
        void Recover(string why)
        {
            if (Busy) return;
            if ((DateTime.Now - lastRecovery).TotalMinutes < 10)
            {   // said once for each recovery, not at every look
                if (refusedAfter != lastRecovery) { refusedAfter = lastRecovery; Broken(why + " SouthTray tried to repair it less than 10 minutes ago and does not try again now: connect in its window."); }
                return;
            }
            lastRecovery = DateTime.Now; fails = 0;
            Target last = Preferences.Last;
            if (State.OpenVpnTunnelUp || OpenVpn.Running || (Preferences.OpenVpnMode && !State.NordTunnelUp))
            {   // OpenVPN: ending openvpn removes its routes; no service restart needed
                Broken(why + " SouthTray connects again.");
                RunConnecting("Reconnecting OpenVPN ...", delegate
                {
                    if (Preferences.RestoreOnStartup) Coordinator.RecoverOpenVpn(why);
                    else Coordinator.Result = "Automatic reconnect cancelled by disconnect.";
                });
                return;
            }
            Broken(why + " SouthTray resets it and connects again.");
            RunConnecting("Reconnecting NordVPN ...", delegate
            {
                if (!Preferences.RestoreOnStartup) { Coordinator.Result = "Automatic reconnect cancelled by disconnect."; return; }
                if (!Coordinator.RecoverNetwork(why)) return;
                string reset = Coordinator.Result;
                // the app that Connect starts also brings Meshnet back, if its setting is on
                try { Coordinator.Connect(last); Coordinator.Result = why + " The connection was reset and set up again (" + last.Label + ")."; Coordinator.ResetDone = false; }
                catch (Exception ex) { Coordinator.Result = reset + " Connecting again failed: " + ex.Message; }
            });
        }
        public void ManualReset()
        {
            if (OpenVpn.Running && !State.NordTunnelUp)
            {   // the OpenVPN client: ending openvpn removes its routes; NordVPN's service (and Meshnet) are left alone
                RunConnecting("Reconnecting OpenVPN ...", delegate { Coordinator.RecoverOpenVpn("Reset requested."); });
                return;
            }
            Run("Resetting the NordVPN connection ...", delegate
            {
                bool back = Coordinator.RecoverNetwork("Reset requested.");
                string reset = Coordinator.Result;
                if (back) { try { if (Nord.MeshSetting() == true) Coordinator.Meshnet(null); } catch (Exception ex) { Log.Write("Meshnet not restored: " + ex.Message); } }
                Coordinator.Result = reset;
            }, false);
        }

        // Sets up (or brings up to date) the task "Reset NordVPN connection"; asks for administrator rights once.
        // whether the installed helper and its task can do what is asked: the extras (Analytics included), and with
        // protocol also NordVPN's protocol
        // (since 1.8 every request needs a helper of this SouthTray's level: ids, results, NordVPN's settings at known keys)
        public bool HelperCan()
        {
            try { return ExtrasTask.TakesWishes && ResetSetup.HelperLevel() >= AppInfo.HelperLevel; }
            catch { return false; }
        }

        // An extras or protocol choice needs a newer helper than the installed one: ask for administrator rights now,
        // for that change, instead of a standing "update" button. Without the update the choice stays saved and is
        // applied once a helper can do it.
        public void UpdateHelper(string why)
        {
            if (Busy) return;
            bool owned = panel != null && panel.Visible;
            if (owned) panel.DialogOpen = true;
            DialogResult answer;
            // the reset task too, if it is SouthTray's: then it runs the same helper and takes request ids
            bool withReset = ResetSetup.CheckedOurs;
            try
            {
                answer = MessageBox.Show(owned ? (IWin32Window)panel : null, why + "\n\nWindows asks for administrator rights once. SouthTray then:\n" +
                    "  - puts its helper in " + ResetPaths.AdminExe + "\n" +
                    "  - sets up the scheduled task \"" + ResetPaths.ExtrasTaskPath + "\" for your account. SouthTray starts it (it has no trigger) to keep " +
                    "the unticked NordVPN extras off and to give back what it changed; it changes NordVPN's settings only while the VPN is off.\n" +
                    (withReset ? "  - brings the task \"" + ResetPaths.TaskPath + "\" up to date.\n" : "") + "\nSet it up now?",
                    "SouthTray", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            }
            finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
            if (answer != DialogResult.OK) { Message = "Saved, but not applied: the task for NordVPN's extras was not set up."; Log.Write("extras task set-up declined"); RefreshVisuals(); return; }
            Run("Setting up SouthTray's helper ...", delegate
            {
                string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
                string problem = ResetSetup.Request(withReset ? "--setup-reset " + sid + " --with-extras" : "--setup-extras " + sid);
                bool ready; string outdated, conflict;
                ResetSetup.Check(out ready, out outdated, out conflict);
                Post(delegate { ResetReady = ready; ResetOutdated = outdated; ResetProblem = conflict; });
                if (problem.Length > 0) throw new Exception("The task for NordVPN's extras was not set up: " + problem);
                Log.Write("helper set up: " + ResetPaths.AdminExe + ", task " + ResetPaths.ExtrasTaskPath + (withReset ? " and " + ResetPaths.TaskPath : ""));
                Coordinator.Result = "SouthTray's helper and its task for NordVPN's extras are set up.";
            });          // afterwards Run calls Maintain, which applies the waiting choices; the window's switch follows
        }

        public void SetupReset()
        {
            bool update = ResetReady && ResetOutdated.Length > 0;
            bool owned = panel != null && panel.Visible;
            if (owned) panel.DialogOpen = true;
            DialogResult answer;
            try
            {
                if (ResetProblem.Length > 0)
                {   // a task of that name that SouthTray did not set up, or one it cannot read: never replaced
                    MessageBox.Show(owned ? (IWin32Window)panel : null, ResetProblem + ".\n\nSouthTray leaves such a task alone. Remove or rename it in Task Scheduler (\"" + ResetPaths.TaskFolder + "\"), then press \"Set up reset\" again.",
                        "SouthTray", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                answer = MessageBox.Show(owned ? (IWin32Window)panel : null, (update
                    ? "The reset task should be set up again: " + ResetOutdated + ".\n\n"
                    : "SouthTray needs a scheduled task that restarts NordVPN's service when the VPN is stuck and nothing gets through. " +
                      "Without it, only a restart of the PC helps in that case.\n\n") +
                    "Windows asks for administrator rights once. SouthTray then:\n" +
                    "  - puts its small helper in " + ResetPaths.AdminExe + "\n" +
                    "  - sets up the scheduled task \"" + ResetPaths.TaskPath + "\" for your account (it needs administrator rights itself). " +
                    "It has no trigger: SouthTray starts it when nothing gets through the VPN, or when you press \"Reset connection\".\n" +
                    (Preferences.KeepOff != Extra.None
                        ? "With the same prompt it sets up the task \"" + ResetPaths.ExtrasTaskPath + "\", which keeps these NordVPN extras off: " + NordExtras.Names(Preferences.KeepOff) + " (unticked in the window).\n\n"
                        : "Nothing about NordVPN's extras changes.\n\n") + (update ? "Update it now?" : "Set it up now?"),
                    "SouthTray", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            }
            finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
            if (answer != DialogResult.OK) return;
            // SouthTray's extras task, if there is one, runs the same helper: kept in step; and set up now if an extra is kept off
            bool withExtras = ExtrasTask.Ours || Preferences.KeepOff != Extra.None;
            Run(update ? "Updating the reset task ..." : "Setting up the reset task ...", delegate
            {
                string problem = ResetSetup.Request("--setup-reset " + System.Security.Principal.WindowsIdentity.GetCurrent().User.Value + (withExtras ? " --with-extras" : ""));
                bool ready; string outdated, conflict;
                ResetSetup.Check(out ready, out outdated, out conflict);
                Post(delegate { ResetReady = ready; ResetOutdated = outdated; ResetProblem = conflict; });
                if (problem.Length > 0) throw new Exception("The reset task was not set up: " + problem);
                if (!ready) throw new Exception("The reset task was not set up (it cannot be found afterwards).");
                Log.Write("reset task set up: " + ResetPaths.TaskPath + " -> " + ResetPaths.AdminExe);
                Coordinator.Result = "The reset task is set up. \"Reset connection\" now restarts NordVPN's service.";
            });
        }

        // ---- running an operation in the background
        public void Run(string what, Action work) { Run(what, work, false); }
        // an action that sets up a VPN connection: shown in a notification while the window is not open
        void RunConnecting(string what, Action work) { if (Busy) return; connecting = what; Run(what, work, false); }
        public void Run(string what, Action work, bool alwaysNotify)
        {
            if (Busy) return;
            InvalidateChecks();
            Busy = true; BusyText = what; Message = ""; RefreshVisuals();
            ThreadPool.QueueUserWorkItem(delegate
            {
                string error = null;
                bool owned = false;
                try
                {
                    Coordinator.Result = ""; Coordinator.ResetDone = false;
                    // one action at a time on the NordVPN app: wait for the tray's app check or a "--do" process to finish
                    owned = Nord.TakeAppControl(0);
                    if (!owned) { Coordinator.Progress("Waiting for another SouthTray action to finish ..."); owned = Nord.TakeAppControl(10 * 60000); }
                    if (!owned) throw new Exception("Another SouthTray action has been running for 10 minutes. Try again later.");
                    Preferences.RefreshPreferences();
                    OpenVpn.Attach(Preferences);
                    Coordinator.Progress(what);
                    work();
                }
                catch (Exception ex) { error = ex.Message; Log.Write(what + " FAILED: " + ex.Message); }
                finally { if (owned) Nord.ReleaseAppControl(); }
                bool? mesh = Nord.MeshSetting();
                NetState st = ReadState();
                Post(delegate
                {
                    Busy = false; BusyText = ""; Message = error ?? Coordinator.Result;
                    ResetMessage = Coordinator.ResetDone ? Message : "";
                    MeshSetting = mesh;
                    lastProbe = DateTime.MinValue;                      // check the traffic right away
                    if (panel != null && panel.Visible) panel.ReadEnvironment();
                    bool connects = connecting.Length > 0, seen = PanelOpen;
                    actionEnded = true; try { UpdateState(st, true); } finally { actionEnded = false; lostAt = DateTime.MinValue; }
                    if (connects) ConnectingDone(what, error, seen);
                    else if ((error != null || alwaysNotify) && Message.Length > 0 && (panel == null || !panel.Visible)) icon.ShowBalloonTip(8000, "SouthTray", MessageNow(), ToolTipIcon.Warning);
                    if (bypassPending) ApplyBypass();
                    if (!Busy) Maintain(true, false);
                });
            });
        }
        public void Toggle()
        {
            if (State.HasTunnel || OpenVpn.Running) Run("Disconnecting ...", delegate { Coordinator.DisconnectAny(); });
            else ConnectTo(Preferences.Last);
        }
        // What the window shows was changed - client, protocol or location - while a VPN is connected: connect anew so that
        // the connection matches it. Nothing happens when it already does, or when no VPN is connected (the next
        // connection uses the choice). The NordVPN app's protocol needs NordVPN's settings changed, which its service
        // takes only while its tunnel is down: disconnect, change them (the extras task), connect.
        public void ApplyChoices(Target t)
        {
            if (Busy) return;
            bool ovpnUp = OpenVpn.Running, nordUp = State.NordTunnelUp;
            if (!ovpnUp && !nordUp) return;
            bool ovpnMode = Preferences.OpenVpnMode;
            bool wrongClient = ovpnMode ? !ovpnUp : ovpnUp;
            bool otherPlace = t.ToString() != Preferences.Last.ToString();
            bool? tcpNow = OpenVpn.ConfigTcp;
            bool ovpnProtocol = ovpnMode && ovpnUp && tcpNow.HasValue && tcpNow.Value != Preferences.OpenVpnTcp;
            bool nordProtocol = !ovpnMode && NordExtras.ProtocolPending(Preferences.NordProtocol);
            bool canSetProtocol = nordProtocol && HelperCan();
            if (!wrongClient && !otherPlace && !ovpnProtocol && !(nordProtocol && canSetProtocol)) return;
            Log.Write("switching the connection: " + (wrongClient ? "client " + Preferences.Client + " " : "") + (otherPlace ? "location " + t.Label + " " : "") +
                      (ovpnProtocol ? "OpenVPN " + (Preferences.OpenVpnTcp ? "TCP " : "UDP ") : "") + (nordProtocol ? "protocol " + NordExtras.ProtocolName(Preferences.NordProtocol) + (canSetProtocol ? "" : " (not yet: the helper is older than the protocol choice)") : ""));
            if (ovpnMode || !nordProtocol || !canSetProtocol) { ConnectTo(t); return; }
            RunConnecting("Switching to " + t.Label + " with " + NordExtras.ProtocolName(Preferences.NordProtocol) + " ...", delegate
            {
                Coordinator.ConnectAny(t, true);
            });
        }

        public void ConnectTo(Target t)
        {
            if (Busy) return;
            if (Preferences.OpenVpnMode)
            {   // what OpenVPN needs first: the program, and the service credentials
                if (OpenVpn.Credentials(Preferences)[0].Length == 0 && !EditCredentials()) return;
                if (!OpenVpn.Installed) { InstallOpenVpn(t); return; }
            }
            RunConnecting("Connecting to " + t.Label + (Preferences.OpenVpnMode ? " with OpenVPN" : "") + " ...", delegate { Coordinator.ConnectAny(t); });
        }

        // asks for the NordVPN service credentials; true when some were saved
        public bool EditCredentials()
        {
            using (CredentialsForm f = new CredentialsForm(OpenVpn.Credentials(Preferences)[0]))
            {
                bool owned = panel != null && panel.Visible;
                if (owned) panel.DialogOpen = true;
                DialogResult r;
                try { r = f.ShowDialog(owned ? (IWin32Window)panel : null); }
                finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
                if (r == DialogResult.Abort)
                {
                    string saved = Preferences.OvpnCred;
                    Preferences.OvpnCred = "";
                    try { Preferences.Save(); }
                    catch (Exception ex) { Preferences.OvpnCred = saved; Message = "Could not forget credentials: " + ex.Message; RefreshVisuals(); return false; }
                    Log.Write("OpenVPN service credentials forgotten");
                    Message = "The saved service credentials are deleted."; RefreshVisuals();
                    return false;
                }
                if (r != DialogResult.OK) return false;
                string previous = Preferences.OvpnCred;
                Preferences.OvpnCred = OpenVpn.Protect(f.User + "\n" + f.Password);
                try { Preferences.Save(); }
                catch (Exception ex) { Preferences.OvpnCred = previous; Message = "Credentials not saved: " + ex.Message; RefreshVisuals(); return false; }
                Log.Write("OpenVPN service credentials saved");
                return true;
            }
        }

        // installs OpenVPN (one administrator prompt), then connects to "then" if given
        public void InstallOpenVpn(Target then)
        {
            OpenVpnSetup.Readiness r = OpenVpn.Ready();
            if (r.Ready) { Message = "OpenVPN " + r.Version + " is installed and ready."; RefreshVisuals(); return; }
            if (r.Installed && r.NeedsSignIn) { Message = "OpenVPN is installed, and your account is in \"" + OpenVpnSetup.AdminGroup + "\": sign out of Windows and in again, then connect."; RefreshVisuals(); return; }
            bool owned = panel != null && panel.Visible;
            if (owned) panel.DialogOpen = true;
            DialogResult answer;
            try
            {
                answer = MessageBox.Show(owned ? (IWin32Window)panel : null, (r.Exe
                    ? "OpenVPN " + r.Version + " is installed, but SouthTray cannot use it yet - missing: " + r.Missing + ". SouthTray can repair it through winget now.\n\n"
                    : "OpenVPN is not installed. SouthTray can install the OpenVPN community client (openvpn.net; the version winget offers, 2.6 or newer) through winget now.\n\n") +
                    "Installed are the program, its services and the TAP-Windows6 driver - not its own DCO driver (NordVPN uses that driver and keeps its version) and not OpenVPN GUI." +
                    (ResetSetup.AdminMember() ? "" : " Your account is put into \"" + OpenVpnSetup.AdminGroup + "\" (that counts after signing out and in again).") +
                    "\n\nWindows asks for administrator rights once. " + (r.Exe ? "Repair now?" : "Install now?"), "SouthTray", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            }
            finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
            if (answer != DialogResult.OK) return;
            Run(r.Exe ? "Repairing OpenVPN (a minute or two) ..." : "Installing OpenVPN (a minute or two) ...", delegate
            {
                string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
                int code;
                string problem = ResetSetup.Request("--install-openvpn " + sid + " " + (ResetSetup.AdminMember() ? "1" : "0"), 16 * 60000, out code);
                OpenVpnSetup.Readiness after = OpenVpn.Ready();
                if (!after.Installed) throw new Exception("OpenVPN is not usable" + (after.Exe ? " - missing: " + after.Missing : "") + (problem.Length > 0 ? " (" + problem + ")" : "") + ". The log is " + ResetPaths.SetupLog + ".");
                Log.Write("OpenVPN installed: " + OpenVpn.Exe + " " + after.Version + (after.Ready ? "" : "; still needed: " + after.Missing));
                if (!after.Ready)
                {
                    Coordinator.Result = "OpenVPN " + after.Version + " is installed. " + (after.NeedsSignIn || code == 7 ? "Sign out of Windows and in again (your account was put into \"" + OpenVpnSetup.AdminGroup + "\"), then connect." : "Still missing: " + after.Missing + ".");
                    return;
                }
                Coordinator.Result = "OpenVPN " + after.Version + " is installed.";
                if (then != null && OpenVpn.Credentials(Preferences)[0].Length > 0) Coordinator.ConnectAny(then);
            });
        }
        // the bypass options changed: apply them now if openvpn runs (after the current action, if one runs)
        bool bypassPending;
        public void ApplyBypass()
        {
            if (Busy) { bypassPending = true; return; }
            bypassPending = false;
            if (!OpenVpn.Running) return;
            RunConnecting("Changing what goes through the tunnel ...", delegate { Coordinator.ApplyOpenVpnBypass(); });
        }

        public void EndLeftovers() { Run("Ending leftover openvpn processes ...", delegate { Coordinator.EndLeftovers(); }); }

        public void SetMeshnet(bool on) { Run(on ? "Switching Meshnet on ..." : "Switching Meshnet off ...", delegate { Coordinator.Meshnet(on); }); }

        // While Meshnet is on: asks Windows for the name of every device and pings it
        int peerRevision;
        public void PingPeers()
        {
            int revision = Interlocked.Increment(ref peerRevision);
            string stamp = Preferences.PeersTime;
            List<Peer> peers = new List<Peer>(Preferences.Peers);
            NetState st = State;
            if (!st.Mesh) { PeerStates = new Dictionary<string, string>(); return; }
            ThreadPool.QueueUserWorkItem(delegate
            {
                Dictionary<string, string> r = new Dictionary<string, string>(), names = new Dictionary<string, string>();
                string self = "";
                try { self = Nord.DeviceName(st.MeshIp); } catch { }
                foreach (Peer p in peers)
                {
                    if (p.Ip.Length == 0) continue;
                    try { string n = Nord.DeviceName(p.Ip); if (n.Length > 0) names[p.Ip] = n; } catch { }
                    try { using (Ping ping = new Ping()) { PingReply reply = ping.Send(p.Ip, 900); r[p.Ip] = reply != null && reply.Status == IPStatus.Success ? "online  " + reply.RoundtripTime + " ms" : "no answer"; } }
                    catch { r[p.Ip] = "no answer"; }
                }
                Post(delegate
                {
                    if (revision != peerRevision || stamp != Preferences.PeersTime || st.MeshIp != State.MeshIp || !State.Mesh) return;
                    bool changed = false;
                    foreach (Peer p in Preferences.Peers) { string n; if (names.TryGetValue(p.Ip, out n) && p.Name != n) { p.Name = n; changed = true; } }
                    if (self.Length > 0 && Preferences.Self != self) { Preferences.Self = self; changed = true; }
                    if (changed) Preferences.Save();
                    PeerStates = r;
                    if (panel != null && panel.Visible) panel.RefreshView();
                });
            });
        }

        // ---- clicks
        void OnClick(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Right) { click.Stop(); ShowPanel(); }
            else if (e.Button == MouseButtons.Left && (DateTime.Now - panelHidden).TotalMilliseconds < 500) click.Stop();      // pressing the icon closed the window (it lost the focus): that was the click
            else if (e.Button == MouseButtons.Left) { click.Stop(); click.Interval = SystemInformation.DoubleClickTime + 20; click.Start(); }   // wait: it may become a double click
        }
        public void PanelWasHidden() { panelHidden = DateTime.Now; UpdateNotices(); }
        // SouthTray was started a second time (a shortcut, the Start menu): show the window. Called from another thread.
        public void OpenWindow() { Post(delegate { if (panel != null && panel.Visible) panel.Activate(); else { panelHidden = DateTime.MinValue; ShowPanel(); } }); }
        // Opens the window at once with what is known; what takes time (the Meshnet setting, the device list from the app's
        // log, the service's pipes) is gathered on a worker thread and shown when it is there.
        void ShowPanel()
        {
            if (panel != null && panel.Visible && panel.DialogOpen) { panel.BringBack(); return; }       // a question of it waits behind other windows
            if (panel != null && panel.Visible) { panel.Hide(); return; }
            if ((DateTime.Now - panelHidden).TotalMilliseconds < 300) return;      // the click that closed it must not open it again
            if (panel == null || panel.IsDisposed) panel = new PanelForm(this);
            panel.ShowNearTray(); UpdateNotices();
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool? mesh = Nord.MeshSetting();
                int pipes = Nord.ServicePipes();
                Coordinator.RefreshPeers();
                Post(delegate
                {
                    MeshSetting = mesh; Pipes = pipes;
                    if (panel != null && panel.Visible) panel.RefreshView();
                    PingPeers();
                });
            });
            if ((DateTime.Now - whereTime).TotalSeconds > 60) Lookup(0);
        }

#if TESTHOOKS
        // for "--render": the panel as a picture, without showing it
        // A test only looks: the timers that restore Meshnet or the VPN, keep extras off or recover the connection are
        // stopped (with a made-up state for a picture, they would act on this PC).
        void LookOnly() { startup.Stop(); maint.Stop(); poll.Stop(); LookingOnly = true; }
        bool LookingOnly;
        public void RenderPanel(string file)
        {
            LookOnly();
            MeshSetting = Nord.MeshSetting(); Coordinator.RefreshPeers();
            try { Where = Nord.GetInsights(); } catch { }
            panel = new PanelForm(this);
            panel.Opacity = 0; panel.ShowNearTray(); Application.DoEvents();
            panel.FillLocations(Coordinator.Countries()); PingPeers();
            for (DateTime end = DateTime.Now.AddSeconds(6); DateTime.Now < end; Thread.Sleep(50)) Application.DoEvents();   // let the device check finish
            panel.RefreshView(); Application.DoEvents();
            using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(file, System.Drawing.Imaging.ImageFormat.Png); }
            // the other client, a long message and an action: the window must keep its size (only in memory, nothing saved)
            string client = Preferences.Client, msg = Message, upd = UpdateVersion; List<RouteEntry> bypass = Preferences.Bypass;
            // the first entry ticked in the saved choice (a copy, never saved): unticked and grey with the NordVPN app, ticked with OpenVPN
            Preferences.Bypass = bypass.ConvertAll(delegate(RouteEntry e) { return e.Copy(); });
            if (Preferences.Bypass.Count > 0) Preferences.Bypass[0].BypassSelected = true;
            File.AppendAllText(file + ".sizes.txt", "as is: " + panel.Size + Environment.NewLine);
            string[][] variants = {
                new string[] { client == "openvpn" ? "nordvpn" : "openvpn", "", "" },
                new string[] { "openvpn", "Could not connect: the OpenVPN client did not report a connection within 30 seconds, see openvpn.log next to settings.txt for what it said. A second sentence that makes this longer.", "" },
                new string[] { "nordvpn", "Saved.", "9.99.0" },
                new string[] { "openvpn", "Could not connect: the OpenVPN client did not report a connection within 30 seconds, see openvpn.log next to settings.txt.", "9.99.0" } };
            for (int v = 0; v < variants.Length; v++)
            {
                Preferences.Client = variants[v][0]; Message = variants[v][1]; UpdateVersion = variants[v][2];
                panel.RefreshView(); Application.DoEvents();
                File.AppendAllText(file + ".sizes.txt", "variant " + (v + 1) + " (" + Preferences.Client + (Message.Length > 0 ? ", message" : "") + (UpdateVersion.Length > 0 ? ", action" : "") + "): " + panel.Size + Environment.NewLine);
                string f = Path.Combine(Path.GetDirectoryName(file), Path.GetFileNameWithoutExtension(file) + "-" + (v + 1) + ".png");
                using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(f, System.Drawing.Imaging.ImageFormat.Png); }
            }
            // not connected: the badge shows what connects next, in grey
            NetState now = State; bool tcpWas = Preferences.OpenVpnTcp;
            State = new NetState(); Preferences.Client = "openvpn"; Preferences.OpenVpnTcp = true; Message = ""; UpdateVersion = "";
            panel.RefreshView(); Application.DoEvents();
            File.AppendAllText(file + ".sizes.txt", "not connected (openvpn, tcp): " + panel.Size + Environment.NewLine);
            using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(Path.Combine(Path.GetDirectoryName(file), Path.GetFileNameWithoutExtension(file) + "-off.png"), System.Drawing.Imaging.ImageFormat.Png); }
            // only the ticked networks through the tunnel: connected, and with openvpn processes left behind
            bool onlyWas = Preferences.OnlyListed, pollWas = polling; int leftWas = OpenVpn.LeftoverCount;
            polling = true;                                  // no status update in between
            Preferences.OnlyListed = true; if (Preferences.Bypass.Count > 0) Preferences.Bypass[Preferences.Bypass.Count - 1].IncludeSelected = true;
            for (int v = 0; v < 2; v++)
            {
                State = new NetState(); if (v == 0) { State.OpenVpnTunnelUp = State.SelectiveRouting = true; State.OpenVpnState = "CONNECTED"; State.Route = RouteStatus.Tunnel; }
                OpenVpn.LeftoverCount = v == 0 ? 0 : 22; Message = v == 0 ? ConnectionCoordinator.OnlyNote(Preferences) : "";
                panel.RefreshView(); Application.DoEvents();
                File.AppendAllText(file + ".sizes.txt", "only listed " + (v + 1) + ": " + panel.Size + Environment.NewLine);
                using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(Path.Combine(Path.GetDirectoryName(file), Path.GetFileNameWithoutExtension(file) + "-only" + (v + 1) + ".png"), System.Drawing.Imaging.ImageFormat.Png); }
            }
            Preferences.OnlyListed = onlyWas; OpenVpn.LeftoverCount = leftWas; Message = ""; polling = pollWas;
            State = now; Preferences.OpenVpnTcp = tcpWas;
            // a laptop screen: 1366 x 768 with a 40 px taskbar - the window scrolls; then a high screen again
            panel.FitTest(new Rectangle(0, 0, 1366, 728)); Application.DoEvents();
            File.AppendAllText(file + ".sizes.txt", "screen 1366x728: " + panel.Size + " at " + panel.Location + Environment.NewLine);
            using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(Path.Combine(Path.GetDirectoryName(file), Path.GetFileNameWithoutExtension(file) + "-small.png"), System.Drawing.Imaging.ImageFormat.Png); }
            panel.FitTest(new Rectangle(0, 0, 2560, 1400)); Application.DoEvents();
            File.AppendAllText(file + ".sizes.txt", "screen 2560x1400: " + panel.Size + " at " + panel.Location + Environment.NewLine);
            Preferences.Client = client; Message = msg; UpdateVersion = upd; Preferences.Bypass = bypass;
            for (int i = 0; i < 4; i++)
            {
                bool mesh = (i & 1) == 1, dark = i >= 2;
                foreach (string k in new string[] { "connected", "off", "busy", "no-traffic" })
                    foreach (int n in new int[] { 16, 24, 64 })
                        using (Icon ic = MakeIcon(StateColor(k == "busy", k == "connected" || k == "no-traffic", k == "no-traffic", dark), mesh, n, dark))
                        using (Bitmap b = ic.ToBitmap())
                            b.Save(Path.Combine(Path.GetDirectoryName(file), "icon-" + k + (mesh ? "-meshnet" : "") + (dark ? "-dark" : "") + "-" + n + ".png"), System.Drawing.Imaging.ImageFormat.Png);
            }
            panel.Close(); icon.Visible = false;
        }

        // for "--idle-test": opens the window, ignores other windows taking the focus, and logs when it closes by itself
        public void IdleTest()
        {
            LookOnly();
            PanelForm.IgnoreDeactivate = true;
            panel = new PanelForm(this);
            panel.ShowNearTray();
            Stopwatch sw = Stopwatch.StartNew();
            Rectangle where = panel.Bounds;
            while (panel.Visible && sw.Elapsed.TotalSeconds < 30) { Application.DoEvents(); Thread.Sleep(20); }
            Log.Write("idle test: window " + (panel.Visible ? "still open after 30 s" : "closed after " + sw.Elapsed.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture) + " s") +
                      "; window at " + where + ", mouse now at " + Cursor.Position);
            panel.Close(); icon.Visible = false;
        }
#endif

        // "Exit": a connection with OpenVPN needs SouthTray (openvpn asks it for the credentials at every new connection)
        public void Quit()
        {
            if (Busy) { Message = "Wait for the current action to finish before exiting."; RefreshVisuals(); return; }
            if (OpenVpn.Running)
            {
                if (panel != null) panel.DialogOpen = true;
                DialogResult a;
                try
                {
                    a = MessageBox.Show(panel != null && panel.Visible ? panel : null, "OpenVPN is still running. Disconnect it before SouthTray exits?\n\nYes: disconnect, then exit.\nNo: exit; openvpn keeps running, and SouthTray takes it over when it starts again. If the connection breaks meanwhile, it is not set up again.",
                                        "SouthTray", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
                }
                finally { if (panel != null) panel.DialogOpen = false; }
                if (a == DialogResult.Cancel) return;
                if (a == DialogResult.Yes) actionEnded = true;             // meant: no notification about it
                if (a == DialogResult.Yes && !OpenVpn.Stop()) { actionEnded = false; Message = "openvpn could not be ended, so SouthTray stays."; RefreshVisuals(); return; }
            }
            if (progress != null) progress.Vanish();
            if (alert != null) alert.Vanish();
            icon.Visible = false; Log.Write("exit"); ExitThread();
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                NetworkChange.NetworkAddressChanged -= OnAddressChange;
                SystemEvents.UserPreferenceChanged -= OnUserPreference;
                poll.Dispose(); click.Dispose(); startup.Dispose(); maint.Dispose();
                icon.Visible = false;
                icon.Dispose();
                foreach (Icon cached in icons.Values) cached.Dispose();
                if (panel != null) panel.Dispose();
                ui.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
