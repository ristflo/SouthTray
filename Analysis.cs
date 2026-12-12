// Analysis.cs - the "Analysis" window of SouthTray: measures the load of every NordVPN-related process and service while
// it is open (NordVPN's app and services, Threat Protection, the updater, OpenVPN, and SouthTray itself for comparison):
// processor, memory, handles, I/O operations and data read and written - as averages and per hour of measurement -
// and how fast NordVPN's data and log folders grow. A measurement runs for 10 minutes by default and saves its report;
// the report also says which parts of NordVPN were active and what may have skewed the numbers.
//
// The numbers come from one system snapshot every 10 s (NtQuerySystemInformation, SystemProcessInformation - what Task
// Manager uses), which needs no access to the processes themselves: NordVPN's services run as SYSTEM, and a program
// with normal rights may not open them. I/O counts everything a process reads and writes - files, pipes, network,
// devices - not only the disk; the folder lines show what ends up on the disk as NordVPN's files.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace SouthTray
{
    // one process as the snapshot shows it
    sealed class ProcSample
    {
        public int Pid, Parent; public string Name = ""; public long Create;     // creation time: a process id can be used again
        public long Cpu;                                                    // user + kernel time, 100 ns
        public long WorkingSet, Private; public int Handles, Threads;
        public long ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
    }

    static class ProcSnapshot
    {
        [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int infoClass, IntPtr buffer, int size, out int needed);
        static IntPtr buffer = IntPtr.Zero;
        static int size;
        static readonly object gate = new object();     // the buffer is shared: one snapshot (call and parse) at a time

        // all processes, and the busy time of all processors together (100 ns)
        public static List<ProcSample> Take(out long allCpu)
        {
            lock (gate) return TakeLocked(out allCpu);
        }
        static List<ProcSample> TakeLocked(out long allCpu)
        {
            allCpu = 0;
            if (buffer == IntPtr.Zero) { size = 1 << 20; buffer = Marshal.AllocHGlobal(size); }
            int needed, rc;
            while ((rc = NtQuerySystemInformation(5, buffer, size, out needed)) == unchecked((int)0xC0000004))     // STATUS_INFO_LENGTH_MISMATCH
            {
                Marshal.FreeHGlobal(buffer);
                size = Math.Max(size * 2, needed + 65536); buffer = Marshal.AllocHGlobal(size);
            }
            if (rc != 0) throw new Exception("process snapshot failed (0x" + rc.ToString("x8") + ")");
            // SYSTEM_PROCESS_INFORMATION; the offsets after ImageName depend on the pointer size
            bool x64 = IntPtr.Size == 8;
            int oName = 56, oPid = x64 ? 80 : 68, oParent = x64 ? 88 : 72, oHandles = x64 ? 96 : 76, oWs = x64 ? 144 : 104, oPrivate = x64 ? 200 : 132, oIo = x64 ? 208 : 136;
            List<ProcSample> r = new List<ProcSample>();
            long offset = 0;
            while (true)
            {
                IntPtr p = new IntPtr(buffer.ToInt64() + offset);
                ProcSample s = new ProcSample();
                s.Threads = Marshal.ReadInt32(p, 4);
                s.Create = Marshal.ReadInt64(p, 32);
                s.Cpu = Marshal.ReadInt64(p, 40) + Marshal.ReadInt64(p, 48);
                int nameLen = Marshal.ReadInt16(p, oName);
                IntPtr namePtr = Marshal.ReadIntPtr(p, oName + (x64 ? 8 : 4));
                s.Name = nameLen > 0 && namePtr != IntPtr.Zero ? Marshal.PtrToStringUni(namePtr, nameLen / 2) : "";
                s.Pid = (int)Marshal.ReadIntPtr(p, oPid).ToInt64();
                s.Parent = (int)Marshal.ReadIntPtr(p, oParent).ToInt64();
                s.Handles = Marshal.ReadInt32(p, oHandles);
                s.WorkingSet = Marshal.ReadIntPtr(p, oWs).ToInt64();
                s.Private = Marshal.ReadIntPtr(p, oPrivate).ToInt64();
                s.ReadOps = Marshal.ReadInt64(p, oIo); s.WriteOps = Marshal.ReadInt64(p, oIo + 8); s.OtherOps = Marshal.ReadInt64(p, oIo + 16);
                s.ReadBytes = Marshal.ReadInt64(p, oIo + 24); s.WriteBytes = Marshal.ReadInt64(p, oIo + 32); s.OtherBytes = Marshal.ReadInt64(p, oIo + 40);
                if (s.Pid != 0) r.Add(s);
                int next = Marshal.ReadInt32(p, 0);
                if (next == 0) break;
                if (next < 0 || offset + next + 256 > size) throw new Exception("process snapshot not readable (record outside the buffer)");
                offset += next;
            }
            // the whole PC: busy time of all processors from Windows' own counter (kernel time includes idle time). Summing
            // the processes would lose the time of every process that ended between two samples.
            long idle, kernel, user;
            if (GetSystemTimes(out idle, out kernel, out user)) allCpu = kernel + user - idle;
            return r;
        }
        [DllImport("kernel32.dll")] static extern bool GetSystemTimes(out long idle, out long kernel, out long user);
    }

    // one process over the measurement: its values when it was first seen, and now
    sealed class Measured
    {
        public string Key = "", Name = "", Service = "";
        public int Pid; public bool Ended;
        public DateTime FirstSeen, LastSeen;
        public ProcSample First, Last;
        public double CpuNow;                                               // % of the whole PC in the last interval
    }

    // a list that draws into a buffer first: no flicker when its values change
    sealed class BufferedListView : ListView
    {
        public BufferedListView() { DoubleBuffered = true; SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true); }
    }

    // Sizes and write times of files as the file system has them now. A folder listing shows the size of a file that is
    // open for writing (a log) only as it was when the listing was last updated - growing logs would look unchanged.
    static class FileNow
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string name, int access, int share, IntPtr security, int disposition, int flags, IntPtr template);
        [DllImport("kernel32.dll")] static extern bool GetFileSizeEx(Microsoft.Win32.SafeHandles.SafeFileHandle file, out long size);
        [DllImport("kernel32.dll")] static extern bool GetFileTime(Microsoft.Win32.SafeHandles.SafeFileHandle file, IntPtr creation, IntPtr access, out long write);

        // false when the file cannot be opened even for its attributes; then the folder listing's values are used
        public static bool Get(string path, out long size, out DateTime writtenUtc)
        {
            size = 0; writtenUtc = DateTime.MinValue;
            // FILE_READ_ATTRIBUTES only, every sharing mode: works for files other programs hold open
            using (Microsoft.Win32.SafeHandles.SafeFileHandle h = CreateFile(path, 0x80, 7, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (h.IsInvalid) return false;
                long w;
                if (!GetFileSizeEx(h, out size) || !GetFileTime(h, IntPtr.Zero, IntPtr.Zero, out w)) return false;
                writtenUtc = DateTime.FromFileTimeUtc(w);
                return true;
            }
        }
    }

    sealed class AnalysisForm : Form
    {
        const int Interval = 10000;                     // one sample every 10 s: light, and enough for per-hour values
        const int FirstSample = 2000;                   // the first values (and the load of the PC) after 2 s
        // NordVPN's and OpenVPN's processes by their names (whole names, not any name that contains "nord"); what they start
        // is added as "(started by ...)". Services: by the start of their name or display name.
        static readonly Regex Related = new Regex("(?i)^(nordvpn[\\w.-]*|nordsec[\\w.-]*|nordupdat[\\w.-]*|nordlynx[\\w.-]*|(nord|south)tray[\\w.-]*|nord-[\\w.-]+|openvpn|openvpnserv2?|openvpn-gui)$");
        static readonly Regex RelatedService = new Regex("(?i)^(nord|openvpn)");
        readonly string home;
        readonly Settings cfg;
        readonly Func<string> southTrayBusy;             // what SouthTray is doing ("" when idle)
        readonly ListView lv = new BufferedListView();
        readonly Label lblHead = new Label(), lblWarn = new Label(), lblFolders = new Label(), lblNote = new Label();
        readonly Button btnRestart = new Button(), btnStop = new Button(), btnCopy = new Button(), btnSave = new Button(), btnShare = new Button(), btnApp = new Button();
        readonly ComboBox cbDuration = new ComboBox();
        static readonly int[] Durations = { 600, 1800, 3600, 0 };      // seconds; 0: until stopped
        // while the window is open, SouthTray does not close the NordVPN app (it is being measured)
        public static volatile bool IsOpen;
        readonly Timer timer = new Timer();
        int generation;                                 // counts "Start anew"
        bool sampling, scanning, running;
        string finishedText = "";
        readonly Dictionary<string, Measured> procs = new Dictionary<string, Measured>();
        Dictionary<int, string> services = new Dictionary<int, string>();
        DateTime start, lastSample, lastFolders = DateTime.MinValue;
        long allCpuFirst, allCpuPrev, allCpuLast;
        double pcNow;
        readonly int cores = Environment.ProcessorCount;
        int sortColumn = 3;
        sealed class Folder { public string Label = "", Path = ""; public bool OwnFiles, Partial; public long Size0 = -1, Size; public int Files, Changed; public DateTime Time0, Time; }
        readonly List<Folder> folders = new List<Folder>();
        // what may skew the result, and what happened during the measurement
        readonly List<string> warnings = new List<string>(), events = new List<string>();
        List<string> stateFirst, stateLast;             // NordVPN's parts at the start and now
        string netLast = "", busyLast = "";
        int serviceLast;

        public AnalysisForm(string southTrayHome, Settings settings, Func<string> busy)
        {
            home = southTrayHome; cfg = settings; southTrayBusy = busy;
            Text = "NordVPN load - SouthTray " + AppInfo.Version; Font = new Font("Segoe UI", 9f);
            try { Icon = Icon.ExtractAssociatedIcon(Paths.Self); } catch { }
            AutoScaleDimensions = new SizeF(7f, 15f); AutoScaleMode = AutoScaleMode.Font;
            StartPosition = FormStartPosition.CenterScreen; Size = new Size(1200, 660); MinimumSize = new Size(760, 460);
            Padding = new Padding(10);

            lblHead.Dock = DockStyle.Top; lblHead.AutoSize = false; lblHead.Height = 62;
            lblWarn.Dock = DockStyle.Top; lblWarn.AutoSize = false; lblWarn.Height = 0; lblWarn.ForeColor = Color.FromArgb(170, 70, 0); lblWarn.Padding = new Padding(0, 0, 0, 4);
            lv.Dock = DockStyle.Fill; lv.View = View.Details; lv.FullRowSelect = true; lv.GridLines = true; lv.HideSelection = false;
            string[] cols = { "Process", "PID", "Service", "CPU avg %", "CPU 10 s %", "RAM MB", "Private MB", "Handles", "I/O ops / h", "Read MB / h", "Written MB / h", "Other MB / h", "Seen" };
            int[] widths = { 200, 55, 170, 72, 72, 66, 76, 62, 92, 84, 96, 88, 60 };
            for (int i = 0; i < cols.Length; i++) lv.Columns.Add(cols[i], widths[i], i <= 2 ? HorizontalAlignment.Left : HorizontalAlignment.Right);
            lv.ColumnClick += delegate(object s, ColumnClickEventArgs e) { sortColumn = e.Column; Fill(); };
            lv.ShowItemToolTips = true;

            Panel bottom = new Panel(); bottom.Dock = DockStyle.Bottom; bottom.Height = 212;
            lblFolders.Dock = DockStyle.Top; lblFolders.AutoSize = false; lblFolders.Height = 104; lblFolders.Padding = new Padding(0, 6, 0, 0);
            lblNote.Dock = DockStyle.Top; lblNote.AutoSize = false; lblNote.Height = 64; lblNote.ForeColor = SystemColors.GrayText;
            lblNote.Text = "Per hour: over the time measured so far. CPU: % of the whole PC (" + cores + " logical processors; 100 % = all busy). " +
                           "I/O counts everything a process reads and writes - files, pipes, network, devices; the folders show what reaches the disk as NordVPN's files. " +
                           "Click a column to sort. \"Start the NordVPN app\" opens NordVPN's own window; \"Start anew\" first, to measure it from its start. " +
                           "A timed measurement saves its report when it ends.";
            FlowLayoutPanel buttons = new FlowLayoutPanel(); buttons.Dock = DockStyle.Bottom; buttons.Height = 36; buttons.FlowDirection = FlowDirection.RightToLeft;
            btnSave.Text = "Save report"; btnShare.Text = "Save for sharing"; btnCopy.Text = "Copy report"; btnStop.Text = "Stop"; btnRestart.Text = "Start anew"; btnApp.Text = "Start the NordVPN app";
            cbDuration.DropDownStyle = ComboBoxStyle.DropDownList; cbDuration.Items.AddRange(new object[] { "10 minutes", "30 minutes", "1 hour", "until stopped" });
            cbDuration.SelectedIndex = 0; cbDuration.Width = 120; cbDuration.Margin = new Padding(3, 6, 3, 3);
            Label ld = new Label(); ld.Text = "Measure for"; ld.AutoSize = true; ld.Margin = new Padding(16, 9, 0, 0);
            foreach (Button b in new Button[] { btnSave, btnShare, btnCopy, btnStop, btnRestart }) { b.AutoSize = true; b.MinimumSize = new Size(96, 28); buttons.Controls.Add(b); }
            buttons.Controls.Add(cbDuration); buttons.Controls.Add(ld);
            btnApp.AutoSize = true; btnApp.MinimumSize = new Size(96, 28); btnApp.Margin = new Padding(3, 3, 24, 3); buttons.Controls.Add(btnApp);
            btnApp.Enabled = Nord.Installed;
            // the button row in one line at the smallest size: the minimum width follows its real width (font, scaling)
            Load += delegate
            {
                int row = buttons.GetPreferredSize(new Size(int.MaxValue, 0)).Width + Padding.Horizontal + (Width - ClientSize.Width) + 8;
                if (row > MinimumSize.Width) MinimumSize = new Size(row, MinimumSize.Height);
            };
            // the NordVPN app with its window, as the user starts it (its logo included); measured like the rest
            btnApp.Click += delegate
            {
                try
                {
                    using (System.Diagnostics.Process.Start(Paths.NordExe)) { }
                    Event("NordVPN app started from this window");
                    Log.Write("analysis: NordVPN app started with its window");
                    Fill();
                }
                catch (Exception ex) { MessageBox.Show(this, ex.Message, "SouthTray"); }
            };
            btnRestart.Click += delegate { Begin(); };
            btnStop.Click += delegate { Finish(false); };
            cbDuration.SelectedIndexChanged += delegate { if (running) Fill(); };
            btnCopy.Click += delegate { try { Clipboard.SetText(Report()); finishedText = "Report copied."; Fill(); } catch (Exception ex) { MessageBox.Show(this, ex.Message, "SouthTray"); } };
            btnSave.Click += delegate { string f = SaveReport(false); if (f.Length > 0) { finishedText = "Report saved: " + f; Fill(); } };
            btnShare.Click += delegate { string f = SaveReport(true); if (f.Length > 0) { finishedText = "Report for sharing saved (without PC name, user name and profile path): " + f; Fill(); } };
            bottom.Controls.Add(lblNote); bottom.Controls.Add(lblFolders); bottom.Controls.Add(buttons);
            lblNote.BringToFront();
            Controls.Add(lv); Controls.Add(lblWarn); Controls.Add(lblHead); Controls.Add(bottom);
            lv.BringToFront();

            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            AddFolder("NordVPN app (data, logs)", Path.Combine(local, "NordVPN"));
            AddFolder("NordVPN service (data, logs)", Path.Combine(common, "NordVPN"));
            AddFolder("NordVPN updater", Path.Combine(common, "NordUpdater"));
            AddFolder("SouthTray", home);
            folders[folders.Count - 1].OwnFiles = true;         // a portable SouthTray may lie in Downloads: only its own files count

            timer.Tick += delegate { Tick(); };
            FormClosed += delegate { timer.Stop(); IsOpen = false; };
            Shown += delegate { IsOpen = true; Begin(); };
        }
        void AddFolder(string label, string path) { Folder f = new Folder(); f.Label = label; f.Path = path; folders.Add(f); }
        int Duration { get { return Durations[Math.Max(0, cbDuration.SelectedIndex)]; } }
        void Warn(string text) { if (!warnings.Contains(text)) warnings.Add(text); }
        void Event(string text) { events.Add(DateTime.Now.ToString("HH:mm:ss") + "  " + text); }

        // "Start anew": everything from this moment on. A sample that is still being taken in the background belongs to
        // the measurement before and is thrown away (generation).
        void Begin()
        {
            timer.Stop();
            generation++;
            procs.Clear(); events.Clear(); warnings.Clear(); finishedText = "";
            foreach (Folder f in folders) { f.Size0 = -1; f.Size = 0; f.Files = 0; f.Changed = 0; f.Partial = false; }
            start = DateTime.Now; lastSample = start; lastFolders = DateTime.MinValue;
            allCpuFirst = allCpuPrev = allCpuLast = 0; pcNow = 0; fitted = false;
            stateFirst = null; stateLast = null; netLast = ""; busyLast = ""; serviceLast = 0;
            // what skews a measurement from the start
            try { if (SystemInformation.PowerStatus.PowerLineStatus == PowerLineStatus.Offline) Warn("The PC runs on battery: Windows may slow the processors down, so processor shares come out higher."); } catch { }
            if (Environment.TickCount >= 0 && Environment.TickCount < 10 * 60000) Warn("Windows started less than 10 minutes ago: its own start-up work still competes with everything else.");
            // the first values at once (some 50 ms): processes, services, NordVPN's state - the folders, which can take long,
            // follow in the background. The measurement starts with this first sample.
            SampleData d = Gather(false, start);
            if (d.Error == null) start = d.When;
            running = true;
            Apply(d);
            timer.Interval = FirstSample;
            timer.Start();
        }

        // stops a measurement: at its end (timed: the report is saved), or by "Stop"
        void Finish(bool timedOut)
        {
            if (!running) return;
            running = false; timer.Stop();
            if (Seconds < 300) Warn("Short measurement (" + Math.Round(Seconds / 60.0, 1).ToString(CultureInfo.InvariantCulture) + " min): the per-hour values are rough.");
            finishedText = (timedOut ? "Finished after " : "Stopped after ") + Elapsed() + " at " + lastSample.ToString("HH:mm:ss") + ".";
            if (timedOut) { string f = SaveReport(false); if (f.Length > 0) finishedText += " Report saved: " + f; }
            Fill();
        }

        // shared: without the PC's and the user's name and the profile folder (Redact), as "...-shared.txt"
        string SaveReport(bool shared)
        {
            try
            {
                string stem = Path.Combine(home, "nordvpn-load-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + (shared ? "-shared" : "")), file = stem + ".txt";
                for (int n = 2; File.Exists(file); n++) file = stem + "-" + n + ".txt";
                File.WriteAllText(file, shared ? Redact.Text(Report()) : Report(), new UTF8Encoding(false));
                return file;
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "SouthTray"); return ""; }
        }

        // what one sample collects; taken on a worker thread, applied on the window's thread
        sealed class SampleData
        {
            public DateTime When; public List<ProcSample> All; public long AllCpu; public string Error;
            public Dictionary<int, string> Services;
            public List<string> State; public string Net = ""; public int ServicePid;
        }
        SampleData Gather(bool background, DateTime since)
        {
            SampleData d = new SampleData();
            try
            {
                d.All = ProcSnapshot.Take(out d.AllCpu);
                d.When = DateTime.Now;
                d.Services = ServicePids();
                d.ServicePid = ServiceApi.ServicePid("nordvpn-service");
                NetState n = Nord.GetState();
                bool ovpn = OpenVpn.Connected;
                d.Net = (n.Vpn ? "VPN connected (NordVPN app, " + (n.Tap ? "OpenVPN" : "NordLynx") + ")" : ovpn ? "VPN connected (OpenVPN client)" : "VPN not connected") + ", Meshnet " + (n.Mesh ? "on" : "off");
                d.State = NordState(cfg, n, ovpn);
            }
            catch (Exception ex) { d.Error = ex.Message; }
            return d;
        }

        // NordVPN's parts as they are: what runs, what is switched off - and what SouthTray keeps off
        static List<string> NordState(Settings cfg, NetState n, bool ovpn)
        {
            List<string> r = new List<string>();
            bool win; DateTime st;
            bool app = Nord.AppRunning(out win, out st);
            Extra off = cfg != null ? cfg.KeepOff : Extra.None;
            string tp, upd;
            NordExtras.ServiceOn(NordExtras.TpService, out tp); NordExtras.ServiceOn(NordExtras.Updater, out upd);
            List<string> tpOn = NordExtras.SwitchesOn(Extra.ThreatProtection), dwOn = NordExtras.SwitchesOn(Extra.DarkWebMonitor);
            r.Add("NordVPN app: " + (app ? (win ? "running, window open" : "running in the tray (no window)") : "not running"));
            r.Add("NordVPN service: " + (ServiceApi.ServicePid("nordvpn-service") > 0 ? "running" : "not running"));
            r.Add("VPN: " + (n.Vpn ? "connected (NordVPN app, " + (n.Tap ? "OpenVPN" : "NordLynx") + ")" : ovpn ? "connected (OpenVPN client)" : "not connected") + ";  Meshnet: " + (n.Mesh ? "on" : "off") +
                  (cfg != null ? ";  SouthTray connects with " + (cfg.OpenVpnMode ? "OpenVPN" : "the NordVPN app") : ""));
            r.Add("Threat Protection: service " + tp + "; switches on: " + (tpOn.Count == 0 ? "none" : string.Join(", ", tpOn.ToArray())) + Kept(cfg, off, Extra.ThreatProtection));
            r.Add("Dark Web Monitor: " + (dwOn.Count == 0 ? "off" : "on (" + string.Join(", ", dwOn.ToArray()) + ")") + Kept(cfg, off, Extra.DarkWebMonitor));
            r.Add("NordVPN's updater: service " + upd + Kept(cfg, off, Extra.Updater));
            r.Add("Analytics: data consent " + NordExtras.ConsentName(NordExtras.Consent) + Kept(cfg, off, Extra.Analytics));
            r.Add("Protocol: NordVPN app " + (NordExtras.ConnectionProtocol.Length > 0 ? NordExtras.ConnectionProtocol : "unknown") +
                  (cfg != null ? " (chosen in SouthTray: " + NordExtras.ProtocolName(cfg.NordProtocol) + "), OpenVPN client " + (cfg.OvpnTcp ? "TCP" : "UDP") : ""));
            return r;
        }
        static string Kept(Settings cfg, Extra off, Extra e) { return cfg == null ? "" : (off & e) != 0 ? "  - SouthTray keeps it off" : "  - may run (ticked in SouthTray)"; }
        // the active and the switched-off parts in one line
        static string Summary(List<string> state)
        {
            if (state == null) return "";
            List<string> on = new List<string>(), offl = new List<string>();
            foreach (string l in state)
            {
                string name = l.Substring(0, l.IndexOf(':'));
                if (name == "Protocol") continue;
                if (name == "VPN") { if (l.Contains("VPN: connected")) on.Add(l.Substring(5, l.IndexOf(';') - 5).Replace("connected ", "VPN ")); else offl.Add("VPN"); if (l.Contains("Meshnet: on")) on.Add("Meshnet"); else offl.Add("Meshnet"); continue; }
                bool active = name == "NordVPN app" ? !l.Contains("not running") : name == "NordVPN service" ? !l.Contains("not running") :
                              name == "Threat Protection" ? (l.Contains("running") && !l.Contains("stopped")) || !l.Contains("switches on: none") :
                              name == "Dark Web Monitor" ? l.Contains(": on") : name == "NordVPN's updater" ? !l.Contains("disabled") && l.Contains("running") :
                              name == "Analytics" ? !l.Contains("essential only") : false;
                (active ? on : offl).Add(name);
            }
            return "NordVPN now - active: " + (on.Count > 0 ? string.Join(", ", on.ToArray()) : "nothing") + ";   off: " + (offl.Count > 0 ? string.Join(", ", offl.ToArray()) : "nothing");
        }

        // The timer: the next sample in the background, so that the window never waits for it. The folders are measured
        // in a background job of their own (every 30 s): a big folder can take seconds and must not hold up the processes.
        void Tick()
        {
            timer.Interval = Interval;
            if (!running) return;
            int gen = generation;
            DateTime since = start;
            if (!sampling)
            {
                sampling = true;
                System.Threading.ThreadPool.QueueUserWorkItem(delegate
                {
                    SampleData d = Gather(true, since);
                    try { BeginInvoke((MethodInvoker)delegate { sampling = false; if (gen == generation && running && !IsDisposed) Apply(d); }); }
                    catch { sampling = false; }             // the window is gone
                });
            }
            if (!scanning && (DateTime.Now - lastFolders).TotalSeconds >= 30)
            {
                scanning = true;
                List<string> paths = folders.ConvertAll(delegate(Folder f) { return f.OwnFiles ? "*" + f.Path : f.Path; });
                System.Threading.ThreadPool.QueueUserWorkItem(delegate
                {
                    long[][] r = null;
                    try { r = ScanFolders(paths, since, delegate { return IsDisposed || gen != generation || !running; }); } catch { }
                    try { BeginInvoke((MethodInvoker)delegate { scanning = false; if (gen == generation && running && !IsDisposed && r != null) ApplyFolders(r); }); }
                    catch { scanning = false; }
                });
            }
        }
        void ApplyFolders(long[][] r)
        {
            for (int i = 0; i < folders.Count && i < r.Length; i++)
            {
                Folder f = folders[i];
                if (f.Size0 < 0) { f.Size0 = r[i][0]; f.Time0 = DateTime.MinValue; }
                DateTime at = new DateTime(r[i][4]);                 // when this folder's scan ended
                if (f.Size0 < 0 || f.Time0 == DateTime.MinValue) f.Time0 = at;
                f.Size = r[i][0]; f.Files = (int)r[i][1]; f.Changed = (int)r[i][2]; f.Partial = r[i][3] != 0; f.Time = at;
            }
            lastFolders = DateTime.Now;
            SetText(lblFolders, FolderText());
        }
        public void SampleNow() { Apply(Gather(false, start)); }        // for "--render-analysis"

        void Apply(SampleData d)
        {
            if (d.Error != null) { SetText(lblHead, d.Error); return; }
            DateTime now = d.When;
            if (d.Services != null) services = d.Services;
            bool first = allCpuFirst == 0;
            if (first) { allCpuFirst = d.AllCpu; allCpuPrev = d.AllCpu; }
            double interval = first ? 0 : (now - lastSample).TotalSeconds;
            pcNow = interval > 0 ? Percent(d.AllCpu - allCpuPrev, interval) : 0;
            allCpuPrev = d.AllCpu; allCpuLast = d.AllCpu;
            HashSet<string> seen = new HashSet<string>();
            int me = System.Diagnostics.Process.GetCurrentProcess().Id;
            // NordVPN-related by name, and the processes these started (and theirs): a child is younger than its parent
            Dictionary<int, ProcSample> byPid = new Dictionary<int, ProcSample>();
            foreach (ProcSample s in d.All) byPid[s.Pid] = s;
            Dictionary<int, string> childOf = new Dictionary<int, string>();
            HashSet<int> related = new HashSet<int>();
            foreach (ProcSample s in d.All) if (Related.IsMatch(s.Name)) related.Add(s.Pid);
            for (bool more = true; more; )
            {
                more = false;
                foreach (ProcSample s in d.All)
                {
                    ProcSample parent;
                    if (related.Contains(s.Pid) || !related.Contains(s.Parent) || !byPid.TryGetValue(s.Parent, out parent) || s.Create < parent.Create) continue;
                    related.Add(s.Pid); childOf[s.Pid] = parent.Name; more = true;
                }
            }
            foreach (ProcSample s in d.All)
            {
                if (!related.Contains(s.Pid)) continue;
                string key = s.Pid + ":" + s.Create;
                seen.Add(key);
                Measured m;
                if (!procs.TryGetValue(key, out m))
                {
                    m = new Measured(); m.Key = key; m.Pid = s.Pid; m.Name = s.Name; m.First = s; m.Last = s; m.FirstSeen = now;
                    procs[key] = m;
                    if (!first && childOf.ContainsKey(s.Pid) == false) Event(s.Name + " started");
                }
                m.CpuNow = interval > 0 ? Percent(s.Cpu - m.Last.Cpu, interval) : 0;
                m.Last = s; m.LastSeen = now; m.Ended = false;
                string svc, parentName;
                m.Service = services.TryGetValue(s.Pid, out svc) ? svc : s.Pid == me ? "(this SouthTray)" : childOf.TryGetValue(s.Pid, out parentName) ? "(started by " + parentName + ")" : "";
            }
            foreach (Measured m in procs.Values)
                if (!seen.Contains(m.Key) && !m.Ended) { m.Ended = true; m.CpuNow = 0; if (!m.Service.StartsWith("(started by")) Event(m.Name + " ended"); }
            lastSample = now;

            // what may skew the result
            if (interval > 0 && first == false && pcNow >= 50) Warn("The whole PC was busy (" + Math.Round(pcNow) + " % of all processors at " + now.ToString("HH:mm") + ", NordVPN's own processes included): processes then wait longer and may use more time; compare measurements made under similar load.");
            if (stateFirst == null) stateFirst = d.State;
            stateLast = d.State;
            if (netLast.Length > 0 && d.Net != netLast) { Event(d.Net); Warn("The VPN or Meshnet changed during the measurement: NordVPN's load depends on it."); }
            netLast = d.Net;
            if (serviceLast > 0 && d.ServicePid > 0 && d.ServicePid != serviceLast) { Event("nordvpn-service restarted"); Warn("NordVPN's service was restarted during the measurement: a new process starts with less memory and its own start-up work."); }
            if (d.ServicePid > 0) serviceLast = d.ServicePid;
            string busy = southTrayBusy != null ? southTrayBusy() : "";
            if (busy.Length > 0 && busy != busyLast) { Event("SouthTray: " + busy.TrimEnd('.', ' ')); Warn("SouthTray carried out actions during the measurement: they start and end the NordVPN app."); }
            busyLast = busy;

            Fill();
            if (running && Duration > 0 && Seconds >= Duration) Finish(true);
        }

        double Percent(long cpu100ns, double seconds) { return seconds <= 0 ? 0 : cpu100ns / 1e7 / seconds / cores * 100.0; }
        double Hours { get { return Math.Max((lastSample - start).TotalHours, 1e-9); } }
        double Seconds { get { return (lastSample - start).TotalSeconds; } }
        string Elapsed()
        {
            TimeSpan t = lastSample - start; if (t < TimeSpan.Zero) t = TimeSpan.Zero;
            return (t.TotalHours >= 1 ? ((int)t.TotalHours) + " h " : "") + t.Minutes + " min " + t.Seconds + " s";
        }

        static Dictionary<int, string> ServicePids()
        {
            Dictionary<int, string> r = new Dictionary<int, string>();
            try
            {
                foreach (System.ServiceProcess.ServiceController sc in System.ServiceProcess.ServiceController.GetServices())
                {
                    using (sc)
                    {
                        if (!RelatedService.IsMatch(sc.ServiceName) && !RelatedService.IsMatch(sc.DisplayName)) continue;
                        int pid = ServiceApi.ServicePid(sc.ServiceName);
                        if (pid > 0) r[pid] = r.ContainsKey(pid) ? r[pid] + ", " + sc.ServiceName : sc.ServiceName;
                    }
                }
            }
            catch { }
            return r;
        }

        // size, number of files, files written to since "since", whether a folder could not be read (1: partial), and when
        // the folder's scan ended (ticks) - per folder, on the worker thread; with the values the file system has now, not
        // the ones of the folder listing (see FileNow)
        // A path starting with "*" is SouthTray's folder: there only its own files count - settings.txt, its log, the saved
        // reports and the openvpn folder. Junctions and other reparse points are not followed. cancelled: the window is
        // closed or the measurement stopped or started anew.
        static long[][] ScanFolders(List<string> paths, DateTime since, Func<bool> cancelled)
        {
            DateTime sinceUtc = since.ToUniversalTime();
            long[][] r = new long[paths.Count][];
            for (int i = 0; i < paths.Count; i++)
            {
                long size = 0, files = 0, changed = 0, partial = 0;
                bool own = paths[i].StartsWith("*");
                string root = own ? paths[i].Substring(1) : paths[i];
                Stack<string> dirs = new Stack<string>(); dirs.Push(root);
                while (dirs.Count > 0)
                {
                    if (cancelled()) return null;
                    string d = dirs.Pop();
                    bool top = string.Equals(d, root, StringComparison.OrdinalIgnoreCase);
                    try
                    {
                        DirectoryInfo di = new DirectoryInfo(d);
                        if (!di.Exists) continue;
                        foreach (FileInfo fi in di.GetFiles())
                        {
                            if (own && top && !OwnFile(fi.Name)) continue;
                            long len; DateTime written;
                            if (!FileNow.Get(fi.FullName, out len, out written)) { len = fi.Length; written = fi.LastWriteTimeUtc; }
                            size += len; files++;
                            if (written > sinceUtc) changed++;
                        }
                        foreach (DirectoryInfo sub in di.GetDirectories())
                        {
                            if ((sub.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                            if (own && top && !sub.Name.Equals("openvpn", StringComparison.OrdinalIgnoreCase)) continue;
                            dirs.Push(sub.FullName);
                        }
                    }
                    catch { partial = 1; }                          // a folder this account may not read: the result is partial
                }
                r[i] = new long[] { size, files, changed, partial, DateTime.Now.Ticks };
            }
            return r;
        }

        static bool OwnFile(string name)
        {
            return name.Equals("settings.txt", StringComparison.OrdinalIgnoreCase) || name.Equals("bypass-networks.txt", StringComparison.OrdinalIgnoreCase) || name.Equals("bypass-networks-default.txt", StringComparison.OrdinalIgnoreCase) || name.StartsWith("SouthTray.log", StringComparison.OrdinalIgnoreCase) || name.StartsWith(OldNames.App + ".log", StringComparison.OrdinalIgnoreCase) ||
                   (name.StartsWith("nordvpn-load-", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase));
        }

        // ---- the numbers of one process, as text for the table and the report
        string[] Row(Measured m)
        {
            ProcSample a = m.First, b = m.Last;
            double h = Hours;
            long ops = (b.ReadOps - a.ReadOps) + (b.WriteOps - a.WriteOps) + (b.OtherOps - a.OtherOps);
            return new string[] {
                m.Name, m.Pid.ToString(), m.Service,
                F2(Percent(b.Cpu - a.Cpu, Seconds)), m.Ended ? "ended" : F2(m.CpuNow),
                m.Ended ? "" : Mb(b.WorkingSet), m.Ended ? "" : Mb(b.Private), m.Ended ? "" : b.Handles.ToString("N0"),
                (ops / h).ToString("N0"), Mb((b.ReadBytes - a.ReadBytes) / h), Mb((b.WriteBytes - a.WriteBytes) / h), Mb((b.OtherBytes - a.OtherBytes) / h),
                Since(m)
            };
        }
        static string F2(double v) { return v.ToString("0.00"); }
        static string Mb(double bytes) { return (bytes / 1048576.0).ToString("0.0"); }
        static string Mb2(double bytes) { return (bytes / 1048576.0).ToString("0.00"); }
        string Since(Measured m)
        {
            TimeSpan t = (m.Ended ? m.LastSeen : lastSample) - m.FirstSeen;
            return t.TotalMinutes < 1 ? (int)t.TotalSeconds + " s" : t.TotalHours < 1 ? (int)t.TotalMinutes + " min" : t.TotalHours.ToString("0.0") + " h";
        }
        // the value a column sorts by
        double SortValue(Measured m, int col)
        {
            ProcSample a = m.First, b = m.Last;
            switch (col)
            {
                case 1: return m.Pid;
                case 3: return b.Cpu - a.Cpu;
                case 4: return m.CpuNow;
                case 5: return m.Ended ? -1 : b.WorkingSet;
                case 6: return m.Ended ? -1 : b.Private;
                case 7: return m.Ended ? -1 : b.Handles;
                case 8: return (b.ReadOps - a.ReadOps) + (b.WriteOps - a.WriteOps) + (b.OtherOps - a.OtherOps);
                case 9: return b.ReadBytes - a.ReadBytes;
                case 10: return b.WriteBytes - a.WriteBytes;
                case 11: return b.OtherBytes - a.OtherBytes;
                case 12: return ((m.Ended ? m.LastSeen : lastSample) - m.FirstSeen).TotalSeconds;
                default: return 0;
            }
        }
        List<Measured> Sorted()
        {
            List<Measured> l = new List<Measured>(procs.Values);
            int col = sortColumn;
            l.Sort(delegate(Measured x, Measured y)
            {
                if (col == 0 || col == 2) { int c = string.Compare(col == 0 ? x.Name : x.Service, col == 0 ? y.Name : y.Service, StringComparison.OrdinalIgnoreCase); return c != 0 ? c : x.Pid.CompareTo(y.Pid); }
                int v = SortValue(y, col).CompareTo(SortValue(x, col));     // largest first
                if (v != 0) return v;
                // equal values in a fixed order, so that rows do not swap places from one sample to the next
                int n = string.Compare(x.Name, y.Name, StringComparison.OrdinalIgnoreCase);
                return n != 0 ? n : x.Pid.CompareTo(y.Pid);
            });
            return l;
        }
        // the sum of all measured processes, as a row
        string[] Totals()
        {
            double h = Hours; long cpu = 0, ops = 0, rd = 0, wr = 0, ot = 0, ws = 0, pr = 0; int handles = 0; double now = 0;
            foreach (Measured m in procs.Values)
            {
                ProcSample a = m.First, b = m.Last;
                cpu += b.Cpu - a.Cpu; ops += (b.ReadOps - a.ReadOps) + (b.WriteOps - a.WriteOps) + (b.OtherOps - a.OtherOps);
                rd += b.ReadBytes - a.ReadBytes; wr += b.WriteBytes - a.WriteBytes; ot += b.OtherBytes - a.OtherBytes; now += m.CpuNow;
                if (!m.Ended) { ws += b.WorkingSet; pr += b.Private; handles += b.Handles; }
            }
            return new string[] { "All of them (" + procs.Count + ")", "", "", F2(Percent(cpu, Seconds)), F2(now), Mb(ws), Mb(pr), handles.ToString("N0"),
                                  (ops / h).ToString("N0"), Mb(rd / h), Mb(wr / h), Mb(ot / h), "" };
        }

        string Head()
        {
            string first;
            if (running)
            {
                int d = Duration;
                first = "Measuring since " + start.ToString("HH:mm:ss") + ": " + Elapsed() + (d > 0 ? " of " + (d / 60) + " min" : " (until stopped)") + ", a sample every " + (Interval / 1000) + " s.";
            }
            else first = "Measured from " + start.ToString("HH:mm:ss") + " for " + Elapsed() + ".";
            if (finishedText.Length > 0) first += "   " + finishedText;
            return first + "   Whole PC: " + F2(Percent(allCpuLast - allCpuFirst, Seconds)) + " % CPU on average, " + F2(pcNow) + " % in the last interval.\n" +
                   Summary(stateLast) + "\n" +
                   "Processes that start meanwhile are counted from the moment they appear; ended ones keep what they used. While this window is open, SouthTray does not close the NordVPN app.";
        }
        string WarnText()
        {
            if (warnings.Count == 0 && events.Count == 0) return "";
            StringBuilder b = new StringBuilder();
            foreach (string w in warnings) b.Append("Note: ").Append(w).Append('\n');
            if (events.Count > 0) b.Append("During the measurement: ").Append(string.Join(";  ", events.ToArray()));
            return b.ToString().TrimEnd('\n');
        }
        string FolderText()
        {
            StringBuilder b = new StringBuilder();
            foreach (Folder f in folders)
            {
                if (f.Size0 < 0) continue;
                long grown = f.Size - f.Size0;
                // per hour over the time between the first and the last scan of this folder (not the processes' sampling time)
                double h = (f.Time - f.Time0).TotalHours;
                b.Append(f.Label).Append(": ").Append(Mb(f.Size)).Append(" MB in ").Append(f.Files).Append(" files;  ")
                 .Append(grown >= 0 ? "+" : "").Append(Mb2(grown)).Append(" MB since the start")
                 .Append(h >= 1 / 60.0 ? " (" + (grown >= 0 ? "+" : "") + Mb2(grown / h) + " MB / h)" : "").Append(", ")
                 .Append(f.Changed).Append(" files written to").Append(f.Partial ? " (partial: some folders could not be read)" : "").Append(".   ").Append(f.Path).Append('\n');
            }
            return b.ToString().TrimEnd('\n');
        }

        // a label's text only when it changed: no needless redrawing
        static void SetText(Control c, string text) { if (c.Text != text) c.Text = text; }

        // The table is updated in place: only cells whose value changed are written, and the list is double-buffered.
        // It is rebuilt only when processes appear or go, or their order changes.
        void Fill()
        {
            SetText(lblHead, Head());
            string w = WarnText();
            SetText(lblWarn, w);
            int lines = w.Length == 0 ? 0 : w.Split('\n').Length;
            int height = lines == 0 ? 0 : TextRenderer.MeasureText(w, lblWarn.Font, new Size(Math.Max(200, lblWarn.Width), 0), TextFormatFlags.WordBreak).Height + 6;
            if (lblWarn.Height != height) lblWarn.Height = Math.Min(height, 120);
            SetText(lblFolders, FolderText());
            btnStop.Enabled = running;
            List<Measured> sorted = Sorted();
            bool same = lv.Items.Count == sorted.Count + 1;
            for (int i = 0; same && i < sorted.Count; i++) same = (lv.Items[i].Tag as string) == sorted[i].Key;
            if (!same)
            {
                lv.BeginUpdate();
                lv.Items.Clear();
                foreach (Measured m in sorted) { ListViewItem it = new ListViewItem(Row(m)); it.Tag = m.Key; lv.Items.Add(it); }
                ListViewItem tot = new ListViewItem(Totals()); tot.Font = new Font(lv.Font, FontStyle.Bold); tot.Tag = "";
                lv.Items.Add(tot);
            }
            for (int i = 0; i < sorted.Count; i++) Update(lv.Items[i], Row(sorted[i]), sorted[i]);
            Update(lv.Items[sorted.Count], Totals(), null);
            if (!same) lv.EndUpdate();
            if (!fitted && Seconds >= 1) FitColumns();
        }
        static void Update(ListViewItem it, string[] row, Measured m)
        {
            for (int j = 0; j < row.Length && j < it.SubItems.Count; j++) if (it.SubItems[j].Text != row[j]) it.SubItems[j].Text = row[j];
            if (m == null) return;
            Color c = m.Ended ? SystemColors.GrayText : SystemColors.WindowText;
            if (it.ForeColor != c) it.ForeColor = c;
            long ro = m.Last.ReadOps - m.First.ReadOps, wo = m.Last.WriteOps - m.First.WriteOps, oo = m.Last.OtherOps - m.First.OtherOps;
            string tip = m.Name + " (" + m.Pid + ")" + (m.Service.Length > 0 ? ", " + m.Service : "") + "\nI/O since measured: " + ro.ToString("N0") + " reads, " + wo.ToString("N0") + " writes, " + oo.ToString("N0") + " other;  threads " + m.Last.Threads;
            if (it.ToolTipText != tip) it.ToolTipText = tip;
        }

        // each column as wide as its header or its widest value, once per measurement (no jumping);
        // the window grows to show them all if the screen has room
        bool fitted;
        void FitColumns()
        {
            fitted = true;
            int total = 0;
            for (int i = 0; i < lv.Columns.Count; i++)
            {
                lv.AutoResizeColumn(i, ColumnHeaderAutoResizeStyle.HeaderSize); int h = lv.Columns[i].Width;
                lv.AutoResizeColumn(i, ColumnHeaderAutoResizeStyle.ColumnContent); int c = lv.Columns[i].Width;
                lv.Columns[i].Width = Math.Max(h, c) + 8;
                total += lv.Columns[i].Width;
            }
            int want = total + SystemInformation.VerticalScrollBarWidth + Padding.Horizontal + (Width - ClientSize.Width) + 8;
            Rectangle wa = Screen.FromControl(this).WorkingArea;
            if (want > Width) { Width = Math.Min(want, wa.Width); if (Right > wa.Right) Left = Math.Max(wa.Left, wa.Right - Width); }
        }

        // the report: NordVPN's parts, what may skew it, the table and the folders
        public string Report()
        {
            StringBuilder b = new StringBuilder();
            b.Append("NordVPN load, measured by SouthTray ").Append(AppInfo.Version).Append(" on ").Append(Environment.MachineName).Append(", ").Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")).Append("\r\n");
            b.Append("Measured from ").Append(start.ToString("yyyy-MM-dd HH:mm:ss")).Append(" for ").Append(Elapsed()).Append(running ? " (still running)" : "")
             .Append(", a sample every ").Append(Interval / 1000).Append(" s. Whole PC: ").Append(F2(Percent(allCpuLast - allCpuFirst, Seconds))).Append(" % CPU on average (")
             .Append(cores).Append(" logical processors).\r\n\r\n");
            b.Append("NordVPN at the start:\r\n");
            if (stateFirst != null) foreach (string l in stateFirst) b.Append("  ").Append(l).Append("\r\n");
            if (stateLast != null && stateFirst != null && string.Join("|", stateLast.ToArray()) != string.Join("|", stateFirst.ToArray()))
            {
                b.Append("At the end (changed):\r\n");
                for (int i = 0; i < stateLast.Count; i++) if (i >= stateFirst.Count || stateLast[i] != stateFirst[i]) b.Append("  ").Append(stateLast[i]).Append("\r\n");
            }
            b.Append("\r\n");
            if (warnings.Count > 0) { b.Append("What may skew the result:\r\n"); foreach (string w in warnings) b.Append("  - ").Append(w).Append("\r\n"); b.Append("\r\n"); }
            if (events.Count > 0) { b.Append("During the measurement:\r\n"); foreach (string e in events) b.Append("  ").Append(e).Append("\r\n"); b.Append("\r\n"); }
            int[] w2 = { 34, 7, 28, 10, 11, 9, 11, 9, 13, 12, 15, 13, 8 };
            List<string[]> rows = new List<string[]>();
            string[] head = new string[lv.Columns.Count];
            for (int i = 0; i < head.Length; i++) head[i] = lv.Columns[i].Text;
            rows.Add(head);
            foreach (Measured m in Sorted()) rows.Add(Row(m));
            rows.Add(Totals());
            foreach (string[] r in rows)
            {
                for (int i = 0; i < r.Length; i++)
                {
                    string c = r[i].Length > w2[i] - 1 ? r[i].Substring(0, w2[i] - 1) : r[i];
                    b.Append(i <= 2 ? c.PadRight(w2[i]) : c.PadLeft(w2[i]));
                }
                b.Append("\r\n");
            }
            b.Append("\r\n").Append(FolderText().Replace("\n", "\r\n")).Append("\r\n\r\n").Append(lblNote.Text).Append("\r\n");
            return b.ToString();
        }

#if TESTHOOKS
        // for "--render-analysis": measures for some seconds without showing the window, then saves a picture and the report
        public static void RenderTest(string png, int seconds, string home)
        {
            using (AnalysisForm f = new AnalysisForm(home, Settings.Load(), delegate { return ""; }))
            {
                f.Opacity = 0; f.Show();
                DateTime end = DateTime.Now.AddSeconds(seconds);
                while (DateTime.Now < end) { Application.DoEvents(); System.Threading.Thread.Sleep(50); }
                f.SampleNow();
                using (Bitmap bmp = new Bitmap(f.Width, f.Height)) { f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height)); bmp.Save(png, System.Drawing.Imaging.ImageFormat.Png); }
                File.WriteAllText(Path.ChangeExtension(png, ".txt"), f.Report());
                f.Close();
            }
        }
#endif
    }
}
