using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

namespace SouthTray
{
    static class Nord
    {
        public static bool Installed { get { return Paths.NordExe.Length > 0; } }

        public static NetState GetState()
        {
            NetState st = new NetState();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string d = ni.Description ?? "";
                    bool lynx = d.IndexOf("NordLynx", StringComparison.OrdinalIgnoreCase) >= 0 || ni.Name == "NordLynx";
                    bool tap = !lynx && d.IndexOf("NordVPN", StringComparison.OrdinalIgnoreCase) >= 0;      // "TAP-NordVPN Windows Adapter": OpenVPN
                    if (!lynx && !tap) continue;
                    st.Adapter = true;
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (tap) { st.NordTunnelUp = true; st.Tap = true; continue; }
                    IPInterfaceProperties p = ni.GetIPProperties();
                    foreach (UnicastIPAddressInformation ua in p.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        byte[] b = ua.Address.GetAddressBytes();
                        if (b[0] == 100 && (b[1] & 0xC0) == 64) { st.Mesh = true; st.MeshIp = ua.Address.ToString(); }    // 100.64.0.0/10
                    }
                    // connected: all traffic is routed into the tunnel, and NordVPN's DNS servers are set on it
                    foreach (GatewayIPAddressInformation gw in p.GatewayAddresses) if (gw.Address.AddressFamily == AddressFamily.InterNetwork) st.NordTunnelUp = true;
                    foreach (IPAddress dns in p.DnsAddresses) if (dns.AddressFamily == AddressFamily.InterNetwork) st.NordTunnelUp = true;
                }
            }
            catch (Exception ex) { Log.Write("network state not readable: " + ex.Message); }
            return st;
        }

        // GetBestInterface answers for a single IPv4 destination. Compare with the
        // current client, so an unrelated active VPN cannot satisfy the check.
        [DllImport("iphlpapi.dll")] static extern int GetBestInterface(uint destination, out uint index);
        public static RouteStatus Route(string address, bool openVpn, bool nordTap)
        {
            try
            {
                uint index;
                if (GetBestInterface(BitConverter.ToUInt32(IPAddress.Parse(address).GetAddressBytes(), 0), out index) != 0) return RouteStatus.Unknown;
                foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    IPv4InterfaceProperties p4;
                    try { p4 = n.GetIPProperties().GetIPv4Properties(); } catch { continue; }
                    if (p4 == null || p4.Index != index) continue;
                    string d = (n.Description ?? "") + " " + n.Name;
                    if (!openVpn)
                    {
                        string expected = nordTap ? "NordVPN" : "NordLynx";
                        return d.IndexOf(expected, StringComparison.OrdinalIgnoreCase) >= 0 ? RouteStatus.Tunnel : RouteStatus.Outside;
                    }
                    if (d.IndexOf("TAP-Windows Adapter", StringComparison.OrdinalIgnoreCase) < 0 ||
                        d.IndexOf("NordVPN", StringComparison.OrdinalIgnoreCase) >= 0) return RouteStatus.Outside;
                    OpenVpnManagementConnection session = OpenVpn.Session;
                    string expectedIp = session == null || !session.IsOpen || session.State != "CONNECTED" ? "" : session.LocalIp;
                    if (expectedIp.Length == 0) return RouteStatus.Unknown;
                    foreach (UnicastIPAddressInformation a in n.GetIPProperties().UnicastAddresses)
                        if (a.Address.ToString() == expectedIp) return RouteStatus.Tunnel;
                    return RouteStatus.Outside;
                }
            }
            catch { }
            return RouteStatus.Unknown;
        }

        // ---- the NordVPN window app
        public static bool AppRunning(out bool hasWindow, out DateTime started)
        {
            hasWindow = false; started = DateTime.MinValue; bool any = false;
            int session = Process.GetCurrentProcess().SessionId;
            foreach (Process p in Process.GetProcessesByName("NordVPN"))
            {
                try
                {
                    if (p.SessionId != session) continue;
                    any = true;
                    if (p.MainWindowHandle != IntPtr.Zero) hasWindow = true;
                    DateTime st = p.StartTime;
                    if (st > started) started = st;
                }
                catch { }
                finally { p.Dispose(); }
            }
            return any;
        }
        public static bool AppRunning() { bool w; DateTime s; return AppRunning(out w, out s); }

        public static void StartApp()
        {
            // without its window (AppStart); the start goes ahead without that
            try { AppStart.Prepare(false); }
            catch (Exception ex) { Log.Write("NordVPN app: \"start minimized\" not switched on: " + ex.Message); }
            ProcessStartInfo si = new ProcessStartInfo(Paths.NordExe, "--auto-start");       // the way Windows starts it at sign-in: tray only
            si.UseShellExecute = false; si.WorkingDirectory = Path.GetDirectoryName(Paths.NordExe);
            try { using (Process p = Process.Start(si)) { if (p != null) HideLogo(p.Id); } }
            catch { GiveBackMinimized(); throw; }              // it did not start: the option as it was
        }
        static void GiveBackMinimized()
        {
            try { AppStart.GiveBackMinimized(); }
            catch (Exception ex) { Log.Write("NordVPN app: \"start minimized\" not given back: " + ex.Message); }
        }

        // ---- the logo the NordVPN app shows when it starts
        // At every start the app puts a small window with its logo in the middle of the screen for about 7 s, also when it
        // is started for the notification area only. No switch or setting turns that off (8.16.1.0: showing it is the first
        // thing the app does), and starting the app "hidden" does not apply to it. So the logo is taken off the screen from
        // here: the window is asked to hide (ShowWindowAsync), nothing else. The app acts on that about 0.1 s later, which
        // leaves a short blink instead of 7 s. A second start that only hands over a switch (Send) shows no logo.
        //
        // Do not try to be faster by changing the window itself. Making it transparent (SetLayeredWindowAttributes) was
        // tried: the app then cannot draw its logo and gives up starting ("Error during runtime" in its log). Hiding it
        // through the window manager (DWM cloak) is refused for a window of another program.
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
        [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr window, out int processId);
        [DllImport("user32.dll")] static extern bool IsWindow(IntPtr window);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] static extern bool ShowWindowAsync(IntPtr window, int command);

        static void HideLogo(int processId)
        {
            Thread t = new Thread(delegate()
            {
                try
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    IntPtr logo = IntPtr.Zero; long found = 0, asked = 0; int times = 0;
                    while (sw.ElapsedMilliseconds < 20000)                      // the logo comes 2 to 3 s after the start
                    {
                        if (logo == IntPtr.Zero)
                        {
                            IntPtr h = IntPtr.Zero;                             // "SplashScreen" is what every WPF program calls such a window: take only the one of this start
                            while ((h = FindWindowEx(IntPtr.Zero, h, "SplashScreen", null)) != IntPtr.Zero)
                            {
                                int pid; GetWindowThreadProcessId(h, out pid);
                                if (pid == processId) { logo = h; found = sw.ElapsedMilliseconds; break; }
                            }
                            if (logo == IntPtr.Zero) { Thread.Sleep(5); continue; }
                        }
                        if (!IsWindow(logo) || !IsWindowVisible(logo))
                        {
                            long took = sw.ElapsedMilliseconds - found;
                            if (took > 1000) Log.Write("the NordVPN logo stayed on screen for " + took + " ms before it could be hidden");
                            return;
                        }
                        if (times == 0 || (sw.ElapsedMilliseconds - asked > 500 && times < 5)) { ShowWindowAsync(logo, 0); asked = sw.ElapsedMilliseconds; times++; }
                        Thread.Sleep(5);
                    }
                    if (logo != IntPtr.Zero) Log.Write("the NordVPN logo could not be hidden");
                }
                catch (Exception ex) { Log.Write("hiding the NordVPN logo failed: " + ex.Message); }
            });
            t.IsBackground = true; t.Name = "hide NordVPN logo"; t.Start();
        }

        // ---- ending the app: only on evidence that belongs to this very process
        // The one NordVPN app of this sign-in, with why it is not certain which one it is ("" when it is): exactly one
        // process, its program in NordVPN's folder, its start time readable.
        public sealed class AppProcess { public int Id; public DateTime Started; public bool Window; }
        public static AppProcess OnlyApp(out string why)
        {
            why = "";
            AppProcess found = null; int count = 0;
            int session; using (Process me = Process.GetCurrentProcess()) session = me.SessionId;
            foreach (Process p in Process.GetProcessesByName("NordVPN"))
            {
                try
                {
                    if (p.SessionId != session) continue;
                    count++;
                    string folder = Path.GetDirectoryName(Paths.NordExe) + "\\", image = p.MainModule.FileName;
                    if (!image.StartsWith(folder, StringComparison.OrdinalIgnoreCase)) { why = "a NordVPN.exe from another folder runs"; continue; }
                    found = new AppProcess { Id = p.Id, Started = p.StartTime, Window = p.MainWindowHandle != IntPtr.Zero };
                }
                catch (Exception ex) { why = "the app cannot be identified (" + ex.Message + ")"; }
                finally { p.Dispose(); }
            }
            if (count == 0) { why = "it does not run"; return null; }
            if (count > 1) why = "more than one NordVPN app runs";
            return why.Length == 0 ? found : null;
        }

        // An event that allows ending an app started at "born": reported by it, settled, and nothing new for 4 seconds
        internal static bool Eligible(AppEvent e, DateTime born, DateTime now)
        {
            return e != null && e.When >= born && IsSettled(e.State) && now - e.When >= TimeSpan.FromSeconds(4);
        }

        // The last state in the app's log, read from the files anew (not from what the display remembers): the newest
        // file, whole; only if that has no state at all, the one before it. null and why when that is not certain.
        const long MaxStrict = 64L * 1024 * 1024;
        internal static AppEvent LastEvent(string folder, out string why)
        {
            why = "";
            try
            {
                FileInfo[] logs = AppLogs(folder);
                for (int i = 0; i < logs.Length && i < 2; i++)
                {
                    AppEvent e;
                    if (!ReadWhole(logs[i], out e, out why)) return null;
                    if (e == null) continue;
                    FileInfo[] again = AppLogs(folder);
                    if (again.Length == 0 || again[0].Name != logs[0].Name) { why = "its log changed to a new file just now"; return null; }
                    return e;
                }
                why = "it reported no state that can be read";
            }
            catch (Exception ex) { why = "its log is not readable (" + ex.Message + ")"; }
            return null;
        }
        static bool ReadWhole(FileInfo f, out AppEvent last, out string why)
        {
            last = null; why = "";
            byte[] b;
            using (FileStream fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                long len = fs.Length;
                if (len > MaxStrict) { why = "its log is too large to be read whole"; return false; }
                b = new byte[len];
                int got = 0, n;
                while (got < b.Length && (n = fs.Read(b, got, b.Length - got)) > 0) got += n;
                if (got < b.Length) { why = "its log could not be read whole"; return false; }
            }
            if (b.Length > 0 && b[b.Length - 1] != (byte)'\n') { why = "it is writing to its log right now"; return false; }
            DateTime day = FileDay(f); TimeSpan before = TimeSpan.MinValue;
            using (StreamReader r = new StreamReader(new MemoryStream(b), Encoding.UTF8))
                for (string line = r.ReadLine(); line != null; line = r.ReadLine())
                {
                    TimeSpan tod;
                    if (!TimeOfDay(line, out tod)) continue;
                    if (before != TimeSpan.MinValue && tod < before - TimeSpan.FromHours(1)) day = day.AddDays(1);
                    before = tod;
                    Match m = stateLine.Match(line);
                    if (m.Success) last = new AppEvent { When = Dated(day, tod), State = m.Groups[1].Value };
                }
            return true;
        }

        // Why the app may not be ended now ("" when it may), as far as the app itself shows it: one app, the same as before,
        // no window, a settled state of its own. Traffic is checked by the caller (ConnectionCoordinator.CloseSettled).
        public static string NotSettled(AppProcess app, out AppEvent last)
        {
            string why; last = null;
            AppProcess now = OnlyApp(out why);
            if (now == null) return why;
            if (now.Id != app.Id || now.Started != app.Started) return "the app was started anew";
            if (now.Window) return "its window is open";
            for (int i = 0; ; i++)
            {
                last = LastEvent(Paths.NordLogs, out why);
                if (last != null || i >= 3) break;
                Thread.Sleep(400);                                     // a line that is being written, a new file
            }
            if (last == null) return why;
            if (last.When < app.Started) return "it reported no state since it was started";
            if (!IsSettled(last.State)) return "it reports " + last.State;
            return Eligible(last, app.Started, DateTime.Now) ? "" : "its state changed a moment ago";
        }

        // Ends the app if nothing has changed since NotSettled allowed it ("last": what it reported then). A traffic check
        // lies in between and may take seconds, so everything is looked at again, with the process held.
        public static bool TryCloseSettled(AppProcess app, AppEvent last)
        {
            if (AnalysisForm.IsOpen || last == null) return false;
            bool closed = false;
            try
            {
                using (Process p = Process.GetProcessById(app.Id))
                {
                    IntPtr hold = p.Handle;                             // from here on the id cannot go to another process
                    if (hold == IntPtr.Zero || p.StartTime != app.Started) return false;
                    AppEvent now;
                    string why = NotSettled(app, out now);
                    if (why.Length == 0 && (now.When != last.When || now.State != last.State)) why = "its state changed during the check";
                    p.Refresh();
                    if (why.Length == 0 && p.MainWindowHandle != IntPtr.Zero) why = "its window was opened";
                    if (why.Length > 0) { Log.Write("NordVPN app not ended: " + why); return false; }
                    p.Kill(); closed = p.WaitForExit(5000);
                }
            }
            catch (Exception ex) { Log.Write("could not end the NordVPN app: " + ex.Message); }
            // the app is gone: its option "start minimized" as it was. The callers hold TakeAppControl.
            if (closed) GiveBackMinimized();
            return closed;
        }

        // The user opens the app: with its window. Under app control until it is started, so that no action or check comes
        // in between. If the user has the app's option "start minimized" on, it is off for this start (AppStart).
        // false: an action works on the app right now, nothing was started.
        public static bool OpenForUser()
        {
            if (!TakeAppControl(0)) return false;
            try
            {
                try { if (AppStart.Prepare(true)) Log.Write("NordVPN app: its option \"start minimized\" is on; off for this start, so that the window opens, and on again once the app is gone"); }
                catch (Exception ex) { Log.Write("NordVPN app: \"start minimized\" not switched off: " + ex.Message); }
                try { using (Process p = Process.Start(new ProcessStartInfo(Paths.NordExe) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(Paths.NordExe) })) { } }
                catch { GiveBackMinimized(); throw; }
                return true;
            }
            finally { ReleaseAppControl(); }
        }

        public static void Send(string arguments)
        {
            ProcessStartInfo si = new ProcessStartInfo(Paths.NordExe, arguments);
            si.UseShellExecute = false; si.WorkingDirectory = Path.GetDirectoryName(Paths.NordExe);
            using (Process p = Process.Start(si)) { if (p != null) p.WaitForExit(20000); }
        }

        public static string ReadTail(string file, int bytes)
        {
            using (FileStream fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (fs.Length > bytes) fs.Seek(-bytes, SeekOrigin.End);
                using (StreamReader sr = new StreamReader(fs, Encoding.UTF8)) return sr.ReadToEnd();
            }
        }
        // ---- who may control the app. An action (tray or "--do" process) and the tray's "close the app" check must never
        // work on the app at the same time: the check could otherwise end the app while an action has just told it to
        // connect. A named mutex, so that it covers other SouthTray processes too. Release on the thread that took it.
        static readonly Mutex appControl = new Mutex(false, OldNames.AppLock);
        public static bool TakeAppControl(int timeoutMs)
        {
            try { return appControl.WaitOne(timeoutMs); }
            catch (AbandonedMutexException) { return true; }        // its holder ended without releasing it: now it is ours
        }
        public static void ReleaseAppControl() { try { appControl.ReleaseMutex(); } catch { } }

        // ---- the app's log
        static FileInfo[] AppLogs() { return AppLogs(Paths.NordLogs); }
        static FileInfo[] AppLogs(string folder)
        {
            DirectoryInfo d = new DirectoryInfo(folder);
            if (!d.Exists) return new FileInfo[0];
            FileInfo[] f = d.GetFiles("app-2*.log");
            // Newest first, by name (app-<date>.log, app-<date>_001.log ...). Not by time: Windows updates the time of a
            // file that is being written to only now and then, so it cannot be trusted for "has anything been logged since".
            Array.Sort(f, delegate(FileInfo a, FileInfo b) { return string.CompareOrdinal(b.Name, a.Name); });
            return f;
        }
        // The log has only the time of day; the day comes from the file's name (app-20261201.log), which is the day the file
        // was started. A line of yesterday's file must never be taken for a line of today.
        static DateTime FileDay(FileInfo f)
        {
            DateTime d;
            Match m = Regex.Match(f.Name, "^app-(\\d{8})");
            return m.Success && DateTime.TryParseExact(m.Groups[1].Value, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out d) ? d : f.LastWriteTime.Date;
        }
        static readonly Regex timeAtStart = new Regex("^\\[(\\d\\d):(\\d\\d):(\\d\\d)\\.(\\d{3})\\]");
        static bool TimeOfDay(string line, out TimeSpan tod)
        {
            tod = TimeSpan.Zero;
            Match m = timeAtStart.Match(line);
            if (!m.Success) return false;
            tod = new TimeSpan(0, int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), int.Parse(m.Groups[3].Value), int.Parse(m.Groups[4].Value));
            return true;
        }
        static DateTime Dated(DateTime day, TimeSpan tod)
        {
            DateTime when = day.Date + tod;
            if (when > DateTime.Now.AddMinutes(5)) when = when.AddDays(-1);         // only for a file without a date in its name
            return when;
        }
        // time at the start of the log line that contains position "at"
        static bool LineTime(string text, int at, DateTime day, out DateTime when)
        {
            when = DateTime.MinValue;
            int ls = text.LastIndexOf('\n', at) + 1;
            TimeSpan tod;
            if (!TimeOfDay(text.Substring(ls, Math.Min(16, text.Length - ls)), out tod)) return false;
            when = Dated(day, tod);
            return true;
        }

        // What the app itself reported about the VPN after "after", oldest first: Disconnected, FindingServer, Connecting, Connected ...
        // This, not the route table, says whether a connection attempt is finished.
        public sealed class AppEvent { public DateTime When; public string State; }
        static readonly Regex stateLine = new Regex("^\\[\\d\\d:\\d\\d:\\d\\d\\.\\d{3}\\].*?(?:VpnConnectionState change|Changing UI state to): (\\w+)");

        // What has been read of one log file. The app only appends, so each look reads only what was added since the last
        // one (the waits look several times a second). The first look reads the last 768 KB.
        sealed class LogScan
        {
            public DateTime Day;                           // the day of the line read last; it moves on when the time of day jumps back (midnight)
            public TimeSpan LastTod = TimeSpan.MinValue;
            public long Pos = -1;                          // bytes read, up to the end of the last complete line
            public readonly List<AppEvent> Events = new List<AppEvent>();
            public DateTime Ready = DateTime.MinValue;     // last "Finished Executing MainNavigationHandler": the app accepts commands
        }
        static readonly Dictionary<string, LogScan> scans = new Dictionary<string, LogScan>(StringComparer.OrdinalIgnoreCase);
        static readonly object scanGate = new object();
        const int FirstRead = 768 * 1024;

        // reads what was added to the file; call with scanGate held
        static LogScan Scan(FileInfo f)
        {
            LogScan c;
            if (!scans.TryGetValue(f.Name, out c)) { c = new LogScan(); scans[f.Name] = c; }
            using (FileStream fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                long len = fs.Length;
                bool partialFirst = false;
                if (c.Pos < 0 || len < c.Pos || len - c.Pos > 4 * FirstRead)
                {   // first look, a file that was replaced, or so much new that only its end matters
                    c.Events.Clear(); c.Ready = DateTime.MinValue; c.Day = FileDay(f); c.LastTod = TimeSpan.MinValue;
                    c.Pos = Math.Max(0, len - FirstRead);
                    partialFirst = c.Pos > 0;
                }
                if (len <= c.Pos) return c;
                byte[] b = new byte[len - c.Pos];
                fs.Seek(c.Pos, SeekOrigin.Begin);
                int got = 0, n;
                while (got < b.Length && (n = fs.Read(b, got, b.Length - got)) > 0) got += n;
                int end = Array.LastIndexOf(b, (byte)'\n', got - 1);         // '\n' never occurs inside a UTF-8 character
                if (got == 0 || end < 0) return c;                           // no complete line yet
                int start = partialFirst ? Array.IndexOf(b, (byte)'\n') + 1 : 0;
                c.Pos += end + 1;
                if (start > end) return c;
                foreach (string raw in Encoding.UTF8.GetString(b, start, end - start).Split('\n'))
                {
                    TimeSpan tod;
                    if (!TimeOfDay(raw, out tod)) continue;
                    if (c.LastTod != TimeSpan.MinValue && tod < c.LastTod - TimeSpan.FromHours(1)) c.Day = c.Day.AddDays(1);
                    c.LastTod = tod;
                    if (raw.IndexOf("VpnConnectionState change", StringComparison.Ordinal) >= 0 || raw.IndexOf("Changing UI state to", StringComparison.Ordinal) >= 0)
                    {
                        Match m = stateLine.Match(raw);
                        if (m.Success) { AppEvent e = new AppEvent(); e.When = Dated(c.Day, tod); e.State = m.Groups[1].Value; c.Events.Add(e); }
                    }
                    else if (raw.IndexOf("Finished Executing MainNavigationHandler", StringComparison.Ordinal) >= 0) c.Ready = Dated(c.Day, tod);
                }
                if (c.Events.Count > 4000) c.Events.RemoveRange(0, c.Events.Count - 2000);
            }
            return c;
        }
        // the newest log file, and the one before it while the newest is still small (it was only just started)
        static List<LogScan> RecentScans()
        {
            List<LogScan> r = new List<LogScan>();
            FileInfo[] logs = AppLogs();
            if (logs.Length == 0) return r;
            // files that are gone are forgotten
            foreach (string known in new List<string>(scans.Keys)) if (!Array.Exists(logs, delegate(FileInfo f) { return string.Equals(f.Name, known, StringComparison.OrdinalIgnoreCase); })) scans.Remove(known);
            LogScan newest = Scan(logs[0]);
            if (newest.Pos < 200000 && logs.Length > 1) r.Add(Scan(logs[1]));
            r.Add(newest);
            return r;
        }
        public static List<AppEvent> AppStates(DateTime after)
        {
            List<AppEvent> r = new List<AppEvent>();
            try
            {
                lock (scanGate)
                    foreach (LogScan c in RecentScans())
                        foreach (AppEvent e in c.Events) if (e.When > after) r.Add(e);
            }
            catch (Exception ex) { Log.Write("NordVPN app log not readable: " + ex.Message); }
            return r;
        }
        // the running app's last word is that it is working on a connection (for display; two minutes at most)
        public static bool Working()
        {
            bool win; DateTime started;
            if (!AppRunning(out win, out started)) return false;
            List<AppEvent> ev = AppStates(started);
            return ev.Count > 0 && !IsSettled(ev[ev.Count - 1].State) && (DateTime.Now - ev[ev.Count - 1].When).TotalMinutes < 2;
        }
        // when the app last said that it accepts commands (DateTime.MinValue: not in the recent log)
        static DateTime AppReady()
        {
            DateTime r = DateTime.MinValue;
            lock (scanGate) foreach (LogScan c in RecentScans()) if (c.Ready > r) r = c.Ready;
            return r;
        }
        public static bool IsSettled(string state) { return state == "Connected" || state == "Disconnected"; }

        // Every forced end of the app leaves about 11 pipe connections behind in the NordVPN service, and the service keeps
        // polling each of them (roughly 20 read operations a second per pipe) until it is restarted. Normal after a restart: 13.
        public static int ServicePipes()
        {
            try { int n = 0; foreach (string p in Directory.GetFiles("\\\\.\\pipe\\")) if (p.IndexOf("nord-security\\v1\\", StringComparison.OrdinalIgnoreCase) >= 0) n++; return n; }
            catch { return 0; }
        }

        // ---- does traffic pass? One answering web server is enough.
        public static bool Probe()
        {
            foreach (string host in new string[] { "www.microsoft.com", "api.nordvpn.com", "www.cloudflare.com" })
            {
                try
                {
                    using (TcpClient c = new TcpClient())
                    {
                        IAsyncResult ar = c.BeginConnect(host, 443, null, null);
                        if (ar.AsyncWaitHandle.WaitOne(4000) && c.Connected) { c.EndConnect(ar); return true; }
                    }
                }
                catch { }
            }
            return false;
        }
        public static bool ProbeTwice() { if (Probe()) return true; Thread.Sleep(3000); return Probe(); }

        // the router of the real network answers: then missing traffic is the tunnel's fault, not the network's
        public static bool LocalNetworkUp()
        {
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string d = ni.Description ?? "";
                    if (ni.OperationalStatus != OperationalStatus.Up || d.IndexOf("Nord", StringComparison.OrdinalIgnoreCase) >= 0 || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (GatewayIPAddressInformation gw in ni.GetIPProperties().GatewayAddresses)
                    {
                        if (gw.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        try { using (Ping ping = new Ping()) { PingReply reply = ping.Send(gw.Address, 900); if (reply != null && reply.Status == IPStatus.Success) return true; } } catch { }
                    }
                }
            }
            catch { }
            return false;
        }

        // ---- the way back that needs no network: restart the NordVPN service through the scheduled task (see ResetSetup)
        // the reset ends with "finished (id <id>, ok|failed): ...", in the request's own file (RequestResult) and in its log
        public static bool ResetFinished(DateTime asked, string id, out string line)
        {
            return RequestResult.Read(id, out line) || LogLineSince(ResetPaths.ResetLog, "  finished (id " + id + ",", asked, out line);
        }
        internal static bool ResetSucceeded(string line, string id)
        {
            return RequestId.Valid(id) && line != null &&
                   line.StartsWith("finished (id " + id + ", ok): ", StringComparison.Ordinal);
        }
        // the extras task: "extras finished (id <id>, <outcome>): ...", in the same two places
        public static bool ExtrasFinished(DateTime asked, string id, out string line) { return RequestResult.Read(id, out line) || LogLineSince(ExtrasTask.Log, "  extras finished (id " + id + ",", asked, out line); }
        // the last line with the marker, if it was written at "asked" or later
        static bool LogLineSince(string file, string marker, DateTime asked, out string line)
        {
            line = "";
            try
            {
                if (!File.Exists(file)) return false;
                string tail = ReadTail(file, 16384);
                int at = tail.LastIndexOf(marker, StringComparison.Ordinal);
                if (at < 19) return false;
                int start = tail.LastIndexOf('\n', at) + 1, end = tail.IndexOf('\n', at);
                if (at != start + 19 || end < 0) return false;
                line = tail.Substring(at + 2, end - at - 2).Trim();
                DateTime when;
                return DateTime.TryParseExact(tail.Substring(start, 19), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out when) && when >= asked.AddSeconds(-1);
            }
            catch { return false; }
        }
        // Legacy tasks without a request ID must be renewed before use.
        public static bool ResetService(out string id)
        {
            bool ok = false;
            id = null;
            try
            {
                string want = RequestId.New();
                ok = ResetTask.Run(want);
                if (ok) id = want;
            }
            catch (Exception ex)
            {
                Log.Write("Reset task failed validation or launch: " + ex.Message);
                return false;
            }
            Log.Write("reset of the NordVPN service requested: " + (ok ? "started" : "the task could not be started"));
            return ok;
        }

        // The app accepts commands once its main page is loaded; its log says when. Without that line: 32 s after the start.
        public static void WaitReady(DateTime started, int timeoutMs)
        {
            DateTime end = DateTime.Now.AddMilliseconds(timeoutMs);
            while (DateTime.Now < end)
            {
                Thread.Sleep(1000);
                double age = (DateTime.Now - started).TotalSeconds;
                if (age < 6) continue;
                try { if (AppReady() >= started.AddSeconds(-1)) { Thread.Sleep(1500); return; } }
                catch { }
                if (age >= 32) return;
            }
        }

        // ---- Meshnet setting of the app (SQLite file in the user's profile; SQLite is part of Windows as winsqlite3.dll)
        [DllImport("winsqlite3.dll")] static extern int sqlite3_open_v2(byte[] filename, out IntPtr db, int flags, IntPtr vfs);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_close(IntPtr db);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_busy_timeout(IntPtr db, int ms);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int n, out IntPtr stmt, IntPtr tail);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_bind_text(IntPtr stmt, int index, byte[] value, int n, IntPtr destructor);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_step(IntPtr stmt);
        [DllImport("winsqlite3.dll")] static extern IntPtr sqlite3_column_text(IntPtr stmt, int col);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_column_bytes(IntPtr stmt, int col);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_finalize(IntPtr stmt);
        static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }

        [DllImport("winsqlite3.dll")] static extern int sqlite3_changes(IntPtr db);

        static string Sql(bool write, string sql, string arg) { return Sql(Paths.MeshDb, "the Meshnet settings", write, sql, arg); }
        // file: one of the app's SQLite files; what: its name in messages
        static string Sql(string file, string what, bool write, string sql, string arg)
        {
            IntPtr db; string result = null;
            int rc = sqlite3_open_v2(Z(file), out db, write ? 2 : 1, IntPtr.Zero);
            if (rc != 0) { sqlite3_close(db); throw new Exception(what + " of the NordVPN app cannot be opened (code " + rc + ")"); }
            try
            {
                sqlite3_busy_timeout(db, 3000);
                IntPtr st;
                rc = sqlite3_prepare_v2(db, Z(sql), -1, out st, IntPtr.Zero);
                if (rc != 0) throw new Exception(what + " of the NordVPN app have an unexpected layout (code " + rc + ")");
                try
                {
                    if (arg != null)
                    {
                        byte[] v = Encoding.UTF8.GetBytes(arg);
                        rc = sqlite3_bind_text(st, 1, v, v.Length, new IntPtr(-1));
                        if (rc != 0) throw new Exception(what + " of the NordVPN app could not be changed (code " + rc + ")");
                    }
                    rc = sqlite3_step(st);
                    if (rc == 100)
                    {
                        IntPtr p = sqlite3_column_text(st, 0); int n = sqlite3_column_bytes(st, 0);
                        if (p != IntPtr.Zero) { byte[] b = new byte[n]; Marshal.Copy(p, b, 0, n); result = Encoding.UTF8.GetString(b); }
                    }
                    else if (rc != 101) throw new Exception(what + " of the NordVPN app could not be " + (write ? "changed" : "read") + " (code " + rc + ")");
                    if (write && sqlite3_changes(db) != 1) throw new Exception(what + " of the NordVPN app were not changed: another program changed them first");
                }
                finally { sqlite3_finalize(st); }
            }
            finally { sqlite3_close(db); }
            return result;
        }

        // null: the app has no Meshnet setting yet (Meshnet was never switched on in the app)
        public static bool? MeshSetting()
        {
            try
            {
                if (!File.Exists(Paths.MeshDb)) return null;
                string v = Sql(false, "SELECT Value FROM Settings WHERE Key='Meshnet:Enabled'", null);
                if (v == null) return null;
                return string.Equals(v, "True", StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception ex) { Log.Write(ex.Message); return null; }
        }
        public static void SetMeshSetting(bool on)
        {
            Sql(true, "UPDATE Settings SET Value=? WHERE Key='Meshnet:Enabled'", on ? "True" : "False");
            if (MeshSetting() != on) throw new Exception("the Meshnet setting of the NordVPN app could not be changed");
        }

        // ---- the app's option "start minimized" (settings.db): see AppStart, which decides when it is changed
        static readonly string AppSettingsDb = Path.Combine(Paths.NordData, "settings.db");
        const string AppSettings = "the settings";
        // null: no such option (no settings yet, or a version of the app without it)
        public static string StartMinimizedValue()
        {
            if (!File.Exists(AppSettingsDb)) return null;
            return Sql(AppSettingsDb, AppSettings, false, "SELECT Value FROM Settings WHERE Key='App:StartMinimized'", null);
        }
        // only from the value that was read: a change by the app itself in between is not overwritten
        public static void SetStartMinimized(string from, string to)
        {
            bool known;
            if (!bool.TryParse(from, out known)) throw new ArgumentException("not a value of \"start minimized\"");
            Sql(AppSettingsDb, AppSettings, true, "UPDATE Settings SET Value=? WHERE Key='App:StartMinimized' AND Value='" + from + "'", to);
            if (StartMinimizedValue() != to) throw new Exception("the setting \"start minimized\" of the NordVPN app could not be changed");
        }

        // ---- Meshnet devices: the last "Meshnet map" the app wrote to its log
        // Up to 3 x 4 MB are searched; the result is kept while the files have not grown.
        static string mapKey;
        static bool mapFound;
        static List<Peer> mapPeers = new List<Peer>();
        static string mapSelf = "";
        static DateTime mapWhen;
        static readonly object mapGate = new object();
        public static bool ReadMeshMap(out List<Peer> peers, out string self, out DateTime when)
        {
            FileInfo[] logs = AppLogs();
            StringBuilder key = new StringBuilder();
            for (int n = 0; n < logs.Length && n < 3; n++)
            {
                long len = 0;
                try { using (FileStream fs = new FileStream(logs[n].FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) len = fs.Length; } catch { }
                key.Append(logs[n].Name).Append(':').Append(len).Append(':').Append(logs[n].LastWriteTimeUtc.Ticks).Append(' ');
            }
            lock (mapGate)
            {
                if (key.ToString() != mapKey)
                {
                    mapFound = SearchMeshMap(logs, out mapPeers, out mapSelf, out mapWhen);
                    mapKey = key.ToString();
                }
                peers = new List<Peer>();
                foreach (Peer p in mapPeers) { Peer c = new Peer(); c.Name = p.Name; c.Ip = p.Ip; c.Os = p.Os; peers.Add(c); }     // callers change names
                self = mapSelf; when = mapWhen;
                return mapFound;
            }
        }
        static bool SearchMeshMap(FileInfo[] logs, out List<Peer> peers, out string self, out DateTime when)
        {
            peers = new List<Peer>(); self = ""; when = DateTime.MinValue;
            for (int n = 0; n < logs.Length && n < 3; n++)
            {
                string tail = ReadTail(logs[n].FullName, 4 * 1024 * 1024);
                int at = tail.LastIndexOf("Meshnet map: {", StringComparison.Ordinal);
                if (at < 0) continue;
                int start = at + "Meshnet map: ".Length, end = tail.IndexOf('\n', start);
                if (end < 0) continue;                                           // line not complete yet
                Dictionary<string, object> map = Json.Obj(Json.Parse(tail.Substring(start, end - start).Trim()));
                if (map == null) continue;
                self = FirstIp(map);
                object list;
                if (map.TryGetValue("peers", out list) && list is List<object>)
                    foreach (object o in (List<object>)list)
                    {
                        Dictionary<string, object> d = Json.Obj(o);
                        if (d == null) continue;
                        Peer p = new Peer(); p.Ip = FirstIp(d); p.Os = Json.Str(d, "os");      // the name in the log is shortened: see DeviceName
                        if (!Settings.SafePart(p.Ip) || !Settings.SafePart(p.Os)) { Log.Write("a Meshnet device with an unusable entry in NordVPN's log was left out"); continue; }
                        peers.Add(p);
                    }
                // the log only has the time of day: the day comes from the file's name
                if (!LineTime(tail, at, FileDay(logs[n]), out when)) when = logs[n].LastWriteTime;
                return true;
            }
            return false;
        }
        static string FirstIp(Dictionary<string, object> d)
        {
            object v; List<object> l;
            if (!d.TryGetValue("ip_addresses", out v) || (l = v as List<object>) == null) return "";
            foreach (object o in l) { string s = o as string; if (!string.IsNullOrEmpty(s)) return s; }
            return "";
        }

        // ---- names of Meshnet devices: NordVPN shortens them in its log, but Windows can look an address up while Meshnet is on
        [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, ExactSpelling = true)]
        static extern int DnsQuery(string name, short type, int options, IntPtr extra, out IntPtr results, IntPtr reserved);
        [DllImport("dnsapi.dll")] static extern void DnsRecordListFree(IntPtr list, int freeType);

        // the nickname if the device has one, otherwise its Meshnet name without ".nord"; "" if Windows knows no name
        public static string DeviceName(string ip)
        {
            string[] o = ip.Split('.');
            if (o.Length != 4) return "";
            IntPtr list; string nord = "", other = "";
            if (DnsQuery(o[3] + "." + o[2] + "." + o[1] + "." + o[0] + ".in-addr.arpa", 12, 0, IntPtr.Zero, out list, IntPtr.Zero) != 0 || list == IntPtr.Zero) return "";
            try
            {
                for (IntPtr rec = list; rec != IntPtr.Zero; rec = Marshal.ReadIntPtr(rec, 0))
                {
                    if (Marshal.ReadInt16(rec, IntPtr.Size * 2) != 12) continue;                       // PTR records only
                    string n = Marshal.PtrToStringUni(Marshal.ReadIntPtr(rec, IntPtr.Size * 2 + 16)) ?? "";
                    if (n.EndsWith(".nord", StringComparison.OrdinalIgnoreCase)) { if (nord.Length == 0) nord = n.Substring(0, n.Length - 5); }
                    else if (other.Length == 0) other = n;
                }
            }
            finally { DnsRecordListFree(list, 1); }
            string best = other.Length > 0 ? other : nord;
            return Settings.SafePart(best) ? best : "";
        }

        // ---- where the connection ends, as NordVPN sees it
        public static Insights GetInsights()
        {
            {
                Dictionary<string, object> d = Json.Obj(Json.Parse(SafeHttp.Text("https://api.nordvpn.com/v1/helpers/ips/insights", SafeHttp.AllowedHosts("api.nordvpn.com"), 256 * 1024, 8000)));
                Insights i = new Insights();
                i.Ip = Json.Str(d, "ip"); i.Country = Json.Str(d, "country"); i.City = Json.Str(d, "city"); i.Protected = Json.Str(d, "protected") == "true";
                return i;
            }
        }
    }
}
