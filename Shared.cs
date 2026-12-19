// Shared by SouthTray.exe (the tray, normal rights) and SouthTray-admin.exe (the helper that runs with administrator rights):
// version and metadata, where the tasks and their files live, and small Windows API helpers that replace sc.exe,
// schtasks.exe and the like. Nothing here needs Windows Forms.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

[assembly: AssemblyCompany("SouthTray project")]
[assembly: AssemblyProduct("SouthTray")]
[assembly: AssemblyCopyright("Copyright (c) 2026 SouthTray project. Not affiliated with Nord Security.")]
[assembly: AssemblyVersion(SouthTray.AppInfo.FileVersion)]
[assembly: AssemblyFileVersion(SouthTray.AppInfo.FileVersion)]
// Without this attribute .NET 4.8 runs the program with .NET 4.0 compatibility settings (old TLS defaults among them)
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]

namespace SouthTray
{
    // major.minor, shown in the window title and the log. History: 1.0 first version; 1.1 NordVPN's logo hidden;
    // 1.2 portable copy with its own reset task; 1.3 OpenVPN as second client; 1.4 bypass options change while connected;
    // 1.5 own networks that bypass the OpenVPN tunnel; 1.6 fixes: one lock for
    // controlling the NordVPN app, log lines dated by their file, SouthTray-admin.exe for everything that needs
    // administrator rights, no more sc/schtasks/net/whoami, version and icon metadata; 1.7 NordVPN's extras switchable
    // (Threat Protection, Dark Web Monitor, its updater, analytics), NordVPN updates checked and installed by SouthTray,
    // an analysis window for the load of NordVPN's processes; 1.8 fixes: extras left
    // alone until the user unticks one, the reset task set up on its own, task identity read from the task definition,
    // NordVPN's settings changed only at known keys and as one transaction, requests with an id and a result, the
    // OpenVPN management connection checked against its process, signed release catalog; the networks that bypass
    // the OpenVPN tunnel from bypass-networks.txt (added and removed in the window) instead of fixed tick boxes;
    // 1.9 default entries for a new list from bypass-networks-default.txt in the release; NordVPN's updater
    // and analytics kept off by default, the installers set up the extras task with the reset task.
    // 1.10 OpenVPN: only the listed networks through the tunnel, as the second way to route; openvpn processes are
    // recognised again (1.8 and 1.9 left them behind, see OpenVpn.OpenForQuery), and leftover ones can be ended.
    // Notifications show the connection while the window is closed; the window leaves the front with the focus.
    // 1.11 renamed: the program was called NordTray up to 1.10 (see OldNames).
    // 1.12 OpenVPN, everything except the ticked networks: private networks always outside the tunnel, all names by
    //      NordVPN's DNS (an NRPT rule for every name, the network's own domain excepted); changes while connected restart
    //      openvpn instead of SIGHUP.
    // Keep SouthTray.manifest and SouthTray-admin.manifest in step (Build-SouthTrayPortable.ps1 checks it).
    static class AppInfo
    {
        public const string Version = "1.12";
        public const string FileVersion = Version + ".0.0";
        // What the helper (SouthTray-admin.exe) can do, as a number in its product version ("helper-level 4"), so that the
        // tray can tell without starting it. 1 extras with analytics, 2 NordVPN's protocol, 3 the tunnel check for
        // NordVPN's OpenVPN adapter, 4 request ids with a result, "--setup-extras", NordVPN's settings at known keys only,
        // switches given back, one service change at a time. Helpers before 1.8 carry no level (see ResetSetup.HelperLevel).
        public const int HelperLevel = 4;
        public const string HelperLevelText = "helper-level 4";
    }

    // The program's names up to 1.10, when it was called NordTray. An installation from then is taken over: its settings, log and
    // autostart entry at the first start (TakeOver in SouthTray.cs), its tasks, helper and record of changes by the next
    // "--setup-reset" (AdminSetup); until then its helper and tasks keep working.
    static class OldNames
    {
        public const string App = "NordTray", ExtrasTask = "NordTray extras", Config = "nordtray.ovpn";
        public static readonly string AdminExe = Path.Combine(ResetPaths.Dir, "NordTray-admin.exe");
        public static readonly string SetupLog = Path.Combine(ResetPaths.Dir, "logs\\setup-nordtray.log");
        public static readonly string StateFile = Path.Combine(ResetPaths.Dir, "nordtray-extras.txt");
        // Part of the encryption of the stored OpenVPN credentials: with another text the saved ones could not be read any more
        public const string CredentialKey = "NordTray OpenVPN";
        // The locks keep their old names on purpose: an old copy and this one then never run, or work on NordVPN, at the same time
        public const string InstanceLock = "Local\\NordTray-single-instance", ShowEvent = "Local\\NordTray-show-window",
                            SettingsLock = "Local\\NordTray-settings", AppLock = "Local\\NordTray-app-control", ServiceLock = "Global\\NordTray-service-changes";
    }

    // The tasks and the helper they run. The folder only administrators can change, because the tasks run the helper
    // with administrator rights. Its name is older than SouthTray; other tools may keep files there (RunHidden.exe).
    static class ResetPaths
    {
        public static readonly string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsOptimization");
        public const string AdminName = "SouthTray-admin.exe";
        public static readonly string AdminExe = Path.Combine(Dir, AdminName);
        // the helper that is installed: this version's, or the one from before the new name
        public static string InstalledHelper { get { return !File.Exists(AdminExe) && File.Exists(OldNames.AdminExe) ? OldNames.AdminExe : AdminExe; } }
        // up to version 1.5: the portable copy put a full copy of NordTray.exe here, Install-NordTray.ps1 a PowerShell script
        public static readonly string LegacyExe = Path.Combine(Dir, "NordTray-reset.exe");
        public static readonly string LegacyScript = Path.Combine(Dir, "Reset-NordVpnService.ps1");
        public static readonly string ResetLog = Path.Combine(Dir, "logs\\reset-nordvpn.log");
        public static readonly string SetupLog = Path.Combine(Dir, "logs\\setup-southtray.log");
        public static readonly string Updates = Path.Combine(Dir, "updates");          // NordVPN installers, while they are checked and run
        public static readonly string SettingsBackup = Path.Combine(Dir, "nordvpn-settings-before");      // NordVPN's settings files before SouthTray's last change
        public const string TaskFolder = "\\WindowsOptimization", TaskName = "Reset NordVPN connection";
        public const string TaskPath = TaskFolder + "\\" + TaskName;
        public const string ExtrasTaskName = "SouthTray extras";                         // since 1.7: SouthTray-admin.exe --extras $(Arg0)
        public const string ExtrasTaskPath = TaskFolder + "\\" + ExtrasTaskName;
        public static string SystemTool(string exe) { return Path.Combine(Environment.SystemDirectory, exe); }     // never by bare name
        public static bool SamePath(string a, string b)
        {
            try { return string.Equals(Path.GetFullPath(a.Trim().Trim('"')).TrimEnd('\\'), Path.GetFullPath(b.Trim().Trim('"')).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }
    }

    // What the reset task runs. Inaccessible: Task Scheduler could not be asked, or the task not read - never taken for "missing".
    enum ResetKind { None, Admin, LegacyCopy, LegacyScript, Foreign, Inaccessible }
    enum TaskLookup { Missing, Inaccessible, Found }

    // A task's definition as Task Scheduler gives it, parsed (not searched as text)
    sealed class TaskInfo
    {
        public TaskLookup Lookup = TaskLookup.Missing;
        public string Problem = "";
        public bool Parsed;
        public int Actions, Execs;
        public string Command = "", Arguments = "", UserId = "", RunLevel = "", LogonType = "";
        // runs exactly one program, that program, with arguments that start with this switch
        public bool Runs(string exe, string switchName)
        {
            return Parsed && Actions == 1 && Execs == 1 && ResetPaths.SamePath(Command, exe) &&
                   (Arguments == switchName || Arguments.StartsWith(switchName + " ", StringComparison.Ordinal));
        }
        // set up for this account (an account id, or a name that resolves to it)
        public bool For(string sid)
        {
            if (UserId.Length == 0 || string.IsNullOrEmpty(sid)) return false;
            if (UserId.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)) return string.Equals(UserId, sid, StringComparison.OrdinalIgnoreCase);
            try { return string.Equals(new System.Security.Principal.NTAccount(UserId).Translate(typeof(System.Security.Principal.SecurityIdentifier)).Value, sid, StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }
    }

    // Scheduled tasks in "\WindowsOptimization" through Task Scheduler's own COM interface (part of Windows;
    // schtasks.exe uses the same). Late bound, so that no interop assembly is needed.
    static class Tasks
    {
        static object Get(object o, string name) { return o.GetType().InvokeMember(name, BindingFlags.GetProperty, null, o, null); }
        static object Call(object o, string name, params object[] args) { return o.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, o, args); }

        static object Scheduler()
        {
            object s = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
            Call(s, "Connect", null, null, null, null);
            return s;
        }
        static int HResult(Exception ex)
        {
            Exception e = ex is TargetInvocationException && ex.InnerException != null ? ex.InnerException : ex;
            return e.HResult;
        }
        // not there (no folder, no task) - as opposed to: could not be asked or read
        static bool NotFound(int hr) { return hr == unchecked((int)0x80070002) || hr == unchecked((int)0x80070003); }

        static object Find(string name, out TaskLookup lookup, out string problem)
        {
            lookup = TaskLookup.Missing; problem = "";
            object folder;
            try { folder = Call(Scheduler(), "GetFolder", ResetPaths.TaskFolder); }
            catch (Exception ex) { int hr = HResult(ex); if (!NotFound(hr)) { lookup = TaskLookup.Inaccessible; problem = "Task Scheduler: 0x" + hr.ToString("x8"); } return null; }
            try { object t = Call(folder, "GetTask", name); lookup = TaskLookup.Found; return t; }
            catch (Exception ex) { int hr = HResult(ex); if (!NotFound(hr)) { lookup = TaskLookup.Inaccessible; problem = "task not readable: 0x" + hr.ToString("x8"); } return null; }
        }
        public static TaskInfo Info(string name)
        {
            TaskInfo i = new TaskInfo();
            object t = Find(name, out i.Lookup, out i.Problem);
            if (t == null) return i;
            try
            {
                System.Xml.XmlDocument doc = new System.Xml.XmlDocument();
                doc.XmlResolver = null;
                doc.LoadXml(Get(t, "Xml") as string ?? "");
                System.Xml.XmlNamespaceManager ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
                ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
                System.Xml.XmlNode actions = doc.SelectSingleNode("/t:Task/t:Actions", ns);
                if (actions != null) foreach (System.Xml.XmlNode n in actions.ChildNodes) if (n.NodeType == System.Xml.XmlNodeType.Element) i.Actions++;
                System.Xml.XmlNodeList execs = doc.SelectNodes("/t:Task/t:Actions/t:Exec", ns);
                i.Execs = execs.Count;
                if (execs.Count == 1)
                {
                    System.Xml.XmlNode c = execs[0].SelectSingleNode("t:Command", ns), a = execs[0].SelectSingleNode("t:Arguments", ns);
                    i.Command = c == null ? "" : Environment.ExpandEnvironmentVariables(c.InnerText.Trim().Trim('"'));
                    i.Arguments = a == null ? "" : a.InnerText.Trim();
                }
                System.Xml.XmlNode p = doc.SelectSingleNode("/t:Task/t:Principals/t:Principal", ns);
                if (p != null)
                {
                    System.Xml.XmlNode u = p.SelectSingleNode("t:UserId", ns), r = p.SelectSingleNode("t:RunLevel", ns), l = p.SelectSingleNode("t:LogonType", ns);
                    i.UserId = u == null ? "" : u.InnerText.Trim(); i.RunLevel = r == null ? "" : r.InnerText.Trim(); i.LogonType = l == null ? "" : l.InnerText.Trim();
                }
                i.Parsed = true;
            }
            catch (Exception ex) { i.Problem = "task definition not readable: " + ex.Message; }
            return i;
        }
        public static bool Exists(string name) { TaskLookup l; string p; return Find(name, out l, out p) != null; }
        // starts the task (it runs with the rights it was registered with); false when there is no task.
        // argument: replaces $(Arg0) in the task's arguments (null: no parameters)
        public static bool Run(string name, string argument)
        {
            TaskLookup l; string p;
            object t = Find(name, out l, out p);
            if (t == null) return false;
            Call(t, "Run", new object[] { argument });          // null: VT_EMPTY; a string: $(Arg0)
            return true;
        }
        // creates or replaces a task (administrator rights); the XML goes straight to Task Scheduler, no file in between
        public static void Register(string name, string xml)
        {
            object s = Scheduler(), folder;
            try { folder = Call(s, "GetFolder", ResetPaths.TaskFolder); }
            catch { folder = Call(Call(s, "GetFolder", "\\"), "CreateFolder", ResetPaths.TaskFolder.TrimStart('\\'), null); }
            // TASK_CREATE_OR_UPDATE = 6; user and password from the XML; TASK_LOGON_INTERACTIVE_TOKEN = 3
            Call(folder, "RegisterTask", name, xml, 6, null, null, 3, null);
        }
        public static void Delete(string name) { Call(Call(Scheduler(), "GetFolder", ResetPaths.TaskFolder), "DeleteTask", name, 0); }
    }

    // "\WindowsOptimization\Reset NordVPN connection": restarts NordVPN's service when the VPN is stuck.
    // Since 1.8 it runs "SouthTray-admin.exe --reset-service $(Arg0)": the tray gives each request an id.
    static class ResetTask
    {
        public static TaskInfo Info { get { return Tasks.Info(ResetPaths.TaskName); } }
        public static bool Exists { get { return Info.Lookup == TaskLookup.Found; } }
        public static ResetKind KindOf(TaskInfo i)
        {
            if (i.Lookup == TaskLookup.Missing) return ResetKind.None;
            if (i.Lookup == TaskLookup.Inaccessible || !i.Parsed) return ResetKind.Inaccessible;
            if (i.Runs(ResetPaths.AdminExe, "--reset-service") || OldIn(i)) return ResetKind.Admin;
            if (i.Parsed && i.Actions == 1 && i.Execs == 1 && ResetPaths.SamePath(i.Command, ResetPaths.LegacyExe)) return ResetKind.LegacyCopy;
            // Install-NordTray.ps1 up to 1.5: the script, through RunHidden.exe (in the same folder) or PowerShell
            bool host = ResetPaths.SamePath(Path.GetDirectoryName(i.Command) ?? "", ResetPaths.Dir) || ResetPaths.SamePath(i.Command, ResetPaths.SystemTool("WindowsPowerShell\\v1.0\\powershell.exe"));
            if (i.Parsed && i.Actions == 1 && i.Execs == 1 && host && i.Arguments.IndexOf(ResetPaths.LegacyScript, StringComparison.OrdinalIgnoreCase) >= 0) return ResetKind.LegacyScript;
            return ResetKind.Foreign;
        }
        public static bool OldIn(TaskInfo i) { return i.Runs(OldNames.AdminExe, "--reset-service"); }       // set up before the new name
        public static ResetKind Kind { get { return KindOf(Info); } }
        public static bool TakesId(TaskInfo i) { return i.Arguments == "--reset-service $(Arg0)"; }
        // only a task SouthTray set up is started
        public static bool Run(string id)
        {
            TaskInfo i = Info;
            ResetKind k = KindOf(i);
            if (k != ResetKind.Admin && k != ResetKind.LegacyCopy && k != ResetKind.LegacyScript) throw new Exception("the task " + ResetPaths.TaskPath + " is " + (k == ResetKind.None ? "missing" : k == ResetKind.Inaccessible ? "not readable (" + i.Problem + ")" : "not SouthTray's") + " - not started");
            return Tasks.Run(ResetPaths.TaskName, k == ResetKind.Admin && TakesId(i) ? id : null);
        }
        public static void Register(string xml) { Tasks.Register(ResetPaths.TaskName, xml); }
        public static void Delete() { Tasks.Delete(ResetPaths.TaskName); }
    }

    // "\WindowsOptimization\SouthTray extras": runs "SouthTray-admin.exe --extras $(Arg0)"; the tray starts it with what it
    // wants for each extra (NordExtras.Wishes), so that switching either way needs no administrator prompt
    static class ExtrasTask
    {
        // SouthTray's task; while that is missing, the one from before the new name
        static TaskInfo Find(out string name)
        {
            name = ResetPaths.ExtrasTaskName;
            TaskInfo i = Tasks.Info(name);
            if (i.Lookup != TaskLookup.Missing) return i;
            TaskInfo old = Tasks.Info(OldNames.ExtrasTask);
            if (!OldIn(old)) return i;
            name = OldNames.ExtrasTask;
            return old;
        }
        public static TaskInfo Info { get { string n; return Find(out n); } }
        public static bool Exists { get { return Info.Lookup == TaskLookup.Found; } }
        public static bool OldIn(TaskInfo i) { return i.Runs(OldNames.AdminExe, "--extras"); }
        public static bool OldThere { get { return OldIn(Tasks.Info(OldNames.ExtrasTask)); } }
        public static bool OursIn(TaskInfo i) { return i.Runs(ResetPaths.AdminExe, "--extras") || OldIn(i); }
        // where the helper this task runs writes its results
        public static string Log { get { return OldIn(Info) ? OldNames.SetupLog : ResetPaths.SetupLog; } }
        public static bool Ours { get { return OursIn(Info); } }
        public static bool TakesWishesIn(TaskInfo i) { return OursIn(i) && i.Arguments == "--extras $(Arg0)"; }
        public static bool TakesWishes { get { return TakesWishesIn(Info); } }
        // only SouthTray's own task is started
        public static bool Run(string wishes)
        {
            string name;
            TaskInfo i = Find(out name);
            if (i.Lookup != TaskLookup.Found) return false;
            if (!TakesWishesIn(i)) throw new Exception("the task " + ResetPaths.ExtrasTaskPath + " is " + (i.Lookup == TaskLookup.Inaccessible ? "not readable" : OursIn(i) ? "of an older version" : "not SouthTray's") + " - not started");
            return Tasks.Run(name, wishes);
        }
        public static void Register(string xml) { Tasks.Register(ResetPaths.ExtrasTaskName, xml); }
        public static void Delete() { if (Tasks.Info(ResetPaths.ExtrasTaskName).Lookup == TaskLookup.Found) Tasks.Delete(ResetPaths.ExtrasTaskName); DeleteOld(); }
        public static void DeleteOld() { if (OldThere) Tasks.Delete(OldNames.ExtrasTask); }
    }

    // Requests to the helper carry an id (8 hex digits); the helper ends its log line for that request with
    // "(id <id>, <outcome>)": ok, deferred (left for later, e.g. the VPN is connected), partial, failed.
    static class RequestId
    {
        public static string New() { return Guid.NewGuid().ToString("N").Substring(0, 8); }
        public static bool Valid(string id) { return id != null && Regex.IsMatch(id, "^[0-9a-f]{8}$"); }
    }

    // ------------------------------------------------------------------ signatures (Authenticode, checked by Windows)
    static class Authenticode
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WinTrustFileInfo { public int Size; public string Path; public IntPtr File; public IntPtr KnownSubject; }
        [StructLayout(LayoutKind.Sequential)]
        struct WinTrustData
        {
            public int Size; public IntPtr PolicyCallbackData, SipClientData; public int UiChoice, RevocationChecks, UnionChoice;
            public IntPtr FileInfo; public int StateAction; public IntPtr StateData, UrlReference; public int ProvFlags, UiContext; public IntPtr SignatureSettings;
        }
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] static extern int WinVerifyTrust(IntPtr window, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref WinTrustData data);
        public const int Valid = 0, UntrustedRoot = unchecked((int)0x800B0109);

        // WinVerifyTrust's answer (WINTRUST_ACTION_GENERIC_VERIFY_V2, no UI): 0 valid and trusted here; 0x800B0109 the
        // signature is intact but its root certificate is not trusted on this PC; anything else: unsigned, changed or invalid
        public static int Verify(string file)
        {
            WinTrustFileInfo fi = new WinTrustFileInfo(); fi.Size = Marshal.SizeOf(typeof(WinTrustFileInfo)); fi.Path = file;
            IntPtr pfi = Marshal.AllocHGlobal(fi.Size);
            try
            {
                Marshal.StructureToPtr(fi, pfi, false);
                WinTrustData d = new WinTrustData();
                d.Size = Marshal.SizeOf(typeof(WinTrustData)); d.UiChoice = 2; d.RevocationChecks = 0; d.UnionChoice = 1; d.FileInfo = pfi;
                return WinVerifyTrust(IntPtr.Zero, new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"), ref d);
            }
            finally { Marshal.DestroyStructure(pfi, typeof(WinTrustFileInfo)); Marshal.FreeHGlobal(pfi); }
        }
        public static X509Certificate2 Signer(string file)
        {
            try { return new X509Certificate2(X509Certificate.CreateFromSignedFile(file)); } catch { return null; }
        }
        // The helper next to the tray, before it is run with administrator rights: signed by the very certificate this
        // exe is signed with, intact (the root may be untrusted on this PC: SouthTray's certificate is self-signed), and of
        // the same version. An unsigned tray (a developer build) accepts only an unsigned helper of the same version.
        public static bool SamePublisher(string self, string other, out string why)
        {
            why = "";
            try
            {
                string v1 = FileVersionInfo.GetVersionInfo(self).FileVersion ?? "", v2 = FileVersionInfo.GetVersionInfo(other).FileVersion ?? "";
                if (v1 != v2) { why = Path.GetFileName(other) + " is version " + v2 + ", not " + v1; return false; }
                X509Certificate2 mine = Signer(self), its = Signer(other);
                if (mine == null) { if (its == null) return true; why = "this SouthTray is not signed, but " + Path.GetFileName(other) + " is"; return false; }
                if (its == null) { why = Path.GetFileName(other) + " is not signed"; return false; }
                if (!string.Equals(mine.Thumbprint, its.Thumbprint, StringComparison.OrdinalIgnoreCase)) { why = Path.GetFileName(other) + " is signed by another certificate (" + its.Subject + ")"; return false; }
                int code = Verify(other);
                if (code != Valid && code != UntrustedRoot) { why = "the signature of " + Path.GetFileName(other) + " is not intact (0x" + code.ToString("x8") + ")"; return false; }
                return true;
            }
            catch (Exception ex) { why = ex.Message; return false; }
        }
    }

    // ------------------------------------------------------------------ downloads with limits
    // Every address, the redirects included, must be https and pass the check; at most 5 redirects; the body may not be
    // larger than the limit.
    static class SafeHttp
    {
        static HttpWebResponse Open(Uri start, Func<Uri, bool> allowed, int timeoutMs)
        {
            Uri u = start;
            for (int hop = 0; ; hop++)
            {
                if (u.Scheme != Uri.UriSchemeHttps || !allowed(u)) throw new Exception("address not allowed: " + u.GetLeftPart(UriPartial.Path));
                HttpWebRequest r = (HttpWebRequest)WebRequest.Create(u);
                r.AllowAutoRedirect = false; r.Timeout = timeoutMs; r.ReadWriteTimeout = timeoutMs; r.UserAgent = "SouthTray"; r.KeepAlive = false;
                HttpWebResponse resp;
                try { resp = (HttpWebResponse)r.GetResponse(); }
                catch (WebException ex)
                {
                    resp = ex.Response as HttpWebResponse;
                    if (resp == null) throw;
                    int c = (int)resp.StatusCode;
                    if (c < 300 || c >= 400) { resp.Close(); throw; }
                }
                int code = (int)resp.StatusCode;
                if (code >= 300 && code < 400)
                {
                    string loc = resp.Headers["Location"]; resp.Close();
                    if (hop >= 5 || string.IsNullOrEmpty(loc)) throw new Exception("too many redirects, or one without a target: " + u.GetLeftPart(UriPartial.Path));
                    u = new Uri(u, loc);
                    continue;
                }
                if (resp.ContentLength > 0 && resp.ContentLength > long.MaxValue / 2) { resp.Close(); throw new Exception("bad length"); }
                return resp;
            }
        }
        static void Copy(Stream src, Stream dst, long max)
        {
            byte[] b = new byte[81920]; long total = 0; int n;
            while ((n = src.Read(b, 0, b.Length)) > 0)
            {
                total += n;
                if (total > max) throw new Exception("the download is larger than " + (max / 1024) + " KB");
                dst.Write(b, 0, n);
            }
        }
        public static string Text(string url, Func<Uri, bool> allowed, long maxBytes, int timeoutMs)
        {
            using (HttpWebResponse resp = Open(new Uri(url), allowed, timeoutMs))
            {
                if (resp.ContentLength > maxBytes) throw new Exception("the answer is larger than " + (maxBytes / 1024) + " KB");
                using (Stream s = resp.GetResponseStream())
                using (MemoryStream ms = new MemoryStream())
                {
                    Copy(s, ms, maxBytes);
                    return new UTF8Encoding(false).GetString(ms.ToArray());
                }
            }
        }
        // into a file that must not exist yet (FileMode.CreateNew)
        public static void Download(string url, Func<Uri, bool> allowed, long maxBytes, string file, int timeoutMs)
        {
            using (HttpWebResponse resp = Open(new Uri(url), allowed, timeoutMs))
            {
                if (resp.ContentLength > maxBytes) throw new Exception("the download is larger than " + (maxBytes / 1048576) + " MB");
                using (Stream s = resp.GetResponseStream())
                using (FileStream f = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None)) Copy(s, f, maxBytes);
            }
        }
        public static Func<Uri, bool> HostEndsWith(params string[] suffixes)
        {
            return delegate(Uri u)
            {
                foreach (string s in suffixes) if (u.Host.Equals(s.TrimStart('.'), StringComparison.OrdinalIgnoreCase) || u.Host.EndsWith(s, StringComparison.OrdinalIgnoreCase)) return true;
                return false;
            };
        }
    }

    // ------------------------------------------------------------------ JSON, located: values with their place in the text
    // Checks a whole document strictly (RFC 8259: no trailing text, known escapes only, at most 64 levels) and records where
    // each member value of an object is: "SettingsDto/ConnectionQuery/Protocol" -> kind, position, length, text. Used to
    // change single values of NordVPN's settings while every other byte of the file stays as it was.
    sealed class JsonSpan { public string Path = "", Text = ""; public char Kind; public int Start, Length; }
    sealed class JsonScan
    {
        readonly string s; int i;
        readonly List<JsonSpan> spans = new List<JsonSpan>();
        JsonScan(string text) { s = text; }
        public static List<JsonSpan> Scan(string text)
        {
            JsonScan j = new JsonScan(text);
            j.Ws(); j.Value("", 0); j.Ws();
            if (j.i != text.Length) throw new FormatException("JSON: text after the end at " + j.i);
            return j.spans;
        }
        void Ws() { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++; }
        void Expect(char c) { if (i >= s.Length || s[i] != c) throw new FormatException("JSON: expected " + c + " at " + i); i++; }
        char Value(string path, int depth)
        {
            if (depth > 64) throw new FormatException("JSON: nested deeper than 64 levels");
            if (i >= s.Length) throw new FormatException("JSON: unexpected end");
            char c = s[i];
            if (c == '{')
            {
                i++; Ws();
                if (i < s.Length && s[i] == '}') { i++; return 'o'; }
                while (true)
                {
                    Ws(); string k = Str(); Ws(); Expect(':'); Ws();
                    int start = i; string member = path.Length == 0 ? k : path + "/" + k;
                    char kind = Value(member, depth + 1);
                    JsonSpan sp = new JsonSpan(); sp.Path = member; sp.Kind = kind; sp.Start = start; sp.Length = i - start;
                    sp.Text = kind == 's' ? StrAt(start) : s.Substring(start, Math.Min(i - start, 64));
                    spans.Add(sp);
                    Ws();
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect('}'); return 'o';
                }
            }
            if (c == '[')
            {
                i++; Ws();
                if (i < s.Length && s[i] == ']') { i++; return 'a'; }
                while (true)
                {
                    Ws(); Value(path + "[]", depth + 1); Ws();
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect(']'); return 'a';
                }
            }
            if (c == '"') { Str(); return 's'; }
            if (string.CompareOrdinal(s, i, "true", 0, 4) == 0) { i += 4; return 'b'; }
            if (string.CompareOrdinal(s, i, "false", 0, 5) == 0) { i += 5; return 'b'; }
            if (string.CompareOrdinal(s, i, "null", 0, 4) == 0) { i += 4; return 'z'; }
            Match m = Regex.Match(s.Substring(i, Math.Min(64, s.Length - i)), "^-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?");
            if (!m.Success || m.Length == 0) throw new FormatException("JSON: unexpected character at " + i);
            i += m.Length; return 'n';
        }
        string StrAt(int at) { int keep = i; i = at; string r = Str(); i = keep; return r; }
        string Str()
        {
            Expect('"'); StringBuilder sb = new StringBuilder();
            while (true)
            {
                if (i >= s.Length) throw new FormatException("JSON: unterminated string");
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c < 0x20) throw new FormatException("JSON: control character in a string at " + (i - 1));
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) throw new FormatException("JSON: unterminated string");
                char e = s[i++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        int code;
                        if (i + 4 > s.Length || !int.TryParse(s.Substring(i, 4), System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out code)) throw new FormatException("JSON: bad \\u escape at " + i);
                        sb.Append((char)code); i += 4; break;
                    default: throw new FormatException("JSON: unknown escape \\" + e + " at " + (i - 1));
                }
            }
        }
    }

    // NordVPN's extras: what the app adds besides the VPN and Meshnet. Each one can be kept off by SouthTray.
    [Flags] enum Extra { None = 0, ThreatProtection = 1, DarkWebMonitor = 2, Updater = 4, Analytics = 8, All = 15 }

    //   Threat Protection (web protection with all its categories, file and download protection, the scanners, email
    //   protection, ad and tracker blocking; also CyberSec, the older Threat Protection Lite): the Windows service
    //   nordsec-threatprotection-service with its child process, and switches in NordVPN's settings
    //   Dark Web Monitor (also "Pro"): switches in NordVPN's settings; no process of its own (Nord's servers watch, the
    //   app shows the alerts)
    //   NordVPN's updater: the service NordUpdaterService; while it is off, SouthTray looks for updates itself (NordFeed)
    //   Analytics (telemetry): the data consent that the app and the service read at their start from
    //   HKLM\SOFTWARE\NordSec\InstalledProducts\NordVPN\DataConsentV2, value Consent (DWORD). NordVPN's own values:
    //   Undefined=0, EssentialOnly=1, All=2, Analytics=3, Advertising=4. Kept off = EssentialOnly, what the most restrictive
    //   choice in the app stores: its telemetry library (libmoose) then sends only the events NordVPN marks as essential.
    // The switches are in C:\ProgramData\NordVPN\settings\<8 hex digits>.json (and a .bak copy), which nordvpn-service
    // writes and keeps in memory: changed only while that service is stopped (SouthTray-admin.exe --extras).
    // Layout (NordVPN 8.16/8.17): one object "SettingsDto" holds every switch as a true/false member and the protocol as
    // "ConnectionProtocol", "VpnProtocol" and "ConnectionQuery"/"Protocol". SouthTray reads and changes exactly those
    // members, and only in a file of that layout from a NordVPN 8.x ("LastRunAppVersion"); another layout counts as
    // "cannot read / apply" and nothing is changed. Undocumented: a NordVPN update can rename or move them.
    static class NordExtras
    {
        public const string TpService = "nordsec-threatprotection-service", Updater = "NordUpdaterService";
        public static readonly string[] TpProcesses = { "nordsec-threatprotection-service", "nordsec-threatprotection-service-app" };
        public const string UpdaterProcess = "NordUpdateService";
        public static readonly string SettingsDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NordVPN\\settings");
        const string Root = "SettingsDto/";
        // the switches of each extra: true/false members of SettingsDto with these names. Not VPN, Meshnet, Kill Switch,
        // split tunnelling or protocols; not the "...EnabledOnFirstTimeUse" markers or pop-up flags.
        static readonly Regex ThreatKey = new Regex("^(ThreatProtection\\w*Enabled|FileProtectionEnabled|FilesDeepScanEnabled|WebProtection\\w*Enabled|EmailProtection\\w*CategoryEnabled|CyberSec)$");
        static readonly Regex DarkWebKey = new Regex("^\\w*DarkWebMonitor\\w*Enabled$");
        static bool IsSwitch(string key, Extra which)
        {
            return ((which & Extra.ThreatProtection) != 0 && ThreatKey.IsMatch(key)) || ((which & Extra.DarkWebMonitor) != 0 && DarkWebKey.IsMatch(key));
        }

        // what the tray asks the task for: "tp=0,dwm=0,upd=1,ana=0,vp=a,id=0123abcd" (0: keep it off, 1: it may run; vp: the
        // protocol of the NordVPN app, see Protocols; id: the request, see RequestId)
        // protocol: null leaves NordVPN's protocol alone and sends no "vp=" - which helpers from before the protocol
        // choice do not understand, so SouthTray sends it only when the protocol is to change. id: only to a helper of
        // level 4 (null: none).
        public static string Wishes(Extra off, string protocol, string id)
        {
            return "tp=" + ((off & Extra.ThreatProtection) != 0 ? "0" : "1") + ",dwm=" + ((off & Extra.DarkWebMonitor) != 0 ? "0" : "1") +
                   ",upd=" + ((off & Extra.Updater) != 0 ? "0" : "1") + ",ana=" + ((off & Extra.Analytics) != 0 ? "0" : "1") + (protocol != null ? ",vp=" + ProtocolCode(protocol) : "") +
                   (RequestId.Valid(id) ? ",id=" + id : "");
        }
        public static bool ParseWishes(string text, out Extra off, out Extra on, out string protocol, out string id)
        {
            off = Extra.None; on = Extra.None; protocol = null; id = null;          // no "vp=": leave the protocol alone
            if (text == null || !Regex.IsMatch(text, "^(tp|dwm|upd|ana)=[01](,(tp|dwm|upd|ana)=[01]){0,3}(,vp=(a|nl|ou|ot))?(,id=[0-9a-f]{8})?$")) return false;
            foreach (string part in text.Split(','))
            {
                if (part.StartsWith("vp=")) { protocol = ProtocolFromCode(part.Substring(3)); continue; }
                if (part.StartsWith("id=")) { id = part.Substring(3); continue; }
                Extra e = part.StartsWith("tp") ? Extra.ThreatProtection : part.StartsWith("dwm") ? Extra.DarkWebMonitor : part.StartsWith("upd") ? Extra.Updater : Extra.Analytics;
                if (part.EndsWith("0")) off |= e; else on |= e;
            }
            return true;
        }
        public static string Names(Extra e)
        {
            List<string> r = new List<string>();
            if ((e & Extra.ThreatProtection) != 0) r.Add("Threat Protection");
            if ((e & Extra.DarkWebMonitor) != 0) r.Add("Dark Web Monitor");
            if ((e & Extra.Updater) != 0) r.Add("NordVPN's updater");
            if ((e & Extra.Analytics) != 0) r.Add("Analytics");
            return string.Join(", ", r.ToArray());
        }

        public static string[] SettingsFiles(bool withBackups)
        {
            List<string> r = new List<string>();
            try
            {
                foreach (string f in Directory.GetFiles(SettingsDir))
                    if (Regex.IsMatch(Path.GetFileName(f), "^[0-9A-Fa-f]{8}\\.json" + (withBackups ? "(\\.bak)?" : "") + "$")) r.Add(f);
            }
            catch { }
            r.Sort(StringComparer.OrdinalIgnoreCase);
            return r.ToArray();
        }

        // one settings file, read and checked: its bytes, the text without byte order mark, and where each value is
        sealed class SettingsFile
        {
            public string Path = "", Text = "", Problem = "";
            public byte[] Raw = new byte[0];
            public int Bom;
            public Dictionary<string, JsonSpan> Values = new Dictionary<string, JsonSpan>(StringComparer.Ordinal);
            public bool Ok { get { return Problem.Length == 0; } }
            public JsonSpan Get(string path) { JsonSpan s; return Values.TryGetValue(path, out s) ? s : null; }
        }
        static SettingsFile Load(string file)
        {
            SettingsFile f = new SettingsFile(); f.Path = file;
            try
            {
                f.Raw = File.ReadAllBytes(file);
                f.Bom = f.Raw.Length >= 3 && f.Raw[0] == 0xEF && f.Raw[1] == 0xBB && f.Raw[2] == 0xBF ? 3 : 0;
                f.Text = new UTF8Encoding(false, true).GetString(f.Raw, f.Bom, f.Raw.Length - f.Bom);
                foreach (JsonSpan s in JsonScan.Scan(f.Text)) if (!f.Values.ContainsKey(s.Path)) f.Values[s.Path] = s;
                JsonSpan root = f.Get("SettingsDto"), version = f.Get(Root + "LastRunAppVersion");
                if (root == null || root.Kind != 'o') f.Problem = "no \"SettingsDto\" object (a layout SouthTray does not know)";
                else if (version != null && version.Kind == 's' && version.Text.Length > 0 && !version.Text.StartsWith("8.")) f.Problem = "written by NordVPN " + version.Text + " (SouthTray knows the layout of 8.x)";
            }
            catch (Exception ex) { f.Problem = "not readable: " + ex.Message; }
            return f;
        }

        // the switches of these extras that are on (readable without administrator rights). problem: "" when every
        // settings file could be read and has the known layout; otherwise why not - then the list says nothing.
        public static List<string> SwitchesOn(Extra which, out string problem)
        {
            List<string> r = new List<string>(); problem = "";
            string[] files = SettingsFiles(false);
            if (files.Length == 0) { problem = "no settings file in " + SettingsDir; return r; }
            if ((which & (Extra.ThreatProtection | Extra.DarkWebMonitor)) == 0) return r;
            foreach (string file in files)
            {
                SettingsFile f = Load(file);
                if (!f.Ok) { problem = System.IO.Path.GetFileName(file) + ": " + f.Problem; continue; }
                foreach (JsonSpan s in f.Values.Values)
                {
                    if (!s.Path.StartsWith(Root) || s.Path.IndexOf('/', Root.Length) >= 0 || s.Kind != 'b' || s.Text != "true") continue;
                    string key = s.Path.Substring(Root.Length);
                    if (IsSwitch(key, which) && !r.Contains(key)) r.Add(key);
                }
            }
            r.Sort(StringComparer.Ordinal);
            return r;
        }
        public static List<string> SwitchesOn(Extra which) { string p; return SwitchesOn(which, out p); }
        // which extras these switches belong to
        public static Extra Of(IEnumerable<string> switches)
        {
            Extra e = Extra.None;
            foreach (string s in switches) e |= DarkWebKey.IsMatch(s) ? Extra.DarkWebMonitor : ThreatKey.IsMatch(s) ? Extra.ThreatProtection : Extra.None;
            return e;
        }

        // ---- the protocol of the NordVPN app: "auto" (NordVPN's choice; SouthTray leaves the setting alone), "nordlynx",
        // "openvpn_udp", "openvpn_tcp". NordVPN keeps it in the same settings file (NordVpn.Core's enums, written in
        // camelCase): "ConnectionProtocol" (Auto, Nordlynx_Udp, Openvpn_Udp_XorUdp, Openvpn_Tcp_XorTcp), and the protocol of
        // the connection itself, "VpnProtocol" and "Protocol" of "ConnectionQuery" (NordLynxUdp, Udp, Tcp).
        public static readonly string[] Protocols = { "auto", "nordlynx", "openvpn_udp", "openvpn_tcp" };
        public static string ProtocolName(string p)
        {
            return p == "nordlynx" ? "NordLynx" : p == "openvpn_udp" ? "OpenVPN UDP" : p == "openvpn_tcp" ? "OpenVPN TCP" : "Automatic (NordVPN's choice)";
        }
        static string ProtocolCode(string p) { return p == "nordlynx" ? "nl" : p == "openvpn_udp" ? "ou" : p == "openvpn_tcp" ? "ot" : "a"; }
        static string ProtocolFromCode(string c) { return c == "nl" ? "nordlynx" : c == "ou" ? "openvpn_udp" : c == "ot" ? "openvpn_tcp" : "auto"; }
        static string ConnectionValue(string p) { return p == "nordlynx" ? "nordlynx_Udp" : p == "openvpn_udp" ? "openvpn_Udp_XorUdp" : p == "openvpn_tcp" ? "openvpn_Tcp_XorTcp" : "auto"; }
        static string VpnValue(string p) { return p == "nordlynx" ? "nordLynxUdp" : p == "openvpn_udp" ? "udp" : p == "openvpn_tcp" ? "tcp" : null; }
        public const string ProtocolKey = "protocol";       // in the state file: SouthTray changed the protocol (to give "auto" back)
        public const string ProtocolBeforeKey = "protocolbefore";     // ... and what it was before (index into Protocols)
        // the current setting as one of Protocols (-1: something SouthTray does not know)
        public static int ProtocolIndexNow()
        {
            string now = ConnectionProtocol;
            for (int i = 0; i < Protocols.Length; i++) if (string.Equals(now, ConnectionValue(Protocols[i]), StringComparison.OrdinalIgnoreCase)) return i;
            return -1;
        }

        static string FirstValue(string path)
        {
            foreach (string file in SettingsFiles(false))
            {
                SettingsFile f = Load(file);
                JsonSpan s = f.Ok ? f.Get(path) : null;
                if (s != null && s.Kind == 's') return s.Text;
            }
            return "";
        }
        // NordVPN's setting as it is ("" when not found)
        public static string ConnectionProtocol { get { return FirstValue(Root + "ConnectionProtocol"); } }
        // the protocol of NordVPN's last (or current) connection: "nordLynxUdp", "udp", "tcp" ("" when not found)
        public static string LastVpnProtocol { get { return FirstValue(Root + "VpnProtocol"); } }
        public static bool ProtocolIs(string wanted) { return string.Equals(ConnectionProtocol, ConnectionValue(wanted), StringComparison.OrdinalIgnoreCase); }
        // whether NordVPN's settings have to change for this choice (auto: only if SouthTray changed the protocol before)
        public static bool ProtocolPending(string wanted)
        {
            if (ConnectionProtocol.Length == 0) return false;               // not found: nothing SouthTray can do
            if (wanted == "auto") return State().ContainsKey(ProtocolKey) && !ProtocolIs("auto");
            return !ProtocolIs(wanted);
        }

        // Changes NordVPN's settings (administrator rights, nordvpn-service stopped): these switches to the value, and the
        // protocol (null: unchanged), in every settings file and its backup copy. One transaction: every file is read and
        // checked first (an unknown layout or an unreadable file: nothing is changed), the new texts are checked again,
        // the files from before are saved to ResetPaths.SettingsBackup, and only then are the files replaced, one after
        // another; if one replacement fails, the files already replaced get their old bytes back. Only the values change;
        // every other byte of each file stays as it was. Returns the number of values changed; originals: the bytes
        // from before of each file that changed (for an undo).
        public static int Edit(ICollection<string> toFalse, ICollection<string> toTrue, string protocol, out Dictionary<string, byte[]> originals)
        {
            originals = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
            string[] files = SettingsFiles(true);
            if (files.Length == 0) throw new Exception("no settings file in " + SettingsDir);
            string conn = protocol == null ? null : ConnectionValue(protocol), vpn = protocol == null ? null : VpnValue(protocol);
            Dictionary<string, byte[]> after = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
            int changed = 0;
            foreach (string file in files)
            {
                SettingsFile f = Load(file);
                if (!f.Ok) throw new Exception(System.IO.Path.GetFileName(file) + ": " + f.Problem + " - nothing changed");
                List<KeyValuePair<JsonSpan, string>> edits = new List<KeyValuePair<JsonSpan, string>>();
                foreach (string key in toFalse) { JsonSpan s = f.Get(Root + key); if (s != null && s.Kind == 'b' && s.Text != "false") edits.Add(new KeyValuePair<JsonSpan, string>(s, "false")); }
                foreach (string key in toTrue) { JsonSpan s = f.Get(Root + key); if (s != null && s.Kind == 'b' && s.Text != "true") edits.Add(new KeyValuePair<JsonSpan, string>(s, "true")); }
                if (conn != null) Want(f, Root + "ConnectionProtocol", conn, edits);
                if (vpn != null) { Want(f, Root + "VpnProtocol", vpn, edits); Want(f, Root + "ConnectionQuery/Protocol", vpn, edits); }
                if (edits.Count == 0) continue;
                edits.Sort(delegate(KeyValuePair<JsonSpan, string> a, KeyValuePair<JsonSpan, string> b) { return b.Key.Start.CompareTo(a.Key.Start); });      // from the end: positions stay valid
                StringBuilder text = new StringBuilder(f.Text);
                foreach (KeyValuePair<JsonSpan, string> e in edits) { text.Remove(e.Key.Start, e.Key.Length); text.Insert(e.Key.Start, e.Value); }
                string edited = text.ToString();
                // the new text: valid, and every changed value is what was asked
                Dictionary<string, JsonSpan> check = new Dictionary<string, JsonSpan>(StringComparer.Ordinal);
                foreach (JsonSpan s in JsonScan.Scan(edited)) if (!check.ContainsKey(s.Path)) check[s.Path] = s;
                foreach (KeyValuePair<JsonSpan, string> e in edits)
                {
                    JsonSpan s; check.TryGetValue(e.Key.Path, out s);
                    string got = s == null ? null : s.Kind == 's' ? "\"" + s.Text + "\"" : s.Text;
                    if (got != e.Value) throw new Exception(System.IO.Path.GetFileName(file) + ": " + e.Key.Path + " would not be " + e.Value + " - nothing changed");
                }
                byte[] body = new UTF8Encoding(false).GetBytes(edited);
                byte[] all = new byte[f.Bom + body.Length];
                Buffer.BlockCopy(f.Raw, 0, all, 0, f.Bom);                 // the byte order mark, if the file had one
                Buffer.BlockCopy(body, 0, all, f.Bom, body.Length);
                after[file] = all; originals[file] = f.Raw;
                changed += edits.Count;
            }
            if (after.Count == 0) return 0;
            // the files from before, kept where only administrators can write (the last change's only)
            Directory.CreateDirectory(ResetPaths.SettingsBackup);
            foreach (KeyValuePair<string, byte[]> kv in originals) File.WriteAllBytes(System.IO.Path.Combine(ResetPaths.SettingsBackup, System.IO.Path.GetFileName(kv.Key)), kv.Value);
            foreach (KeyValuePair<string, byte[]> kv in after) File.WriteAllBytes(kv.Key + ".southtray", kv.Value);
            List<string> replaced = new List<string>();
            try
            {
                foreach (KeyValuePair<string, byte[]> kv in after) { File.Replace(kv.Key + ".southtray", kv.Key, null, true); replaced.Add(kv.Key); }
            }
            catch (Exception ex)
            {
                string undo = "";
                foreach (string file in replaced) { try { File.WriteAllBytes(file, originals[file]); } catch (Exception uex) { undo += " " + System.IO.Path.GetFileName(file) + " NOT put back: " + uex.Message + ";"; } }
                foreach (string file in after.Keys) { try { File.Delete(file + ".southtray"); } catch { } }
                throw new Exception("writing NordVPN's settings failed (" + ex.Message + "); the files from before are back" + (undo.Length > 0 ? " except:" + undo + " a copy is in " + ResetPaths.SettingsBackup : ""));
            }
            return changed;
        }
        static void Want(SettingsFile f, string path, string value, List<KeyValuePair<JsonSpan, string>> edits)
        {
            JsonSpan s = f.Get(path);
            if (s != null && s.Kind == 's' && s.Text != value) edits.Add(new KeyValuePair<JsonSpan, string>(s, "\"" + value + "\""));
        }
        // the bytes from before back (administrator rights, nordvpn-service stopped)
        public static void Restore(Dictionary<string, byte[]> originals)
        {
            foreach (KeyValuePair<string, byte[]> kv in originals) File.WriteAllBytes(kv.Key, kv.Value);
        }
        // what is not as asked after a change, with the service running again: switches, the protocol, unreadable files
        public static List<string> NotAsWanted(ICollection<string> toFalse, ICollection<string> toTrue, string protocol)
        {
            List<string> r = new List<string>();
            foreach (string file in SettingsFiles(false))
            {
                SettingsFile f = Load(file);
                if (!f.Ok) { r.Add(System.IO.Path.GetFileName(file) + ": " + f.Problem); continue; }
                foreach (string key in toFalse) { JsonSpan s = f.Get(Root + key); if (s != null && s.Kind == 'b' && s.Text != "false" && !r.Contains(key)) r.Add(key); }
                foreach (string key in toTrue) { JsonSpan s = f.Get(Root + key); if (s != null && s.Kind == 'b' && s.Text != "true" && !r.Contains(key)) r.Add(key); }
            }
            if (protocol != null && !ProtocolIs(protocol)) r.Add("protocol (NordVPN has " + ConnectionProtocol + ")");
            return r;
        }

        // What SouthTray changed, and how it was before - only that is given back. "<service>=<2|3>": a service SouthTray
        // disabled, with its start type; "consent=<0..4>": the data consent before SouthTray set EssentialOnly;
        // "protocol=1": SouthTray changed the protocol, "protocolbefore=<n>": the protocol before (index into Protocols);
        // "switch.<name>=1": a switch SouthTray set to false that was true.
        // A service someone else disabled (Threat Protection, say) stays.
        public static string StateFile { get { return Path.Combine(ResetPaths.Dir, "southtray-extras.txt"); } }
        public const string ConsentKey = "consent", SwitchPrefix = "switch.";
        public static Dictionary<string, int> State()
        {
            Dictionary<string, int> r = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            try
            {
                string file = File.Exists(StateFile) ? StateFile : OldNames.StateFile;
                if (!File.Exists(file)) return r;
                foreach (string l in File.ReadAllLines(file))
                {
                    string[] p = l.Split('='); int v;
                    if (p.Length != 2 || !int.TryParse(p[1], out v)) continue;
                    string k = p[0].Trim();
                    bool ok = k == ConsentKey ? v >= 0 && v <= 4 : k == ProtocolKey ? v == 1 : k == ProtocolBeforeKey ? v >= 0 && v < Protocols.Length :
                              k.StartsWith(SwitchPrefix, StringComparison.Ordinal) ? v == 1 && Regex.IsMatch(k.Substring(SwitchPrefix.Length), "^\\w{1,80}$") :
                              v == ServiceApi.Automatic || v == ServiceApi.Manual;
                    if (ok) r[k] = v;
                }
            }
            catch { }
            return r;
        }
        public static Dictionary<string, int> DisabledBySouthTray()
        {
            Dictionary<string, int> r = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, int> kv in State()) if (kv.Key != ConsentKey && kv.Key != ProtocolKey && kv.Key != ProtocolBeforeKey && !kv.Key.StartsWith(SwitchPrefix, StringComparison.Ordinal)) r[kv.Key] = kv.Value;
            return r;
        }
        // the switches of these extras that SouthTray switched off and that are to be switched on again
        public static List<string> SwitchedOffBySouthTray(Extra which)
        {
            List<string> r = new List<string>();
            foreach (string k in State().Keys)
                if (k.StartsWith(SwitchPrefix, StringComparison.Ordinal) && IsSwitch(k.Substring(SwitchPrefix.Length), which)) r.Add(k.Substring(SwitchPrefix.Length));
            r.Sort(StringComparer.Ordinal);
            return r;
        }

        // ---- the data consent (see above): readable by everyone, written with administrator rights
        const string ConsentPath = "SOFTWARE\\NordSec\\InstalledProducts\\NordVPN\\DataConsentV2";
        public const int EssentialOnly = 1;
        public static int Consent              // -1: not set (NordVPN never asked)
        {
            get
            {
                try
                {
                    using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    using (RegistryKey k = b.OpenSubKey(ConsentPath))
                    {
                        object v = k == null ? null : k.GetValue("Consent");
                        return v is int ? (int)v : -1;
                    }
                }
                catch { return -1; }
            }
        }
        public static string ConsentName(int v)
        {
            switch (v) { case 0: return "undefined"; case 1: return "essential only"; case 2: return "all"; case 3: return "analytics"; case 4: return "advertising"; default: return "not set"; }
        }
        public static void SetConsent(int value)
        {
            using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey k = b.CreateSubKey(ConsentPath))
            {
                k.SetValue("Consent", value, RegistryValueKind.DWord);
                k.SetValue("Timestamp", DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz", System.Globalization.CultureInfo.InvariantCulture), RegistryValueKind.String);
            }
        }

        // a service that is not disabled, or still runs (false when it does not exist)
        public static bool ServiceOn(string name, out string state)
        {
            state = "not installed";
            try
            {
                using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(name))
                {
                    System.ServiceProcess.ServiceStartMode mode = sc.StartType;
                    System.ServiceProcess.ServiceControllerStatus status = sc.Status;
                    state = (mode == System.ServiceProcess.ServiceStartMode.Disabled ? "disabled" : mode.ToString().ToLowerInvariant() + " start") + ", " + status.ToString().ToLowerInvariant();
                    return mode != System.ServiceProcess.ServiceStartMode.Disabled || status != System.ServiceProcess.ServiceControllerStatus.Stopped;
                }
            }
            catch { return false; }
        }
    }

    // Services, without sc.exe: the process id of a service needs only "query status" access, so it also works without
    // administrator rights (ServiceController.ServiceHandle would ask for full access).
    static class ServiceApi
    {
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenSCManager(string machine, string database, int access);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenService(IntPtr manager, string name, int access);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool QueryServiceStatusEx(IntPtr service, int level, byte[] buffer, int size, out int needed);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);

        // 0 when the service does not exist or does not run
        public static int ServicePid(string name)
        {
            IntPtr scm = OpenSCManager(null, null, 0x0001), svc = IntPtr.Zero;            // SC_MANAGER_CONNECT
            try
            {
                if (scm == IntPtr.Zero) return 0;
                svc = OpenService(scm, name, 0x0004);                                       // SERVICE_QUERY_STATUS
                byte[] b = new byte[36]; int needed;                                        // SERVICE_STATUS_PROCESS: 9 DWORDs
                if (svc == IntPtr.Zero || !QueryServiceStatusEx(svc, 0, b, b.Length, out needed)) return 0;     // SC_STATUS_PROCESS_INFO
                return BitConverter.ToInt32(b, 28);                                         // dwProcessId
            }
            finally
            {
                if (svc != IntPtr.Zero) CloseServiceHandle(svc);
                if (scm != IntPtr.Zero) CloseServiceHandle(scm);
            }
        }

        // the start type (2 automatic, 3 manual, 4 disabled); administrator rights. Throws when it fails.
        public const int Automatic = 2, Manual = 3, Disabled = 4;
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool ChangeServiceConfig(IntPtr service, uint type, uint start, uint error, string path, string group, IntPtr tag, string dependencies, string account, string password, string displayName);
        public static void SetStartType(string name, int startType)
        {
            IntPtr scm = OpenSCManager(null, null, 0x0001), svc = IntPtr.Zero;            // SC_MANAGER_CONNECT
            try
            {
                if (scm == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
                svc = OpenService(scm, name, 0x0002);                                       // SERVICE_CHANGE_CONFIG
                if (svc == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
                const uint NoChange = 0xFFFFFFFF;
                if (!ChangeServiceConfig(svc, NoChange, (uint)startType, NoChange, null, null, IntPtr.Zero, null, null, null, null)) throw new System.ComponentModel.Win32Exception();
            }
            finally
            {
                if (svc != IntPtr.Zero) CloseServiceHandle(svc);
                if (scm != IntPtr.Zero) CloseServiceHandle(scm);
            }
        }
    }

    // OpenVPN community client: what is needed to find, check and install it
    static class OpenVpnSetup
    {
        public const string WingetId = "OpenVPNTechnologies.OpenVPN";
        public const string Features = "OpenVPN,OpenVPN.Service,Drivers,Drivers.TAPWindows6,OpenSSL";
        public const string ServiceName = "OpenVPNServiceInteractive";
        public const string AdminGroup = "OpenVPN Administrators";

        public static string Exe
        {
            get
            {
                try
                {
                    using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    using (RegistryKey k = b.OpenSubKey("SOFTWARE\\OpenVPN"))
                    {
                        string p = k == null ? null : k.GetValue("exe_path") as string;
                        if (!string.IsNullOrEmpty(p) && File.Exists(p)) return p;
                    }
                }
                catch { }
                return "";
            }
        }
        public static string Version
        {
            get { try { FileVersionInfo v = FileVersionInfo.GetVersionInfo(Exe); return v.ProductVersion ?? v.FileVersion ?? ""; } catch { return ""; } }
        }

        // What SouthTray needs of OpenVPN, checked in one place (the tray before it connects, the helper after it installs):
        // the program in a supported version (2.6 or newer), the Interactive Service (not disabled), a TAP-Windows6
        // adapter (SouthTray runs openvpn without DCO), and the account's right to use a config outside OpenVPN's own
        // folder: a member of Administrators or of "OpenVPN Administrators" - in the current sign-in (a membership added
        // just now counts only after signing out and in again: NeedsSignIn).
        public sealed class Readiness
        {
            public bool Exe, Supported, Service, Adapter, Authorized, NeedsSignIn;
            public string Version = "";
            public bool Ready { get { return Exe && Supported && Service && Adapter && Authorized; } }
            public bool Installed { get { return Exe && Supported && Service && Adapter; } }
            public string Missing
            {
                get
                {
                    List<string> m = new List<string>();
                    if (!Exe) m.Add("the program"); else if (!Supported) m.Add("a supported version (2.6 or newer; installed: " + Version + ")");
                    if (!Service) m.Add("its Interactive Service");
                    if (!Adapter) m.Add("a TAP-Windows6 adapter");
                    if (!Authorized) m.Add(NeedsSignIn ? "a new sign-in (the membership in \"" + AdminGroup + "\" counts only after signing out and in again)" : "membership in \"" + AdminGroup + "\"");
                    return string.Join(", ", m.ToArray());
                }
            }
        }
        // admin: the account is a member of Administrators (then no group membership is needed). inToken: whether the
        // group is in the token of the current sign-in (the tray); the helper passes null and checks the membership itself.
        public static Readiness Check(string sid, bool admin, bool? inToken)
        {
            Readiness r = new Readiness();
            r.Exe = Exe.Length > 0;
            r.Version = r.Exe ? Version : "";
            Match m = Regex.Match(r.Version, "^(\\d+)\\.(\\d+)");
            r.Supported = m.Success && (int.Parse(m.Groups[1].Value) > 2 || (int.Parse(m.Groups[1].Value) == 2 && int.Parse(m.Groups[2].Value) >= 6));
            try
            {
                using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(ServiceName))
                    r.Service = sc.StartType != System.ServiceProcess.ServiceStartMode.Disabled;
            }
            catch { r.Service = false; }
            try
            {
                foreach (System.Net.NetworkInformation.NetworkInterface n in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                    if ((n.Description ?? "").IndexOf("TAP-Windows Adapter", StringComparison.OrdinalIgnoreCase) >= 0 && (n.Description ?? "").IndexOf("NordVPN", StringComparison.OrdinalIgnoreCase) < 0) r.Adapter = true;
            }
            catch { }
            bool member = admin || GroupHas(sid);
            r.Authorized = admin || (inToken.HasValue ? inToken.Value : member);
            r.NeedsSignIn = !r.Authorized && member;
            return r;
        }
        // the group's account id, or null when the group does not exist (OpenVPN's installer creates it)
        public static System.Security.Principal.SecurityIdentifier GroupSid()
        {
            try { return (System.Security.Principal.SecurityIdentifier)new System.Security.Principal.NTAccount(AdminGroup).Translate(typeof(System.Security.Principal.SecurityIdentifier)); }
            catch { return null; }
        }
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern int NetLocalGroupGetMembers(string server, string group, int level, out IntPtr buffer, int max, out int read, out int total, IntPtr resume);
        [DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr buffer);
        // whether the account is a direct member of "OpenVPN Administrators" (false when that cannot be read)
        public static bool GroupHas(string sid)
        {
            IntPtr buf = IntPtr.Zero;
            try
            {
                int read, total;
                if (NetLocalGroupGetMembers(null, AdminGroup, 0, out buf, -1, out read, out total, IntPtr.Zero) != 0) return false;
                for (int i = 0; i < read; i++)
                {
                    IntPtr p = Marshal.ReadIntPtr(buf, i * IntPtr.Size);            // LOCALGROUP_MEMBERS_INFO_0: one SID pointer each
                    if (string.Equals(new System.Security.Principal.SecurityIdentifier(p).Value, sid, StringComparison.OrdinalIgnoreCase)) return true;
                }
                return false;
            }
            catch { return false; }
            finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
        }
    }

    // NordVPN's own update feed, the one its updater reads: HKLM\SOFTWARE\NordSec\InstalledProducts\NordVPN names it (FeedUrl),
    // the channel (Channel, empty: "default") and the installed version (CurrentVersion). Each release in the feed has a
    // version, the installer's URL, its SHA-256 and the arguments for a silent installation.
    static class NordFeed
    {
        public sealed class Release { public string Version = "", Url = "", Hash = "", Arguments = ""; }
        const string Key = "SOFTWARE\\NordSec\\InstalledProducts\\NordVPN";
        // NordVPN's download servers; every address of the feed and of the installer, redirects included, must be one
        public static readonly Func<Uri, bool> Hosts = SafeHttp.HostEndsWith(".nordcdn.com");

        static string Value(string name)
        {
            try
            {
                using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (RegistryKey k = b.OpenSubKey(Key)) return k == null ? "" : (k.GetValue(name) as string ?? "");
            }
            catch { return ""; }
        }
        public static string Installed { get { return Value("CurrentVersion"); } }

        // the newest release of the channel if it is newer than the installed version, otherwise null
        public static Release Newer(out string installed)
        {
            installed = Installed;
            Version have;
            if (!System.Version.TryParse(installed, out have)) throw new Exception("the installed NordVPN version is not known (registry: " + Key + ")");
            Uri feed;
            if (!Uri.TryCreate(Value("FeedUrl"), UriKind.Absolute, out feed) || feed.Scheme != "https" || !Hosts(feed))
                throw new Exception("NordVPN's update feed is not an https address at nordcdn.com: " + Value("FeedUrl"));
            string channel = Value("Channel");
            if (!Regex.IsMatch(channel, "^[\\w-]{1,40}$")) channel = "default";
            string xml = SafeHttp.Text(feed.AbsoluteUri, Hosts, 2 * 1048576, 15000);
            System.Xml.XmlDocument doc = new System.Xml.XmlDocument();
            doc.XmlResolver = null;                                     // no external entities
            doc.LoadXml(xml);
            Release best = null; Version bestV = have;
            bool channelSeen = false;
            foreach (System.Xml.XmlNode c in doc.SelectNodes("/channels/channel"))
            {
                System.Xml.XmlAttribute name = c.Attributes["name"];
                if (name == null || name.Value != channel) continue;
                channelSeen = true;
                foreach (System.Xml.XmlNode rel in c.SelectNodes("releases/release"))
                {
                    System.Xml.XmlNode v = rel.SelectSingleNode("version"), u = rel.SelectSingleNode("update");
                    Version ver;
                    if (v == null || u == null || !System.Version.TryParse(v.InnerText.Trim(), out ver) || ver <= bestV) continue;
                    Release x = new Release(); x.Version = ver.ToString();
                    if (u.Attributes["url"] != null) x.Url = u.Attributes["url"].Value;
                    if (u.Attributes["hash"] != null) x.Hash = u.Attributes["hash"].Value;
                    if (u.Attributes["arguments"] != null) x.Arguments = u.Attributes["arguments"].Value;
                    best = x; bestV = ver;
                }
            }
            if (!channelSeen) throw new Exception("NordVPN's update feed has no channel \"" + channel + "\"");
            return best;
        }
    }

    // A log file that is shortened to its newer half when it grows past 256 KB
    static class SmallLog
    {
        public static void Append(string file, string text)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file));
            FileInfo f = new FileInfo(file);
            if (f.Exists && f.Length > 256 * 1024)
            {
                string[] lines = File.ReadAllLines(file);
                string[] keep = new string[lines.Length / 2];
                Array.Copy(lines, lines.Length - keep.Length, keep, 0, keep.Length);
                File.WriteAllLines(file, keep, new UTF8Encoding(false));
            }
            File.AppendAllText(file, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + text + "\r\n", new UTF8Encoding(false));
        }
    }
}
