using System;
using System.IO;
using System.Reflection;
using System.Text.RegularExpressions;

namespace SouthTray
{
    // The tasks and the helper they run. The folder only administrators can change, because the tasks run the helper
    // with administrator rights. Its name is older than SouthTray; other tools may keep files there (RunHidden.exe).
    static class ResetPaths
    {
#if OFFLINE_TESTS
        public static readonly string Dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "helper");
#else
        public static readonly string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsOptimization");
#endif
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
        public const string BlockTaskName = "SouthTray block";                           // since 1.16: SouthTray-admin.exe --block $(Arg0)
        public const string BlockTaskPath = TaskFolder + "\\" + BlockTaskName;
        public static readonly string BlockLog = Path.Combine(Dir, "logs\\block-southtray.log");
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
    enum OtherTask { Missing, Foreign, Enabled, Disabled }       // a task of another program, see Tasks.Other

    // A task's definition as Task Scheduler gives it, parsed (not searched as text)
    sealed class TaskInfo
    {
        public TaskLookup Lookup = TaskLookup.Missing;
        public string Problem = "";
        public bool Parsed, Enabled, OnDemand;
        public int Actions, Execs, Triggers;
        public string Command = "", Arguments = "", UserId = "", RunLevel = "", LogonType = "";
        // runs exactly one program, that program, with arguments that start with this switch
        public bool Runs(string exe, string switchName)
        {
            return Parsed && Actions == 1 && Execs == 1 && ResetPaths.SamePath(Command, exe) &&
                   (Arguments == switchName || Arguments == switchName + " $(Arg0)");
        }
        // runs exactly one program, that program, with this switch among its arguments
        public bool Starts(string exe, string switchName)
        {
            return Parsed && Actions == 1 && Execs == 1 && ResetPaths.SamePath(Command, exe) && Array.IndexOf(Arguments.Split(' '), switchName) >= 0;
        }
        // set up for this account (an account id, or a name that resolves to it), as SouthTray registers its tasks:
        // enabled, started on demand only, with the account's highest rights
        public bool ReadyForCurrentUser()
        {
            using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
                return For(identity.User.Value) && AsRegistered && File.Exists(Command);
        }
        public bool AsRegistered { get { return Parsed && Enabled && OnDemand && Triggers == 0 && RunLevel == "HighestAvailable" && LogonType == "InteractiveToken"; } }
        // the helper this task runs restarts NordVPN's service the safe way (AppInfo.SafeLevel). The file the task names is
        // looked at, not another copy of the helper
        public bool SafeHelper { get { return HelperFile.Level(Command) >= AppInfo.SafeLevel; } }
        // reads a definition; a value that is not in it has the default Task Scheduler documents
        internal static void Read(TaskInfo i, string xml)
        {
            System.Xml.XmlDocument doc = new System.Xml.XmlDocument();
            doc.XmlResolver = null;
            doc.LoadXml(xml ?? "");
            System.Xml.XmlNamespaceManager ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
            i.Actions = Elements(doc.SelectSingleNode("/t:Task/t:Actions", ns));
            i.Triggers = Elements(doc.SelectSingleNode("/t:Task/t:Triggers", ns));
            System.Xml.XmlNodeList execs = doc.SelectNodes("/t:Task/t:Actions/t:Exec", ns), principals = doc.SelectNodes("/t:Task/t:Principals/t:Principal", ns);
            i.Execs = execs.Count;
            if (execs.Count == 1)
            {
                i.Command = Environment.ExpandEnvironmentVariables(Text(execs[0], "t:Command", ns).Trim('"'));
                i.Arguments = Text(execs[0], "t:Arguments", ns);
            }
            if (principals.Count == 1)
            {
                i.UserId = Text(principals[0], "t:UserId", ns); i.RunLevel = Text(principals[0], "t:RunLevel", ns); i.LogonType = Text(principals[0], "t:LogonType", ns);
            }
            i.Enabled = !Off(doc, "/t:Task/t:Settings/t:Enabled", ns);
            i.OnDemand = !Off(doc, "/t:Task/t:Settings/t:AllowStartOnDemand", ns);
            i.Parsed = true;
        }
        static int Elements(System.Xml.XmlNode parent)
        {
            int n = 0;
            if (parent != null) foreach (System.Xml.XmlNode c in parent.ChildNodes) if (c.NodeType == System.Xml.XmlNodeType.Element) n++;
            return n;
        }
        static string Text(System.Xml.XmlNode parent, string path, System.Xml.XmlNamespaceManager ns)
        {
            System.Xml.XmlNode n = parent.SelectSingleNode(path, ns);
            return n == null ? "" : n.InnerText.Trim();
        }
        static bool Off(System.Xml.XmlNode doc, string path, System.Xml.XmlNamespaceManager ns)
        {
            string v = Text(doc, path, ns);
            return v == "false" || v == "0";
        }
        public bool For(string sid)
        {
            if (UserId.Length == 0 || string.IsNullOrEmpty(sid)) return false;
            if (UserId.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)) return string.Equals(UserId, sid, StringComparison.OrdinalIgnoreCase);
            try { return string.Equals(new System.Security.Principal.NTAccount(UserId).Translate(typeof(System.Security.Principal.SecurityIdentifier)).Value, sid, StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }
    }

    // What a copy of SouthTray-admin.exe can do (AppInfo.HelperLevel): since 1.8 its product version says so ("helper-level 5").
    // Helpers of 1.7 carry no level; there the patterns their wishes are checked with are in the file as text: "ana"
    // (level 1, extras with analytics), "vp=" (2, the protocol), the tunnel check's log text (3). 0: missing or not readable.
    static class HelperFile
    {
        static readonly System.Collections.Generic.Dictionary<string, string> scanned = new System.Collections.Generic.Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public static int Level(string file)
        {
            try
            {
                FileInfo fi = new FileInfo(file);
                if (!fi.Exists) return 0;
                int level = LevelIn(System.Diagnostics.FileVersionInfo.GetVersionInfo(fi.FullName).ProductVersion);
                if (level > 0) return level;
                // the text search only once for each state of an old file
                string state = fi.Length + ":" + fi.LastWriteTimeUtc.Ticks + ":";
                lock (scanned)
                {
                    string known;
                    if (scanned.TryGetValue(fi.FullName, out known) && known.StartsWith(state, StringComparison.Ordinal)) return int.Parse(known.Substring(state.Length));
                    byte[] bytes = File.ReadAllBytes(fi.FullName);
                    level = Has(bytes, "tunnel check: NordLynx and OpenVPN adapters") ? 3 : Has(bytes, ",vp=(a|nl|ou|ot)") ? 2 : Has(bytes, "|ana)=[01]") ? 1 : 0;
                    scanned[fi.FullName] = state + level;
                    return level;
                }
            }
            catch { return 0; }
        }
        internal static int LevelIn(string productVersion)
        {
            Match m = Regex.Match(productVersion ?? "", @"\bhelper-level (\d{1,4})\z");
            return m.Success ? int.Parse(m.Groups[1].Value) : 0;
        }
        static bool Has(byte[] bytes, string token)
        {
            byte[] t = System.Text.Encoding.Unicode.GetBytes(token);
            for (int i = 0; i + t.Length <= bytes.Length; i++)
            {
                int k = 0;
                while (k < t.Length && bytes[i + k] == t[k]) k++;
                if (k == t.Length) return true;
            }
            return false;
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
            if (t != null) Read(t, i);
            return i;
        }
        static void Read(object task, TaskInfo i)
        {
            try { TaskInfo.Read(i, Get(task, "Xml") as string); }
            catch (Exception ex) { i.Parsed = false; i.Problem = "task definition not readable: " + ex.Message; }
        }
        public static bool Exists(string name) { TaskLookup l; string p; return Find(name, out l, out p) != null; }
        // starts the task (it runs with the rights it was registered with); false when there is no task.
        // argument: replaces $(Arg0) in the task's arguments (null: no parameters). accept: looks at the definition of the
        // very task object that is started; a task it does not accept is not started, and it says why ("" accepts)
        public static bool Run(string name, string argument, Func<TaskInfo, string> accept)
        {
            TaskInfo i = new TaskInfo();
            object t = Find(name, out i.Lookup, out i.Problem);
            if (t == null) { if (i.Lookup == TaskLookup.Inaccessible) throw new InvalidOperationException(i.Problem); return false; }
            Read(t, i);
            string why = accept(i);
            if (why.Length > 0) throw new InvalidOperationException(why);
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
        // ends the task's running program, if there is one
        public static void Stop(string name)
        {
            TaskLookup lookup; string problem;
            object t = Find(name, out lookup, out problem);
            if (t != null) Call(t, "Stop", 0);
        }
        // whether its program runs (TASK_STATE_RUNNING = 4)
        public static bool Running(string name)
        {
            TaskLookup lookup; string problem;
            object t = Find(name, out lookup, out problem);
            return t != null && Convert.ToInt32(Get(t, "State")) == 4;
        }
        public static void Delete(string name) { Call(Call(Scheduler(), "GetFolder", ResetPaths.TaskFolder), "DeleteTask", name, 0); }

        // Another program's task (folder, e.g. "\"). Ours to switch only if it runs for this account and its only action
        // starts exactly this program with this switch among its arguments; everything else is Foreign.
        // identity: what it runs and for whom, to recognize the same task later. Throws when it cannot be read.
        public static OtherTask Other(string folderPath, string name, string exe, string switchName, out string identity)
        {
            object t; return Other(folderPath, name, exe, switchName, out identity, out t);
        }
        static OtherTask Other(string folderPath, string name, string exe, string switchName, out string identity, out object t)
        {
            identity = ""; t = null;
            try { t = Call(Call(Scheduler(), "GetFolder", folderPath), "GetTask", name); }
            catch (Exception ex) { if (NotFound(HResult(ex))) return OtherTask.Missing; throw; }
            TaskInfo i = new TaskInfo(); i.Lookup = TaskLookup.Found;
            Read(t, i);
            if (!i.Parsed) throw new InvalidOperationException(i.Problem);
            identity = i.Command + "|" + i.Arguments + "|" + i.UserId;
            using (var user = System.Security.Principal.WindowsIdentity.GetCurrent())
                if (!i.Starts(exe, switchName) || !i.For(user.User.Value)) return OtherTask.Foreign;
            return (bool)Get(t, "Enabled") ? OtherTask.Enabled : OtherTask.Disabled;
        }
        // Changes only the "enabled" flag, and only of the task with this identity. Works without administrator rights for a
        // task that the user may change (as one that a program registered for this user). Throws unless it is done.
        public static void SwitchOther(string folderPath, string name, string exe, string switchName, string identity, bool on)
        {
            string now; object t;
            OtherTask state = Other(folderPath, name, exe, switchName, out now, out t);
            if ((state != OtherTask.Enabled && state != OtherTask.Disabled) || now != identity) throw new InvalidOperationException("the task \"" + name + "\" is not the one it was");
            t.GetType().InvokeMember("Enabled", BindingFlags.SetProperty, null, t, new object[] { on });
            if ((bool)Get(t, "Enabled") != on) throw new InvalidOperationException("the task \"" + name + "\" could not be " + (on ? "enabled" : "disabled"));
        }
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
            // Install-NordTray.ps1 up to 1.5: the script, through RunHidden.exe (in the same folder) or PowerShell. The script
            // must be what "-File" runs, with nothing after it - not just a name somewhere in the arguments
            bool host = ResetPaths.SamePath(i.Command, Path.Combine(ResetPaths.Dir, "RunHidden.exe")) || ResetPaths.SamePath(i.Command, ResetPaths.SystemTool("WindowsPowerShell\\v1.0\\powershell.exe"));
            if (i.Actions == 1 && i.Execs == 1 && host && RunsScript(i.Arguments, ResetPaths.LegacyScript)) return ResetKind.LegacyScript;
            return ResetKind.Foreign;
        }
        internal static bool RunsScript(string arguments, string script)
        {
            return Regex.IsMatch(arguments, "\\A(\"?[^\"]*powershell\\.exe\"?\\s+)?(-\\w+\\s+(\\w+\\s+)?)*-File\\s+(\"" + Regex.Escape(script) + "\"|" + Regex.Escape(script) + ")\\z", RegexOptions.IgnoreCase);
        }
        public static bool OldIn(TaskInfo i) { return i.Runs(OldNames.AdminExe, "--reset-service"); }       // set up before the new name
        public static ResetKind Kind { get { return KindOf(Info); } }
        public static bool TakesId(TaskInfo i) { return i.Arguments == "--reset-service $(Arg0)"; }
        // only a task SouthTray set up is started, and only with a helper that leaves the NordVPN app alone
        public static bool Usable(TaskInfo i) { return KindOf(i) == ResetKind.Admin && TakesId(i) && i.ReadyForCurrentUser() && i.SafeHelper; }
        public static bool Run(string id)
        {
            if (!RequestId.Valid(id)) throw new ArgumentException("not a request id");
            return Tasks.Run(ResetPaths.TaskName, id, delegate(TaskInfo i) { return Usable(i) ? "" : "Renew the reset task for this account before using reset."; });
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
        // it can do what this SouthTray asks for: its definition, and the level of the helper it runs
        public static bool Usable(TaskInfo i) { return TakesWishesIn(i) && i.ReadyForCurrentUser() && HelperFile.Level(i.Command) >= AppInfo.HelperLevel; }
        public static bool TakesWishes { get { return Usable(Info); } }
        // only SouthTray's own task is started
        public static bool Run(string wishes)
        {
            string name;
            Find(out name);
            return Tasks.Run(name, wishes, delegate(TaskInfo i)
            {
                return Usable(i) ? "" : "the task " + ResetPaths.ExtrasTaskPath + " is " + (!i.Parsed ? "not readable" : OursIn(i) ? "of an older version, disabled, or for another account" : "not SouthTray's") + " - not started";
            });
        }
        public static void Register(string xml) { Tasks.Register(ResetPaths.ExtrasTaskName, xml); }
        public static void Delete()
        {
            TaskInfo task = Tasks.Info(ResetPaths.ExtrasTaskName);
            if (task.Lookup == TaskLookup.Inaccessible) throw new InvalidOperationException(task.Problem);
            if (OursIn(task)) Tasks.Delete(ResetPaths.ExtrasTaskName);
            DeleteOld();
        }
        public static void DeleteOld() { if (OldThere) Tasks.Delete(OldNames.ExtrasTask); }
    }

    // "\WindowsOptimization\SouthTray block": runs "SouthTray-admin.exe --block $(Arg0)", which blocks what belongs into the
    // tunnel outside it as long as the tray wants that (BlockHolder)
    static class BlockTask
    {
        public static TaskInfo Info { get { return Tasks.Info(ResetPaths.BlockTaskName); } }
        public static bool OursIn(TaskInfo i) { return i.Runs(ResetPaths.AdminExe, "--block"); }
        public static bool Usable(TaskInfo i) { return OursIn(i) && i.Arguments == "--block $(Arg0)" && i.ReadyForCurrentUser() && HelperFile.Level(i.Command) >= AppInfo.HelperLevel; }
        public static bool Run(string what)
        {
            return Tasks.Run(ResetPaths.BlockTaskName, what, delegate(TaskInfo i) { return Usable(i) ? "" : "the task " + ResetPaths.BlockTaskPath + " is not SouthTray's, of an older version, disabled, or for another account"; });
        }
        // ends the running helper, needs no administrator rights: Windows removes its filters with it. "" or why it still runs
        public static string End()
        {
            try
            {
                if (!OursIn(Info)) return "its task is not SouthTray's";
                Tasks.Stop(ResetPaths.BlockTaskName);
                for (int i = 0; i < 30; i++) { if (!Tasks.Running(ResetPaths.BlockTaskName)) return ""; System.Threading.Thread.Sleep(100); }
                return "it still runs";
            }
            catch (Exception ex) { return (ex.InnerException ?? ex).Message; }
        }
        public static void Register(string xml) { Tasks.Register(ResetPaths.BlockTaskName, xml); }
        // the running helper is ended first: Windows then removes its filters
        public static void Delete() { Tasks.Stop(ResetPaths.BlockTaskName); Tasks.Delete(ResetPaths.BlockTaskName); }
    }

    // Requests to the helper carry an id (8 hex digits); the helper ends its log line for that request with
    // "(id <id>, <outcome>)": ok, deferred (left for later, e.g. the VPN is connected), partial, failed.
    static class RequestId
    {
        public static string New() { return Guid.NewGuid().ToString("N").Substring(0, 8); }
        public static bool Valid(string id) { return id != null && Regex.IsMatch(id, @"\A[0-9a-f]{8}\z"); }
    }
}
