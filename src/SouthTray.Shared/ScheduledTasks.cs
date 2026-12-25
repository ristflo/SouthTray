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
                   (Arguments == switchName || Arguments == switchName + " $(Arg0)");
        }
        // set up for this account (an account id, or a name that resolves to it)
        public bool ReadyForCurrentUser()
        {
            using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
                return For(identity.User.Value) && RunLevel == "HighestAvailable" && LogonType == "InteractiveToken" && File.Exists(Command);
        }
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

        // Disables another program's task (folder, e.g. "\"), if it is enabled and its only action starts a program with
        // this file name. Changes only the task's "enabled" flag. Works without administrator rights for a task that the
        // user may change (as one that a program registered for this user). true: it was enabled and is disabled now
        public static bool DisableOther(string folderPath, string name, string exeName)
        {
            object t;
            try { t = Call(Call(Scheduler(), "GetFolder", folderPath), "GetTask", name); }
            catch (Exception ex) { if (NotFound(HResult(ex))) return false; throw; }
            if (!(bool)Get(t, "Enabled")) return false;
            object def = Get(t, "Definition"), actions = Get(def, "Actions");
            if ((int)Get(actions, "Count") != 1) return false;
            object a = actions.GetType().InvokeMember("Item", BindingFlags.GetProperty, null, actions, new object[] { 1 });
            if ((int)Get(a, "Type") != 0) return false;                       // TASK_ACTION_EXEC
            string path = Environment.ExpandEnvironmentVariables(((Get(a, "Path") as string) ?? "").Trim().Trim('"'));
            if (!string.Equals(Path.GetFileName(path), exeName, StringComparison.OrdinalIgnoreCase)) return false;
            t.GetType().InvokeMember("Enabled", BindingFlags.SetProperty, null, t, new object[] { false });
            return !(bool)Get(t, "Enabled");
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
            if (k != ResetKind.Admin || !TakesId(i) || !RequestId.Valid(id) || !i.ReadyForCurrentUser())
                throw new InvalidOperationException("Renew the reset task for this account before using reset.");
            return Tasks.Run(ResetPaths.TaskName, id);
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
        public static bool TakesWishes { get { TaskInfo i = Info; return TakesWishesIn(i) && i.ReadyForCurrentUser(); } }
        // only SouthTray's own task is started
        public static bool Run(string wishes)
        {
            string name;
            TaskInfo i = Find(out name);
            if (i.Lookup != TaskLookup.Found) return false;
            if (!TakesWishesIn(i)) throw new Exception("the task " + ResetPaths.ExtrasTaskPath + " is " + (i.Lookup == TaskLookup.Inaccessible ? "not readable" : OursIn(i) ? "of an older version" : "not SouthTray's") + " - not started");
            return i.ReadyForCurrentUser() && Tasks.Run(name, wishes);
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

    // Requests to the helper carry an id (8 hex digits); the helper ends its log line for that request with
    // "(id <id>, <outcome>)": ok, deferred (left for later, e.g. the VPN is connected), partial, failed.
    static class RequestId
    {
        public static string New() { return Guid.NewGuid().ToString("N").Substring(0, 8); }
        public static bool Valid(string id) { return id != null && Regex.IsMatch(id, "^[0-9a-f]{8}$"); }
    }
}
