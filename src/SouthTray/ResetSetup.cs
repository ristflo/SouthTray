using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SouthTray
{
    // Everything that needs administrator rights is done by SouthTray-admin.exe, which lies next to SouthTray.exe: "Set up
    // reset" starts it once with administrator rights (UAC). It copies itself to C:\Program Files\WindowsOptimization -
    // a folder only administrators can change, because the task runs that file with administrator rights - and registers
    // the task "\WindowsOptimization\Reset NordVPN connection" with "SouthTray-admin.exe --reset-service". Install-SouthTrayDev.ps1
    // does the same. The task runs as the account that set it up, with its highest rights: that account needs administrator
    // rights. No PowerShell script is involved, so the execution policy of the PC does not matter.

    static class ResetSetup
    {
        // the helper of this SouthTray: next to it; for removing, the copy in Program Files will do as well
        static string Helper(bool removing)
        {
            string here = Path.Combine(Path.GetDirectoryName(Paths.Self), ResetPaths.AdminName);
            if (File.Exists(here)) return here;
            return removing && File.Exists(ResetPaths.InstalledHelper) ? ResetPaths.InstalledHelper : "";
        }

        // Starts SouthTray-admin.exe with administrator rights and the given switch. Returns "" when it worked, otherwise why not.
        // The helper next to this exe is checked first (Authenticode.SamePublisher: the same certificate as this exe, an
        // intact signature, the same version); the copy in Program Files (only for removing) lies where only
        // administrators can write.
        public static string Request(string arguments) { int c; return Request(arguments, 120000, out c); }
        public static string Request(string arguments, int timeoutMs) { int c; return Request(arguments, timeoutMs, out c); }
        public static string Request(string arguments, int timeoutMs, out int exitCode)
        {
            exitCode = -1;
            try
            {
                bool removing = arguments.StartsWith("--remove-reset", StringComparison.Ordinal);
                string helper = Helper(removing);
                if (helper.Length == 0) return ResetPaths.AdminName + " is missing next to " + Paths.Self + " (it belongs to SouthTray: copy both files)";
                string why = "";
                bool installed = ResetPaths.SamePath(helper, ResetPaths.InstalledHelper);
                if (!Authenticode.SamePublisher(Paths.Self, helper, out why, installed))
                {
                    Log.Write("helper NOT started with administrator rights: " + why);
                    return helper + " is not the one of this SouthTray (" + why + ") - not started";
                }
                // an older one would remove the tasks the old way: ending the NordVPN app, and with less care for the settings
                if (installed && HelperFile.Level(helper) < AppInfo.SafeLevel)
                    return "the installed helper is of an older version. Put " + ResetPaths.AdminName + " of this SouthTray next to " + Paths.Self + " and try again";
                ProcessStartInfo si = new ProcessStartInfo(helper, arguments);
                si.UseShellExecute = true; si.Verb = "runas";
                using (Process p = Process.Start(si))
                {
                    if (p == null) return "it did not start";
                    if (!p.WaitForExit(timeoutMs)) { exitCode = -2; return "it did not finish within " + (timeoutMs / 60000) + " minutes"; }
                    exitCode = p.ExitCode;
                    return p.ExitCode == 0 ? "" : p.ExitCode == 7 ? "done, but something waits (see " + ResetPaths.SetupLog + ")" : "error " + p.ExitCode + " (see " + ResetPaths.SetupLog + ")";
                }
            }
            catch (System.ComponentModel.Win32Exception ex) { return ex.NativeErrorCode == 1223 ? "administrator rights were not given" : ex.Message; }
            catch (Exception ex) { return ex.Message; }
        }

        // Is the task there, SouthTray's own, for this account - and should it be set up again? Read from the task's definition
        // (ResetTask.KindOf): missing, not readable, someone else's (problem: never replaced), or SouthTray's. Up to version 1.5
        // the task ran a full copy of SouthTray (NordTray-reset.exe, never updated) or a PowerShell script; now it runs the
        // helper of the same version, with a request id.
        public static volatile bool CheckedOurs; // Setup can renew both owned tasks in one prompt.
        public static void Check(out bool ready, out string outdated) { string p; Check(out ready, out outdated, out p); }
        public static void Check(out bool ready, out string outdated, out string problem)
        {
            ready = false; outdated = ""; problem = "";
            CheckedOurs = false;
            try
            {
                TaskInfo info = ResetTask.Info;
                ResetKind kind = ResetTask.KindOf(info);
                if (kind == ResetKind.Foreign) problem = "A scheduled task \"" + ResetPaths.TaskPath + "\" exists that SouthTray did not set up (it runs " + (info.Command.Length > 0 ? Path.GetFileName(info.Command) : "something else") + ")";
                else if (kind == ResetKind.Inaccessible) problem = "The scheduled task \"" + ResetPaths.TaskPath + "\" cannot be read (" + info.Problem + ")";
                CheckedOurs = kind == ResetKind.Admin || kind == ResetKind.LegacyCopy || kind == ResetKind.LegacyScript;
                ready = ResetTask.Usable(info);
                if (kind == ResetKind.LegacyCopy) outdated = "it runs NordTray-reset.exe, a copy of an older version";
                else if (kind == ResetKind.LegacyScript) outdated = "it runs Reset-NordVpnService.ps1 (set up by an older installer)";
                else if (kind == ResetKind.Admin)
                {
                    string v = "";
                    try { v = FileVersionInfo.GetVersionInfo(ResetTask.OldIn(info) ? OldNames.AdminExe : ResetPaths.AdminExe).FileVersion ?? ""; } catch { }
                    if (v.Length == 0) { ready = false; outdated = "its helper is missing"; }
                    else if (!info.ReadyForCurrentUser())
                    {
                        ready = false;
                        outdated = "it has to be enabled, for this Windows account, with its highest privileges";
                    }
                    else if (ResetTask.OldIn(info)) outdated = "it was set up by NordTray, as SouthTray was called before";
                    else if (!ResetTask.TakesId(info)) outdated = "it was set up by an older version";
                    else if (!info.SafeHelper) outdated = "its helper is of an older version (" + v + "), which SouthTray does not use any more";
                    else if (HelperFile.Level(info.Command) < AppInfo.HelperLevel) outdated = "its helper is older than this SouthTray";
                }
            }
            catch (Exception ex)
            {
                ready = CheckedOurs = false;
                problem = "Cannot verify the reset task. " + ex.Message;
            }
        }

        public static string HelperText()
        {
            int l = HelperFile.Level(ResetPaths.InstalledHelper);
            if (!File.Exists(ResetPaths.InstalledHelper)) return "not installed";
            string v = ""; try { v = FileVersionInfo.GetVersionInfo(ResetPaths.InstalledHelper).FileVersion ?? ""; } catch { }
            return v + ", level " + l + (l >= AppInfo.HelperLevel ? "" : " (older than this SouthTray: set up again with the next extras change)");
        }

        // whether this account is a member of Administrators, also when the current token is the filtered (non-elevated) one
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int infoClass, out int value, int size, out int needed);
        public static bool AdminMember()
        {
            try
            {
                using (System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    if (new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator)) return true;     // elevated, or UAC off
                    int type, n;
                    // TokenElevationType (18) == TokenElevationTypeLimited (3): a split token, the filtered half of an administrator.
                    // Rarely also other privileged groups; then the account is not put into "OpenVPN Administrators", and OpenVPN's
                    // service refuses the config with a clear message.
                    return GetTokenInformation(id.Token, 18, out type, 4, out n) && type == 3;
                }
            }
            catch { return false; }
        }

        // --uninstall, normal rights: ends the tray, removes its autostart entry and (with administrator rights) the tasks.
        // all (--uninstall --all): the tasks also when somebody else may use them
        public static int Uninstall(bool all)
        {
            if (!Nord.TakeAppControl(0))
            {
                MessageBox.Show("A SouthTray action is running. Let it finish before uninstalling.", "SouthTray");
                return 1;
            }
            try { return RemoveWhileIdle(all); }
            finally { Nord.ReleaseAppControl(); }
        }

        // Who else may use the tasks and their helper, which all copies on the PC share: another copy of SouthTray (running,
        // starting with Windows, or in one of the two places the install scripts use), or another account the tasks were set
        // up for. What cannot be looked at counts too. A portable copy that does not run is not found.
        // running: the files of the other SouthTray processes, "" when not known. Install-SouthTray.ps1 (Get-SharedWith)
        // has the same rules.
        internal static List<string> SharedWith(string self, string sid, IEnumerable<string> running, IEnumerable<string> places, TaskInfo reset, TaskInfo extras, TaskInfo block = null)
        {
            List<string> found = new List<string>();
            foreach (string r in running) Add(found, r.Length > 0 ? r : "a running SouthTray whose file cannot be seen");
            foreach (string p in places) if (p.Length > 0 && !ResetPaths.SamePath(p, self) && File.Exists(p)) Add(found, p);
            ResetKind kind = ResetTask.KindOf(reset);
            if (kind == ResetKind.Inaccessible || extras.Lookup == TaskLookup.Inaccessible || (extras.Lookup == TaskLookup.Found && !extras.Parsed)) Add(found, "a scheduled task that cannot be read");
            if ((kind == ResetKind.Admin || kind == ResetKind.LegacyCopy || kind == ResetKind.LegacyScript) && !reset.For(sid)) Add(found, "the Windows account " + reset.UserId);
            if (extras.Lookup == TaskLookup.Found && ExtrasTask.OursIn(extras) && !extras.For(sid)) Add(found, "the Windows account " + extras.UserId);
            if (block != null && (block.Lookup == TaskLookup.Inaccessible || (block.Lookup == TaskLookup.Found && !block.Parsed))) Add(found, "a scheduled task that cannot be read");
            if (block != null && BlockTask.OursIn(block) && !block.For(sid)) Add(found, "the Windows account " + block.UserId);
            return found;
        }
        static void Add(List<string> list, string text) { if (!list.Exists(delegate(string s) { return s.Equals(text, StringComparison.OrdinalIgnoreCase); })) list.Add(text); }
        static List<string> SharedNow(TaskInfo reset, TaskInfo extras)
        {
            List<string> running = new List<string>();
            int me = Process.GetCurrentProcess().Id;
            foreach (Process p in Process.GetProcessesByName("SouthTray"))
            {
                try { if (p.Id != me) running.Add(p.MainModule.FileName); }
                catch { running.Add(""); }
                finally { p.Dispose(); }
            }
            string[] places = { Autostart.Entry, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SouthTray\\SouthTray.exe"), Path.Combine(Paths.DevInstallDirectory, "SouthTray.exe") };
            using (System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent())
                return SharedWith(Paths.Self, id.User.Value, running, places, reset, extras, BlockTask.Info);
        }

        static int RemoveWhileIdle(bool all)
        {
            if (OpenVpn.SavedSessionStatus() != "ended")
            {
                MessageBox.Show("Keep the session files. Disconnect OpenVPN in the originating copy before removing SouthTray.", "SouthTray");
                return 1;
            }
            List<string> done = new List<string>();
            bool complete = true;
            int me = Process.GetCurrentProcess().Id, session = Process.GetCurrentProcess().SessionId;
            // only this copy, in this sign-in: another copy or another user's SouthTray is not ended
            foreach (Process p in Process.GetProcessesByName("SouthTray"))
            {
                try
                {
                    if (p.Id == me || p.SessionId != session || !ResetPaths.SamePath(p.MainModule.FileName, Paths.Self)) continue;
                    p.Kill();
                    if (!p.WaitForExit(3000)) throw new IOException("The tray is still running.");
                    done.Add("SouthTray ended");
                }
                catch (Exception ex) { MessageBox.Show("Cannot confirm shutdown. " + ex.Message, "SouthTray"); return 1; }
                finally { p.Dispose(); }
            }
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                {
                    string v = k == null ? null : k.GetValue("SouthTray") as string;
                    if (v != null && ResetPaths.SamePath(v.Trim().Trim('"'), Paths.Self)) { k.DeleteValue("SouthTray", false); done.Add("SouthTray no longer starts with Windows"); }
                }
            }
            catch (Exception ex) { complete = false; done.Add("autostart entry not removed: " + ex.Message); }
            // how the NordVPN app starts: that is the account's, so it is given back here
            AppStart.TakeOverFromLog();
            if (!AppStart.GiveBackAll(done)) complete = false;
            TaskInfo reset = ResetTask.Info, extras = ExtrasTask.Info;
            ResetKind kind = ResetTask.KindOf(reset);
            // also when only a record of what SouthTray changed is left: it is given back before the helper goes
            if (kind == ResetKind.Inaccessible || extras.Lookup != TaskLookup.Missing || ExtrasTask.OldThere || BlockTask.Info.Lookup != TaskLookup.Missing ||
                File.Exists(NordExtras.StateFile) || File.Exists(OldNames.StateFile) || File.Exists(NordExtras.ProfileJournal.FilePath) ||
                kind == ResetKind.Admin || kind == ResetKind.LegacyCopy || kind == ResetKind.LegacyScript || File.Exists(ResetPaths.InstalledHelper) || File.Exists(ResetPaths.LegacyExe))
            {
                List<string> others = all ? new List<string>() : SharedNow(reset, extras);
                int code;
                string problem = others.Count > 0 ? "" : Request("--remove-reset", 300000, out code);
                if (problem.Length > 0)
                {
                    foreach (string text in done) Log.Write("--uninstall: " + text);
                    MessageBox.Show("Removal incomplete. Keep the files and try again with the VPN disconnected. " + problem,
                        "SouthTray", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return 1;
                }
                done.Add(others.Count == 0 ? "SouthTray tasks removed and NordVPN settings returned." :
                    "Only this copy is removed. The tasks, their helper and what it keeps changed in NordVPN stay, because they may still be used by:\n   " + string.Join("\n   ", others.ToArray()) +
                    "\nRemoving the last copy removes them. To remove them now: SouthTray.exe --uninstall --all");
            }
            if (!complete)
            {
                MessageBox.Show(string.Join("\n", done.ToArray()), "SouthTray", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            }
            done.Add("OpenVPN, if SouthTray installed it, stays installed: remove it in Settings > Apps if you no longer need it.");
            if (Paths.Portable) done.Add(LeftOver(Paths.DataDirectory));
            else done.Add("Install-SouthTrayDev.ps1 -Uninstall removes the installed copy.");
            MessageBox.Show(string.Join("\n", done.ToArray()), "SouthTray", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }
        // SouthTray's own files in its folder: if nothing else is there, the folder can go; otherwise only these files. A
        // folder that could not be looked at whole is never called SouthTray's.
        const string OwnFiles = "^((Nord|South)Tray\\.exe|(Nord|South)Tray-admin\\.exe|settings\\.txt(\\.new)?|bypass-networks\\.txt(\\.[0-9a-f]{32})?(\\.new|\\.bak)?|bypass-networks-default\\.txt|route-choice\\.pending|(Nord|South)Tray\\.log(\\.new)?|nordvpn-load-.*\\.txt|README\\.txt|LICENSE\\.txt|(Nord|South)Tray-codesign\\.cer|(Nord|South)Tray\\.cat|(nord|south)tray-dump.*\\.txt)$";
        const string OwnOpenVpnFiles = "^(owner\\.id|session\\.dat|southtray-[0-9a-f]{32}\\.ovpn|(southtray|nordtray|next|preview)\\.ovpn|openvpn\\.log|openvpn-failed-restart\\.log|debug)(\\.new)?$";
        internal static string LeftOver(string folder)
        {
            List<string> mine = new List<string>(), other = new List<string>();
            try
            {
                Sort(folder, "", OwnFiles, mine, other);
                foreach (string d in Directory.GetDirectories(folder))
                {
                    string n = Path.GetFileName(d);
                    // a link leads somewhere else: not SouthTray's
                    if (!n.Equals("openvpn", StringComparison.OrdinalIgnoreCase) || (File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) { other.Add(n + "\\"); continue; }
                    Sort(d, n + "\\", OwnOpenVpnFiles, mine, other);
                    foreach (string below in Directory.GetDirectories(d)) other.Add(n + "\\" + Path.GetFileName(below) + "\\");
                }
            }
            catch (Exception ex) { return "SouthTray's settings and log are in " + folder + ". The folder could not be looked at completely (" + ex.Message + "): look at what it holds before you delete anything."; }
            if (other.Count == 0) return "SouthTray's settings and log are in " + folder + ": nothing else is in that folder, delete it to remove the rest.";
            return "SouthTray's files in " + folder + " (the folder holds other files too - keep those): " + string.Join(", ", mine.ToArray()) + ".";
        }
        static void Sort(string folder, string prefix, string own, List<string> mine, List<string> other)
        {
            foreach (string f in Directory.GetFiles(folder))
                (Regex.IsMatch(Path.GetFileName(f), own, RegexOptions.IgnoreCase) && (File.GetAttributes(f) & FileAttributes.ReparsePoint) == 0 ? mine : other).Add(prefix + Path.GetFileName(f));
        }
    }
}
