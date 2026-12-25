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
                string helper = Helper(arguments.StartsWith("--remove-reset"));
                if (helper.Length == 0) return ResetPaths.AdminName + " is missing next to " + Paths.Self + " (it belongs to SouthTray: copy both files)";
                string why;
                if (!ResetPaths.SamePath(helper, ResetPaths.InstalledHelper) && !Authenticode.SamePublisher(Paths.Self, helper, out why))
                {
                    Log.Write("helper NOT started with administrator rights: " + why);
                    return ResetPaths.AdminName + " next to SouthTray is not the one of this SouthTray (" + why + ") - not started";
                }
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
                ready = kind == ResetKind.Admin && ResetTask.TakesId(info) && info.ReadyForCurrentUser();
                if (kind == ResetKind.LegacyCopy) outdated = "it runs NordTray-reset.exe, a copy of an older version";
                else if (kind == ResetKind.LegacyScript) outdated = "it runs Reset-NordVpnService.ps1 (set up by an older installer)";
                else if (kind == ResetKind.Admin)
                {
                    string v = "";
                    try { v = FileVersionInfo.GetVersionInfo(ResetTask.OldIn(info) ? OldNames.AdminExe : ResetPaths.AdminExe).FileVersion ?? ""; } catch { }
                    if (v.Length == 0) ready = false;
                    else if (!info.ReadyForCurrentUser())
                    {
                        ready = false;
                        outdated = "the task requires this Windows account and highest available privileges";
                    }
                    else if (ResetTask.OldIn(info)) outdated = "it was set up by NordTray, as SouthTray was called before";
                    else if (!ResetTask.TakesId(info)) outdated = "it was set up by an older version";
                }
            }
            catch (Exception ex)
            {
                ready = CheckedOurs = false;
                problem = "Cannot verify the reset task. " + ex.Message;
            }
        }

        // What the installed helper can do (AppInfo.HelperLevel): since 1.8 its product version says so ("helper-level 5").
        // Helpers of 1.7 carry no level; there the patterns their wishes are checked with are in the file as text: "ana"
        // (level 1, extras with analytics), "vp=" (2, the protocol), the tunnel check's log text (3). Read again only when
        // the file changes.
        static DateTime helperTime; static long helperLength = -1; static int helperLevel;
        public static int HelperLevel()
        {
            try
            {
                FileInfo fi = new FileInfo(ResetPaths.InstalledHelper);
                if (!fi.Exists) return 0;
                lock (typeof(ResetSetup))
                {
                    if (fi.LastWriteTimeUtc == helperTime && fi.Length == helperLength) return helperLevel;
                    int level = 0;
                    Match m = Regex.Match(FileVersionInfo.GetVersionInfo(fi.FullName).ProductVersion ?? "", "helper-level (\\d+)");
                    if (m.Success) level = int.Parse(m.Groups[1].Value);
                    else
                    {
                        byte[] bytes = File.ReadAllBytes(fi.FullName);
                        level = Has(bytes, "tunnel check: NordLynx and OpenVPN adapters") ? 3 : Has(bytes, ",vp=(a|nl|ou|ot)") ? 2 : Has(bytes, "|ana)=[01]") ? 1 : 0;
                    }
                    helperTime = fi.LastWriteTimeUtc; helperLength = fi.Length; helperLevel = level;
                    return level;
                }
            }
            catch { return 0; }
        }
        static bool Has(byte[] bytes, string token)
        {
            byte[] t = Encoding.Unicode.GetBytes(token);
            for (int i = 0; i + t.Length <= bytes.Length; i++)
            {
                int k = 0;
                while (k < t.Length && bytes[i + k] == t[k]) k++;
                if (k == t.Length) return true;
            }
            return false;
        }
        public static string HelperText()
        {
            int l = HelperLevel();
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

        // --uninstall, normal rights: ends the tray, removes its autostart entry and (with administrator rights) the task.
        public static int Uninstall()
        {
            if (!Nord.TakeAppControl(0))
            {
                MessageBox.Show("A SouthTray action is running. Let it finish before uninstalling.", "SouthTray");
                return 1;
            }
            try { return RemoveWhileIdle(); }
            finally { Nord.ReleaseAppControl(); }
        }

        static int RemoveWhileIdle()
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
            ResetKind kind = ResetTask.Kind;
            if (kind == ResetKind.Inaccessible || ExtrasTask.Info.Lookup != TaskLookup.Missing || File.Exists(NordExtras.StateFile) ||
                kind == ResetKind.Admin || kind == ResetKind.LegacyCopy || kind == ResetKind.LegacyScript || File.Exists(ResetPaths.InstalledHelper) || File.Exists(ResetPaths.LegacyExe))
            {
                int code;
                string problem = Request("--remove-reset", 300000, out code);
                if (problem.Length > 0)
                {
                    MessageBox.Show("Removal incomplete. Keep the files and try again with the VPN disconnected. " + problem,
                        "SouthTray", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return 1;
                }
                done.Add("SouthTray tasks removed and NordVPN settings returned.");
            }
            if (!complete)
            {
                MessageBox.Show(string.Join("\n", done.ToArray()), "SouthTray", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            }
            done.Add("OpenVPN, if SouthTray installed it, stays installed: remove it in Settings > Apps if you no longer need it.");
            if (Paths.Portable) done.Add(LeftOver());
            else done.Add("Install-SouthTrayDev.ps1 -Uninstall removes the installed copy.");
            MessageBox.Show(string.Join("\n", done.ToArray()), "SouthTray", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }
        // SouthTray's own files in its folder: if nothing else is there, the folder can go; otherwise only these files
        static string LeftOver()
        {
            List<string> mine = new List<string>(), other = new List<string>();
            try
            {
                foreach (string f in Directory.GetFiles(Paths.DataDirectory))
                {
                    string n = Path.GetFileName(f);
                    bool own = Regex.IsMatch(n, "^((Nord|South)Tray\\.exe|(Nord|South)Tray-admin\\.exe|settings\\.txt(\\.new)?|bypass-networks\\.txt(\\.new)?|bypass-networks-default\\.txt|(Nord|South)Tray\\.log.*|nordvpn-load-.*\\.txt|README\\.txt|LICENSE\\.txt|(Nord|South)Tray-codesign\\.cer|(Nord|South)Tray\\.cat|(nord|south)tray-dump.*\\.txt)$", RegexOptions.IgnoreCase);
                    (own ? mine : other).Add(n);
                }
                foreach (string d in Directory.GetDirectories(Paths.DataDirectory)) (Path.GetFileName(d).Equals("openvpn", StringComparison.OrdinalIgnoreCase) ? mine : other).Add(Path.GetFileName(d) + "\\");
            }
            catch { }
            if (other.Count == 0) return "SouthTray's settings and log are in " + Paths.DataDirectory + ": nothing else is in that folder, delete it to remove the rest.";
            return "SouthTray's files in " + Paths.DataDirectory + " (the folder holds other files too - keep those): " + string.Join(", ", mine.ToArray()) + ".";
        }
    }
}
