using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace SouthTray
{
    // The tasks run ResetPaths.AdminExe as the account that set them up, with its highest rights: that account needs
    // administrator rights. The copy lives in a folder only administrators can change.
    static class AdminSetup
    {
        public static void Note(string text) { try { SmallLog.Append(ResetPaths.SetupLog, text); } catch { } }
        static string Self { get { return Assembly.GetExecutingAssembly().Location; } }
        static string X(string s) { return System.Security.SecurityElement.Escape(s); }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool MoveFileEx(string from, string to, int flags);

        // deletes a file; one that is in use (the running helper itself, or the task running it) goes when Windows restarts -
        // under a name of its own, so that a helper installed again before that restart is not the one removed
        static void DeleteFile(string file)
        {
            if (!File.Exists(file)) return;
            try { File.Delete(file); Note("removed " + file); }
            catch (Exception ex)
            {
                string retired = file + "." + Guid.NewGuid().ToString("N") + ".old";
                try { File.Move(file, retired); }
                catch (Exception mex) { throw new IOException("Could not remove " + file + ": " + mex.Message, ex); }
                Note((MoveFileEx(retired, null, 4) ? "removed at the next restart of Windows (in use now): " : "no longer used, but it could not be removed: ") + retired);      // MOVEFILE_DELAY_UNTIL_REBOOT
            }
        }

        // the copy in Program Files. A running helper (the task, right now) cannot be overwritten, but it can be renamed.
        static void CopySelf()
        {
            if (ResetPaths.SamePath(Self, ResetPaths.AdminExe)) return;
            string staged = ResetPaths.AdminExe + "." + Guid.NewGuid().ToString("N");
            string backup = staged + ".old";
            try
            {
                File.Copy(Self, staged);
                string why;
                if (!Authenticode.SamePublisher(Self, staged, out why)) throw new InvalidOperationException("the copy of the helper is not the one that runs (" + why + ")");
                if (File.Exists(ResetPaths.AdminExe))
                {
                    File.Replace(staged, ResetPaths.AdminExe, backup);
                    DeleteFile(backup);
                }
                else File.Move(staged, ResetPaths.AdminExe);
            }
            finally { if (File.Exists(staged)) File.Delete(staged); }
        }

        // an on-demand task (no trigger) that runs the helper in Program Files with the given switch, as that account,
        // with its highest rights
        static string TaskXml(string sid, string description, string arguments, string timeLimit = "PT15M")
        {
            return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                "  <RegistrationInfo><Description>" + X(description) + "</Description></RegistrationInfo>\r\n" +
                "  <Principals><Principal id=\"Author\"><UserId>" + X(sid) + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
                "  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" +
                "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>" + timeLimit + "</ExecutionTimeLimit><Enabled>true</Enabled></Settings>\r\n" +
                "  <Actions Context=\"Author\"><Exec><Command>\"" + X(ResetPaths.AdminExe) + "\"</Command><Arguments>" + X(arguments) + "</Arguments></Exec></Actions>\r\n" +
                "</Task>\r\n";
        }

        // --setup-reset: the reset task. --setup-extras: the extras task (since 1.8 the two are set up apart: setting up the
        // way back for a stuck VPN changes nothing about NordVPN's extras). Both copy this helper. With both, the worse
        // result counts. --setup-block, or --with-block: the task that blocks traffic outside the tunnel (only when wanted).
        public static int Install(string sid, bool reset, bool extras, bool block)
        {
            if (!AccountId(sid)) { Note("setup: not an account id"); return 2; }
            // the record of changes is moved to its new name below: not while the extras task works with it
            if (!ServiceLock.Take(90000)) { Note("setup: not started - another change of NordVPN's services has been running for 90 seconds"); return 1; }
            try { return InstallLocked(sid, reset, extras, block); }
            finally { ServiceLock.Release(); }
        }
        static bool AccountId(string sid) { return Regex.IsMatch(sid, @"\AS-1-[0-9-]+\z"); }
        static int InstallLocked(string sid, bool reset, bool extras, bool block)
        {
            // tasks from before the new name (NordTray) are replaced together, whichever was asked for: both run the old helper
            bool oldReset = ResetTask.OldIn(ResetTask.Info), oldExtras = ExtrasTask.OldThere;
            int a = reset || oldReset ? InstallOne(sid, false) : 0, b = extras || oldExtras ? InstallOne(sid, true) : 0;
            int c = block ? InstallBlock(sid) : 0;
            if (a == 0 && b == 0) RemoveOld();
            return a != 0 ? a : b != 0 ? b : c;
        }
        static int InstallBlock(string sid)
        {
            try
            {
                HelperFolder.Check();
                TaskInfo i = BlockTask.Info;
                if (i.Lookup == TaskLookup.Inaccessible) { Note("setup: task " + ResetPaths.BlockTaskPath + " could not be read (" + i.Problem + ") - left alone"); return 9; }
                if (i.Lookup == TaskLookup.Found && !BlockTask.OursIn(i)) { Note("setup: CONFLICT: task " + ResetPaths.BlockTaskPath + " exists and runs \"" + i.Command + " " + i.Arguments + "\", not SouthTray's helper - left alone"); return 9; }
                if (i.Lookup == TaskLookup.Found && !i.For(sid)) { Note("setup: CONFLICT: task " + ResetPaths.BlockTaskPath + " was set up for another account (" + i.UserId + ") - left alone. That account can remove it, or an administrator in Task Scheduler"); return 9; }
                Directory.CreateDirectory(Path.Combine(ResetPaths.Dir, "logs"));
                CopySelf();
                // no time limit: it runs as long as the VPN is wanted, and ends by itself without SouthTray (BlockHolder)
                BlockTask.Register(TaskXml(sid, "SouthTray: blocks traffic outside the VPN tunnel while the VPN is wanted (\"Block traffic while the VPN is interrupted\" in SouthTray). Started on demand by SouthTray; it has no trigger of its own. Ending it releases the block.", "--block $(Arg0)", "PT0S"));
                Note("setup " + AppInfo.Version + " for " + sid + ": copied " + ResetPaths.AdminExe + "; task " + ResetPaths.BlockTaskPath + " registered");
                return 0;
            }
            catch (Exception ex) { Note("setup FAILED: " + ex.Message); return 1; }
        }
        // what an installation from before the new name leaves: its extras task, its helper, and its record of what it changed
        // in NordVPN (kept, under the new name)
        static void RemoveOld()
        {
            try
            {
                if (ExtrasTask.OldThere) { ExtrasTask.DeleteOld(); Note("removed task " + ResetPaths.TaskFolder + "\\" + OldNames.ExtrasTask + " (renamed)"); }
                if (ResetTask.OldIn(ResetTask.Info)) return;      // still needed
                if (NordExtras.Present(OldNames.StateFile))
                {
                    NordExtras.State(true);                       // throws for two records, or one that cannot be read: both stay
                    File.Move(OldNames.StateFile, NordExtras.StateFile);
                    Note("record of changes: now " + NordExtras.StateFile);
                }
                DeleteFile(OldNames.AdminExe);
            }
            catch (Exception ex) { Note("the old installation is not removed completely: " + ex.Message); }
        }
        static int InstallOne(string sid, bool extras)
        {
            try
            {
                HelperFolder.Check();
                if (!extras)
                {
                    // a task of that name that SouthTray did not set up is never replaced
                    TaskInfo info = ResetTask.Info;
                    ResetKind kind = ResetTask.KindOf(info);
                    if (kind == ResetKind.Foreign) { Note("setup: CONFLICT: task " + ResetPaths.TaskPath + " exists and runs \"" + info.Command + " " + info.Arguments + "\", not SouthTray's helper - left alone"); return 5; }
                    if (kind == ResetKind.Inaccessible) { Note("setup: task " + ResetPaths.TaskPath + " could not be read (" + info.Problem + ") - left alone"); return 5; }
                    if (kind != ResetKind.None && !info.For(sid)) { Note("setup: CONFLICT: task " + ResetPaths.TaskPath + " was set up for another account (" + info.UserId + ") - left alone. That account can remove it, or an administrator in Task Scheduler"); return 5; }
                    Directory.CreateDirectory(Path.Combine(ResetPaths.Dir, "logs"));
                    CopySelf();
                    ResetTask.Register(TaskXml(sid, "SouthTray: restarts the NordVPN service when the VPN is stuck and no traffic passes. Started on demand by SouthTray; it has no trigger of its own.", "--reset-service $(Arg0)"));
                    Note("setup " + AppInfo.Version + " for " + sid + ": copied " + ResetPaths.AdminExe + "; task " + ResetPaths.TaskPath + " registered" + (kind == ResetKind.None ? "" : " (replaced the one of an older version)"));
                    // what older versions used for the task, and that nothing uses any more (RunHidden.exe stays: other tools may use it)
                    DeleteFile(ResetPaths.LegacyExe);
                    DeleteFile(ResetPaths.LegacyScript);
                    return 0;
                }
                TaskInfo ex = ExtrasTask.Info;
                if (ex.Lookup == TaskLookup.Inaccessible) { Note("setup: task " + ResetPaths.ExtrasTaskPath + " could not be read (" + ex.Problem + ") - left alone"); return 6; }
                if (ex.Lookup == TaskLookup.Found && !ExtrasTask.OursIn(ex)) { Note("setup: CONFLICT: task " + ResetPaths.ExtrasTaskPath + " exists and runs \"" + ex.Command + " " + ex.Arguments + "\", not SouthTray's helper - left alone"); return 6; }
                if (ex.Lookup == TaskLookup.Found && !ex.For(sid)) { Note("setup: CONFLICT: task " + ResetPaths.ExtrasTaskPath + " was set up for another account (" + ex.UserId + ") - left alone. That account can remove it, or an administrator in Task Scheduler"); return 6; }
                Directory.CreateDirectory(Path.Combine(ResetPaths.Dir, "logs"));
                CopySelf();
                ExtrasTask.Register(TaskXml(sid, "SouthTray: keeps the NordVPN extras that are unticked in SouthTray off (Threat Protection, Dark Web Monitor, its updater, analytics), or gives them back. Started on demand by SouthTray with its wishes; it has no trigger of its own.", "--extras $(Arg0)"));
                Note("setup " + AppInfo.Version + " for " + sid + ": copied " + ResetPaths.AdminExe + "; task " + ResetPaths.ExtrasTaskPath + " registered");
                return 0;
            }
            catch (Exception ex) { Note("setup FAILED: " + ex.Message); return 1; }
        }

        // Gives back what SouthTray changed and removes the tasks and the helper. When something cannot be given back now
        // (NordVPN's settings, while its VPN is connected) or giving back fails, the helper and the record of what
        // SouthTray changed stay, so that removing again later finishes it: exit code 7.
        // One lock from giving back to the last file: a request that waits meanwhile finds its task gone and does nothing.
        public static int Remove()
        {
            if (!ServiceLock.Take(120000)) { Note("remove: not started - another change of NordVPN's services has been running for 2 minutes"); return 7; }
            try { return RemoveLocked(); }
            finally { ServiceLock.Release(); }
        }
        static int RemoveLocked()
        {
            try
            {
                TaskInfo info = ResetTask.Info;
                TaskInfo ex = ExtrasTask.Info, block = BlockTask.Info;
                ResetKind kind = ResetTask.KindOf(info);
                if (kind == ResetKind.Inaccessible || ex.Lookup == TaskLookup.Inaccessible || block.Lookup == TaskLookup.Inaccessible ||
                    (block.Lookup == TaskLookup.Found && !block.Parsed) ||
                    (ex.Lookup == TaskLookup.Found && !ex.Parsed))
                    throw new InvalidOperationException("Task definitions unavailable. Keeping the helper.");
                AdminExtras.Outcome back = AdminExtras.RestoreAll();
                if (back != AdminExtras.Outcome.Ok)
                {
                    Note("remove: NOT everything given back (" + back.ToString().ToLowerInvariant() + ") - the helper and " + NordExtras.StateFile + " stay; remove again " + (back == AdminExtras.Outcome.Deferred ? "while the VPN is off" : "later"));
                    return 7;
                }
                if (kind == ResetKind.Admin || kind == ResetKind.LegacyCopy || kind == ResetKind.LegacyScript) { ResetTask.Delete(); Note("removed task " + ResetPaths.TaskPath); }
                else Note("task " + ResetPaths.TaskPath + (kind == ResetKind.None ? " not there" : kind == ResetKind.Inaccessible ? " not readable (" + info.Problem + ") - left" : " left alone: not set up by SouthTray"));
                if (ExtrasTask.OursIn(ex)) { ExtrasTask.Delete(); Note("removed task " + ResetPaths.ExtrasTaskPath); }
                else if (ex.Lookup != TaskLookup.Missing) Note("task " + ResetPaths.ExtrasTaskPath + " left alone: " + (ex.Lookup == TaskLookup.Inaccessible ? "not readable" : "not set up by SouthTray"));
                if (BlockTask.OursIn(block)) { BlockTask.Delete(); System.Threading.Thread.Sleep(1000); Note("removed task " + ResetPaths.BlockTaskPath); }
                else if (block.Lookup != TaskLookup.Missing) Note("task " + ResetPaths.BlockTaskPath + " left alone: not set up by SouthTray");
                DeleteFile(ResetPaths.AdminExe);
                DeleteFile(OldNames.AdminExe);
                DeleteFile(ResetPaths.LegacyExe);
                DeleteFile(ResetPaths.LegacyScript);
                return 0;
            }
            catch (Exception ex) { Note("remove FAILED: " + ex.Message + " - the helper stays, remove again"); return 1; }
        }

        // OpenVPN through winget (which checks the installer's hash): core, both services, TAP-Windows6 and OpenSSL; not its
        // DCO driver - NordVPN uses the same driver (ovpn-dco) and must keep its own version -, not the GUI and its autostart.
        // winget installs the version its catalogue offers (2.6 or newer is needed; OpenVpnSetup.Check). Installed when the
        // program, its service or a TAP adapter is missing (with --force when the program is there: a repair). An account
        // without administrator rights goes into "OpenVPN Administrators", which the Interactive Service requires for a
        // config in SouthTray's folder - only once OpenVPN is usable. Exit: 0 ready, 7 ready after a new sign-in, 6
        // membership failed, 4 not usable.
        public static int InstallOpenVpn(string sid, bool admin)
        {
            try
            {
                if (!AccountId(sid)) { Note("OpenVPN: not an account id"); return 2; }
                OpenVpnSetup.Readiness before = OpenVpnSetup.Check(sid, admin, null);
                Note("OpenVPN: install requested for " + sid + (admin ? " (administrator)" : "") + "; " + (before.Installed ? "installed: " + OpenVpnSetup.Exe + " " + before.Version : "missing: " + before.Missing));
                if (!before.Installed)
                {
                    string problem, winget = Winget(out problem);
                    if (winget.Length == 0) { Note("OpenVPN: " + problem + ". Install or update \"App Installer\" from the Microsoft Store, or install OpenVPN from openvpn.net."); return 4; }
                    string args = "install --id " + OpenVpnSetup.WingetId + " --exact --source winget --scope machine --silent --disable-interactivity" +
                                  " --accept-package-agreements --accept-source-agreements" + (before.Exe ? " --force" : "") + " --override \"/qn /norestart ADDLOCAL=" + OpenVpnSetup.Features + "\"";
                    int code; string text;
                    bool finished = RunCaptured(winget, args, 15 * 60000, out code, out text);
                    Note("OpenVPN: winget " + (finished ? "exit code " + code : "did NOT finish within 15 minutes and was ended") + ": " + (text.Length > 600 ? "..." + text.Substring(text.Length - 600) : text));
                }
                int rc = 0;
                if (!admin && OpenVpnSetup.Check(sid, admin, null).Installed)
                {
                    int g = AddToOpenVpnAdministrators(sid);
                    Note("OpenVPN: " + sid + " added to \"" + OpenVpnSetup.AdminGroup + "\": " + (g == 0 ? "ok" : g == 1378 ? "already a member" : g == 2220 ? "FAILED: the group does not exist (OpenVPN's installer creates it)" : "FAILED, error " + g));
                    if (g != 0 && g != 1378) rc = 6;
                }
                OpenVpnSetup.Readiness after = OpenVpnSetup.Check(sid, admin, null);
                Note("OpenVPN: " + (after.Installed ? "installed: " + OpenVpnSetup.Exe + " " + after.Version : "NOT usable, missing: " + after.Missing) + (after.Installed && !admin ? "; the account " + (after.Authorized ? "may use it" : "may use it after signing out and in again") : ""));
                if (!after.Installed) return 4;
                if (rc != 0) return rc;
                return admin || before.Authorized ? 0 : 7;          // a membership added now counts from the next sign-in
            }
            catch (Exception ex) { Note("OpenVPN install FAILED: " + ex.Message); return 1; }
        }

        // winget.exe as it is started with administrator rights: from the App Installer package in Program Files\WindowsApps,
        // where only Windows installs, and signed by Microsoft. Not the entry in the account's own WindowsApps folder,
        // which that account can replace. "" with the reason when there is none.
        static string Winget(out string problem)
        {
            problem = "winget (App Installer) was not found";
            try
            {
                string apps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
                string package = NewestWinget(Directory.GetDirectories(apps, "Microsoft.DesktopAppInstaller_*"));
                string exe = package.Length == 0 ? "" : Path.Combine(package, "winget.exe");
                if (exe.Length == 0 || !File.Exists(exe)) return "";
                int code = Authenticode.Verify(exe);
                string by = Authenticode.Part(Authenticode.Signer(exe), "O");
                if (code != Authenticode.Valid || by != "Microsoft Corporation") { problem = exe + " is not signed by Microsoft (0x" + code.ToString("x8") + ", " + by + ") - not started"; return ""; }
                problem = "";
                return exe;
            }
            catch (Exception ex) { problem = "winget could not be checked (" + ex.Message + ")"; return ""; }
        }
        // the newest App Installer package among these folders, by Microsoft's package id ("" when there is none)
        internal static string NewestWinget(string[] folders)
        {
            string best = ""; Version bestV = null;
            foreach (string f in folders)
            {
                Match m = Regex.Match(Path.GetFileName(f), @"\AMicrosoft\.DesktopAppInstaller_(\d+(?:\.\d+){1,3})_(?:x64|arm64)__8wekyb3d8bbwe\z");
                Version v;
                if (m.Success && Version.TryParse(m.Groups[1].Value, out v) && (bestV == null || v > bestV)) { best = f; bestV = v; }
            }
            return best;
        }

        // runs a program, reads both of its outputs as they come (neither can fill up and stall it), and ends it after
        // the time; the text is reduced to printable characters
        static bool RunCaptured(string exe, string args, int timeoutMs, out int code, out string text)
        {
            ProcessStartInfo si = new ProcessStartInfo(exe, args);
            si.UseShellExecute = false; si.CreateNoWindow = true; si.RedirectStandardOutput = true; si.RedirectStandardError = true;
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            object gate = new object();
            code = -1;
            using (Process p = new Process())
            {
                p.StartInfo = si;
                p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (gate) { if (sb.Length < 200000) sb.Append(e.Data).Append(' '); } };
                p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (gate) { if (sb.Length < 200000) sb.Append(e.Data).Append(' '); } };
                p.Start(); p.BeginOutputReadLine(); p.BeginErrorReadLine();
                bool done = p.WaitForExit(timeoutMs);
                if (!done) { try { p.Kill(); } catch { } p.WaitForExit(5000); }
                else { p.WaitForExit(); code = p.ExitCode; }          // the second wait lets the output events finish
                lock (gate) text = Regex.Replace(Regex.Replace(sb.ToString(), "[^\\x20-\\x7E]+", " "), " {2,}", " ").Trim();
                return done;
            }
        }

        // by account id, without net.exe: works for local and domain accounts alike. 0 ok, 1378 already a member.
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern int NetLocalGroupAddMembers(string server, string group, int level, IntPtr[] members, int count);
        static int AddToOpenVpnAdministrators(string sid)
        {
            System.Security.Principal.SecurityIdentifier s = new System.Security.Principal.SecurityIdentifier(sid);
            byte[] bin = new byte[s.BinaryLength]; s.GetBinaryForm(bin, 0);
            GCHandle h = GCHandle.Alloc(bin, GCHandleType.Pinned);
            try { return NetLocalGroupAddMembers(null, OpenVpnSetup.AdminGroup, 0, new IntPtr[] { h.AddrOfPinnedObject() }, 1); }      // LOCALGROUP_MEMBERS_INFO_0: one SID pointer each
            finally { h.Free(); }
        }
    }
}
