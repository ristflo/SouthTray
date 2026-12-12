// SouthTray-admin.exe - the part of SouthTray that runs with administrator rights, and nothing else: no window, no
// credentials. SouthTray.exe starts it (one UAC prompt) for set-up, and two scheduled tasks run it on demand: one
// restarts NordVPN's service when the VPN is stuck, the other keeps the NordVPN extras the user unticked off.
//
//   --reset-service [<id>]       restart NordVPN's service (task "Reset NordVPN connection")
//   --extras <wishes>            keep NordVPN's extras off or let them run, e.g. "tp=0,dwm=0,upd=1,ana=0,id=0123abcd"
//                                (task "SouthTray extras"; see NordExtras in Shared.cs)
//   --extras-off                 all of them off (by hand only; no installer does this since 1.8)
//   --extras-on                  give back everything SouthTray changed (also part of --remove-reset)
//   --setup-reset <sid>          copy this exe to C:\Program Files\WindowsOptimization and register the reset task for that account
//   --setup-reset <sid> --with-extras   both tasks (the tray brings an existing extras task up to date with the reset task)
//   --setup-extras <sid>         the same copy, and the extras task for that account (asked for when an extra is first unticked)
//   --remove-reset               give back what SouthTray changed, remove the tasks and the files again
//   --install-openvpn <sid> <0|1>   install or repair OpenVPN through winget; 0: also put the account into "OpenVPN Administrators"
//   --update-nordvpn             install the newest NordVPN from NordVPN's update feed (checked: hosts, size, hash, signature)
//
// Exit codes: 0 done (or nothing to do, or left for later and said so in the log), 1 failed, 2 not understood,
// 3 partly done, 4 OpenVPN not usable, 5 a reset task of someone else, 6 an extras task of someone else (or a failed
// group membership), 7 done, but something waits (a new sign-in, or NordVPN's settings while the VPN is connected).
// Every request of the tray carries an id; its last log line ends with "(id <id>, <outcome>)".
//
// Built together with SouthTray.exe by Build-SouthTrayPortable.ps1 (Shared.cs + this file).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;

[assembly: AssemblyTitle("SouthTray-admin")]
[assembly: AssemblyDescription("SouthTray helper with administrator rights: restarts the NordVPN service, sets up its tasks, installs OpenVPN")]
// read by the tray (ResetSetup.HelperLevel) without starting this exe
[assembly: AssemblyInformationalVersion(SouthTray.AppInfo.FileVersion + " " + SouthTray.AppInfo.HelperLevelText)]

namespace SouthTray
{
    static class AdminProgram
    {
        static int Main(string[] args)
        {
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e) { AdminSetup.Note("unexpected error: " + e.ExceptionObject); };
            if (args.Length >= 1 && args[0] == "--reset-service") return ServiceReset.Run(args.Length >= 2 && RequestId.Valid(args[1]) ? args[1] : null);
            if (args.Length >= 2 && args[0] == "--setup-reset") return AdminSetup.Install(args[1], true, args.Length >= 3 && args[2] == "--with-extras");
            if (args.Length >= 2 && args[0] == "--setup-extras") return AdminSetup.Install(args[1], false, true);
            if (args.Length >= 1 && args[0] == "--remove-reset") return AdminSetup.Remove();
            if (args.Length >= 3 && args[0] == "--install-openvpn") return AdminSetup.InstallOpenVpn(args[1], args[2] == "1");
            if (args.Length >= 2 && args[0] == "--extras") return AdminExtras.Wishes(args[1]);
            if (args.Length >= 1 && args[0] == "--extras-off") return AdminExtras.Off();
            if (args.Length >= 1 && args[0] == "--extras-on") return AdminExtras.On() == AdminExtras.Outcome.Ok ? 0 : 7;
            if (args.Length >= 1 && args[0] == "--update-nordvpn") return AdminUpdate.Run();
            return 2;
        }
    }

    // One change of NordVPN's services at a time, across the two tasks and every direct start of this helper: the reset,
    // the extras and an update each hold this lock while they work.
    static class ServiceLock
    {
        static readonly Mutex gate = new Mutex(false, OldNames.ServiceLock);
        public static bool Take(int timeoutMs)
        {
            try { return gate.WaitOne(timeoutMs); }
            catch (AbandonedMutexException) { return true; }
        }
        public static void Release() { try { gate.ReleaseMutex(); } catch { } }
    }

    // ------------------------------------------------------------------ the tasks and OpenVPN, set up from here
    // The tasks run ResetPaths.AdminExe as the account that set them up, with its highest rights: that account needs
    // administrator rights. The copy lives in a folder only administrators can change.
    static class AdminSetup
    {
        public static void Note(string text) { try { SmallLog.Append(ResetPaths.SetupLog, text); } catch { } }
        static string Self { get { return Assembly.GetExecutingAssembly().Location; } }
        static string X(string s) { return System.Security.SecurityElement.Escape(s); }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool MoveFileEx(string from, string to, int flags);

        // deletes a file; one that is in use (the running helper itself, or the task running it) goes when Windows restarts
        static void DeleteFile(string file)
        {
            if (!File.Exists(file)) return;
            try { File.Delete(file); Note("removed " + file); }
            catch (Exception ex)
            {
                if (MoveFileEx(file, null, 4)) Note("removed at the next restart of Windows (in use now): " + file);      // MOVEFILE_DELAY_UNTIL_REBOOT
                else Note("NOT removed: " + file + ": " + ex.Message);
            }
        }

        // the copy in Program Files. A running helper (the task, right now) cannot be overwritten, but it can be renamed.
        static void CopySelf()
        {
            if (ResetPaths.SamePath(Self, ResetPaths.AdminExe)) return;
            try { File.Copy(Self, ResetPaths.AdminExe, true); return; }
            catch (IOException) { if (!File.Exists(ResetPaths.AdminExe)) throw; }
            string old = ResetPaths.AdminExe + ".old";
            if (File.Exists(old)) DeleteFile(old);
            File.Move(ResetPaths.AdminExe, old);
            File.Copy(Self, ResetPaths.AdminExe, true);
            DeleteFile(old);
        }

        // an on-demand task (no trigger) that runs the helper in Program Files with the given switch, as that account,
        // with its highest rights
        static string TaskXml(string sid, string description, string arguments)
        {
            return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                "  <RegistrationInfo><Description>" + X(description) + "</Description></RegistrationInfo>\r\n" +
                "  <Principals><Principal id=\"Author\"><UserId>" + X(sid) + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
                "  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" +
                "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT5M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>\r\n" +
                "  <Actions Context=\"Author\"><Exec><Command>\"" + X(ResetPaths.AdminExe) + "\"</Command><Arguments>" + X(arguments) + "</Arguments></Exec></Actions>\r\n" +
                "</Task>\r\n";
        }

        // --setup-reset: the reset task. --setup-extras: the extras task (since 1.8 the two are set up apart: setting up the
        // way back for a stuck VPN changes nothing about NordVPN's extras). Both copy this helper. With both, the worse
        // result counts.
        public static int Install(string sid, bool reset, bool extras)
        {
            if (!Regex.IsMatch(sid, "^S-1-[0-9-]+$")) { Note("setup: not an account id: " + sid); return 2; }
            // tasks from before the new name (NordTray) are replaced together, whichever was asked for: both run the old helper
            bool oldReset = ResetTask.OldIn(ResetTask.Info), oldExtras = ExtrasTask.OldThere;
            int a = reset || oldReset ? InstallOne(sid, false) : 0, b = extras || oldExtras ? InstallOne(sid, true) : 0;
            if (a == 0 && b == 0) RemoveOld();
            return a != 0 ? a : b;
        }
        // what an installation from before the new name leaves: its extras task, its helper, and its record of what it changed
        // in NordVPN (kept, under the new name)
        static void RemoveOld()
        {
            try
            {
                if (ExtrasTask.OldThere) { ExtrasTask.DeleteOld(); Note("removed task " + ResetPaths.TaskFolder + "\\" + OldNames.ExtrasTask + " (renamed)"); }
                if (ResetTask.OldIn(ResetTask.Info)) return;      // still needed
                if (File.Exists(OldNames.StateFile))
                {
                    if (!File.Exists(NordExtras.StateFile)) { File.Move(OldNames.StateFile, NordExtras.StateFile); Note("record of changes: now " + NordExtras.StateFile); }
                    else DeleteFile(OldNames.StateFile);          // State() reads the new one, which was made from it
                }
                DeleteFile(OldNames.AdminExe);
            }
            catch (Exception ex) { Note("the old installation is not removed completely: " + ex.Message); }
        }
        static int InstallOne(string sid, bool extras)
        {
            try
            {
                if (!extras)
                {
                    // a task of that name that SouthTray did not set up is never replaced
                    TaskInfo info = ResetTask.Info;
                    ResetKind kind = ResetTask.KindOf(info);
                    if (kind == ResetKind.Foreign) { Note("setup: CONFLICT: task " + ResetPaths.TaskPath + " exists and runs \"" + info.Command + " " + info.Arguments + "\", not SouthTray's helper - left alone"); return 5; }
                    if (kind == ResetKind.Inaccessible) { Note("setup: task " + ResetPaths.TaskPath + " could not be read (" + info.Problem + ") - left alone"); return 5; }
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
        public static int Remove()
        {
            try
            {
                TaskInfo info = ResetTask.Info;
                ResetKind kind = ResetTask.KindOf(info);
                if (kind == ResetKind.Admin || kind == ResetKind.LegacyCopy || kind == ResetKind.LegacyScript) { ResetTask.Delete(); Note("removed task " + ResetPaths.TaskPath); }
                else Note("task " + ResetPaths.TaskPath + (kind == ResetKind.None ? " not there" : kind == ResetKind.Inaccessible ? " not readable (" + info.Problem + ") - left" : " left alone: not set up by SouthTray"));
                TaskInfo ex = ExtrasTask.Info;
                if (ExtrasTask.OursIn(ex)) { ExtrasTask.Delete(); Note("removed task " + ResetPaths.ExtrasTaskPath); }
                else if (ex.Lookup != TaskLookup.Missing) Note("task " + ResetPaths.ExtrasTaskPath + " left alone: " + (ex.Lookup == TaskLookup.Inaccessible ? "not readable" : "not set up by SouthTray"));
                // the services SouthTray disabled (the updater, Threat Protection) get their start type back - without
                // SouthTray nothing else would look for NordVPN updates -, the data consent, the switches and the protocol
                AdminExtras.Outcome back = AdminExtras.On();
                if (back != AdminExtras.Outcome.Ok)
                {
                    Note("remove: NOT everything given back (" + back.ToString().ToLowerInvariant() + ") - the helper and " + NordExtras.StateFile + " stay; remove again " + (back == AdminExtras.Outcome.Deferred ? "while the VPN is off" : "later"));
                    return 7;
                }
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
        // config in SouthTray's folder. Exit: 0 ready, 7 ready after a new sign-in, 6 membership failed, 4 not usable.
        public static int InstallOpenVpn(string sid, bool admin)
        {
            try
            {
                if (!Regex.IsMatch(sid, "^S-1-[0-9-]+$")) { Note("OpenVPN: not an account id: " + sid); return 2; }
                OpenVpnSetup.Readiness before = OpenVpnSetup.Check(sid, admin, null);
                Note("OpenVPN: install requested for " + sid + (admin ? " (administrator)" : "") + "; " + (before.Installed ? "installed: " + OpenVpnSetup.Exe + " " + before.Version : "missing: " + before.Missing));
                if (!before.Installed)
                {
                    // only winget's own place: a bare "winget.exe" would be looked for in the folder of this exe first
                    string winget = Environment.ExpandEnvironmentVariables("%LOCALAPPDATA%\\Microsoft\\WindowsApps\\winget.exe");
                    if (!File.Exists(winget)) { Note("OpenVPN: winget was not found (" + winget + "). Install \"App Installer\" from the Microsoft Store, or OpenVPN from openvpn.net."); return 4; }
                    string args = "install --id " + OpenVpnSetup.WingetId + " --exact --source winget --scope machine --silent --disable-interactivity" +
                                  " --accept-package-agreements --accept-source-agreements" + (before.Exe ? " --force" : "") + " --override \"/qn /norestart ADDLOCAL=" + OpenVpnSetup.Features + "\"";
                    int code; string text;
                    bool finished = RunCaptured(winget, args, 15 * 60000, out code, out text);
                    Note("OpenVPN: winget " + (finished ? "exit code " + code : "did NOT finish within 15 minutes and was ended") + ": " + (text.Length > 600 ? "..." + text.Substring(text.Length - 600) : text));
                }
                int rc = 0;
                if (!admin)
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

    // ------------------------------------------------------------------ restarting NordVPN's service (run by the task)
    // The same steps as Reset-NordVpnService.ps1 (which stays for running by hand), and the same log. The reset's last
    // line starts with "finished" - with the request's id: "finished (id <id>, ok|failed): ...", so that the tray takes
    // the line of its own request only.
    static class ServiceReset
    {
        const string Service = "nordvpn-service";

        static string prefix = "";      // "" for the reset; "extras: " while NordVPN's settings are changed
        static void Add(string text) { try { SmallLog.Append(ResetPaths.ResetLog, prefix + text); } catch { } }

        static NetworkInterface Tunnel()
        {
            foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces()) if (n.Name.StartsWith("NordLynx", StringComparison.OrdinalIgnoreCase)) return n;
            return null;
        }
        static bool HasGateway(NetworkInterface n)
        {
            try { foreach (GatewayIPAddressInformation g in n.GetIPProperties().GatewayAddresses) if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) return true; } catch { }
            return false;
        }
        // NordVPN's tunnel is connected - the same rule as the tray's (Nord.GetState): its NordLynx adapter is up with a
        // default route or DNS servers, or its OpenVPN adapter ("TAP-NordVPN Windows Adapter") is up. When the adapters
        // cannot be read, it counts as connected: then nothing that would interrupt it is done.
        public static bool TunnelConnected()
        {
            try
            {
                foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string d = n.Description ?? "";
                    bool lynx = n.Name.StartsWith("NordLynx", StringComparison.OrdinalIgnoreCase) || d.IndexOf("NordLynx", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool tap = !lynx && d.IndexOf("NordVPN", StringComparison.OrdinalIgnoreCase) >= 0;
                    if ((!lynx && !tap) || n.OperationalStatus != OperationalStatus.Up) continue;
                    if (tap || HasGateway(n) || HasDns(n)) return true;
                }
                return false;
            }
            catch { return true; }
        }
        static bool HasDns(NetworkInterface n)
        {
            try { foreach (IPAddress a in n.GetIPProperties().DnsAddresses) if (a.AddressFamily == AddressFamily.InterNetwork) return true; } catch { }
            return false;
        }
        static string TunnelText()
        {
            NetworkInterface t = Tunnel();
            if (t == null) return "tunnel adapter gone";
            return "tunnel adapter " + t.OperationalStatus + ", default route into the tunnel: " + (HasGateway(t) ? "yes" : "no");
        }

        static bool Traffic()
        {
            foreach (string h in new string[] { "www.microsoft.com", "api.nordvpn.com", "www.cloudflare.com" })
            {
                try
                {
                    using (TcpClient c = new TcpClient())
                    {
                        IAsyncResult ar = c.BeginConnect(h, 443, null, null);
                        if (ar.AsyncWaitHandle.WaitOne(3000) && c.Connected) return true;
                    }
                }
                catch { }
            }
            return false;
        }
        static bool WaitTraffic(int seconds)
        {
            DateTime end = DateTime.Now.AddSeconds(seconds);
            while (DateTime.Now < end) { if (Traffic()) return true; Thread.Sleep(2000); }
            return Traffic();
        }
        static bool WaitStatus(System.ServiceProcess.ServiceController sc, System.ServiceProcess.ServiceControllerStatus wanted, int seconds)
        {
            try { sc.WaitForStatus(wanted, TimeSpan.FromSeconds(seconds)); } catch { }
            sc.Refresh(); return sc.Status == wanted;
        }
        static bool Physical(NetworkInterface n)
        {
            if (n.NetworkInterfaceType != NetworkInterfaceType.Ethernet && n.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 && n.NetworkInterfaceType != NetworkInterfaceType.GigabitEthernet) return false;
            return !Regex.IsMatch(n.Name + " " + n.Description, "(?i)NordLynx|virtual|hyper-v|vethernet|tap-|wireguard|loopback|vpn|bluetooth");
        }

        // --reset-service [id]: the reset, one service change at a time (see ServiceLock)
        public static int Run(string id)
        {
            string tag = id == null ? "" : " (id " + id + ", {0})";
            if (!ServiceLock.Take(4 * 60000))
            {
                Add("finished" + string.Format(tag, "failed") + ": not started - another change of NordVPN's services has been running for 4 minutes");
                return 1;
            }
            try
            {
                Result r = Restart(null, null);
                Add("finished" + string.Format(tag, r.Ok ? "ok" : "failed") + ": " + r.Text);
                return r.Ok ? 0 : 1;
            }
            finally { ServiceLock.Release(); }
        }

        public sealed class Result
        {
            public bool Stopped, Running, Traffic, ChangeFailed;
            public string Text = "", Change = "";
            public bool Ok { get { return Running && Traffic && !ChangeFailed; } }
        }

        // Stops nordvpn-service, runs whileStopped (if it really stopped), starts it again and checks the traffic.
        // label null: the reset (the caller writes its "finished" line). Otherwise every line starts with "<label>: "
        // and the last one is "<label>: done: ...", so that it is never taken for the end of a reset. A failure of
        // whileStopped is in the result (ChangeFailed, Change), and the service is started again all the same.
        // The caller holds ServiceLock.
        public static Result Restart(string label, Action whileStopped)
        {
            prefix = label == null ? "" : label + ": ";
            Result res = new Result();
            using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(Service))
            {
                string before; try { before = sc.Status.ToString(); } catch { before = "missing"; }
                Add((label == null ? "reset requested" : "restart of the service") + " (SouthTray " + AppInfo.Version + "); before: service " + before + ", " + TunnelText());
                try
                {
                    // 1. the window app: in that state it cannot sign in and only gets in the way
                    foreach (Process p in Process.GetProcessesByName("NordVPN")) { try { p.Kill(); Add("NordVPN app ended"); } catch { } finally { p.Dispose(); } }
                    // 2. stop the service: that removes the tunnel with its routes and DNS servers
                    sc.Refresh();
                    if (sc.Status != System.ServiceProcess.ServiceControllerStatus.Stopped)
                    {
                        try { sc.Stop(); } catch { }
                        if (!WaitStatus(sc, System.ServiceProcess.ServiceControllerStatus.Stopped, 25))
                        {
                            int pid = ServiceApi.ServicePid(Service);
                            if (pid > 0) { try { using (Process p = Process.GetProcessById(pid)) p.Kill(); Add("service did not stop within 25 s - its process " + pid + " was ended"); } catch { } }
                            WaitStatus(sc, System.ServiceProcess.ServiceControllerStatus.Stopped, 10);
                        }
                    }
                    Thread.Sleep(1000);
                    sc.Refresh(); Add("service " + sc.Status + ", " + TunnelText());
                    res.Stopped = sc.Status == System.ServiceProcess.ServiceControllerStatus.Stopped;
                    if (whileStopped != null)
                    {
                        if (!res.Stopped) { res.ChangeFailed = true; res.Change = "the service did not stop: nothing changed"; Add(res.Change); }
                        else { try { whileStopped(); } catch (Exception ex) { res.ChangeFailed = true; res.Change = ex.Message; Add("change while stopped FAILED: " + ex.Message); } }
                    }
                    // 3. start it again
                    if (sc.Status != System.ServiceProcess.ServiceControllerStatus.Running) sc.Start();
                    res.Running = WaitStatus(sc, System.ServiceProcess.ServiceControllerStatus.Running, 30);
                    // 4. the network itself: a connection attempt that went wrong can leave the adapter without address and gateway
                    bool traffic = WaitTraffic(20);
                    if (!traffic)
                    {
                        int routes = 0;
                        foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces()) if (n.OperationalStatus == OperationalStatus.Up && HasGateway(n)) routes++;
                        Add("no traffic 20 s after the restart; default routes: " + routes);
                        if (routes == 0)
                        {
                            foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
                            {
                                bool dhcp = false;
                                try { dhcp = n.OperationalStatus == OperationalStatus.Up && Physical(n) && n.GetIPProperties().GetIPv4Properties().IsDhcpEnabled; } catch { }
                                if (!dhcp) continue;
                                ProcessStartInfo si = new ProcessStartInfo(ResetPaths.SystemTool("ipconfig.exe"), "/renew \"" + n.Name + "\"");
                                si.UseShellExecute = false; si.CreateNoWindow = true;
                                using (Process p = Process.Start(si)) { if (!p.WaitForExit(30000)) { try { p.Kill(); } catch { } } }
                                Add("asked for a new DHCP lease on \"" + n.Name + "\"");
                            }
                            traffic = WaitTraffic(25);
                        }
                    }
                    res.Traffic = traffic;
                    sc.Refresh();
                    res.Text = "service " + sc.Status + ", " + TunnelText() + ", traffic passes: " + (traffic ? "yes" : "NO");
                    if (label != null) Add("done: " + res.Text);
                    return res;
                }
                catch (Exception ex) { res.Text = "error: " + ex.Message; if (label != null) Add("done with an error: " + ex.Message); return res; }
                finally { prefix = ""; }
            }
        }
    }

    // ------------------------------------------------------------------ NordVPN's extras (task "SouthTray extras")
    // Each extra that SouthTray is to keep off (see NordExtras in Shared.cs):
    //   1. its service (Threat Protection, the updater): disabled first (so that nothing starts it again), then stopped;
    //      its processes are ended only if it does not stop within 20 s. The start type before is remembered.
    //   2. its switches in NordVPN's settings (Threat Protection and its parts with CyberSec, Dark Web Monitor): set to
    //      off while nordvpn-service is stopped - the same restart as the reset -, each one that was on remembered. Not
    //      while NordVPN's tunnel is connected (deferred: SouthTray asks again when the VPN is off).
    // Each extra that may run again: its service gets its start type back and its switches are switched on again - only
    // what SouthTray had changed.
    // The last line in setup-southtray.log is "<date> <time>  extras finished (id <id>, <outcome>): ...", which SouthTray waits for.
    static class AdminExtras
    {
        public enum Outcome { Ok, Deferred, Partial, Failed }
        static void Note(string text) { AdminSetup.Note("extras: " + text); }
        static void Finish(string id, Outcome o, string text)
        {
            AdminSetup.Note("extras finished" + (id != null ? " (id " + id + ", " + o.ToString().ToLowerInvariant() + ")" : o == Outcome.Failed ? " with an error" : "") + ": " + text);
        }
        static int Code(Outcome o) { return o == Outcome.Ok || o == Outcome.Deferred ? 0 : o == Outcome.Partial ? 3 : 1; }

        // --extras <wishes>: what the tray wants, e.g. "tp=0,dwm=0,upd=1,ana=0,vp=a,id=0123abcd"
        public static int Wishes(string text)
        {
            Extra off, on; string protocol, id;
            if (!NordExtras.ParseWishes(text, out off, out on, out protocol, out id)) { Finish(null, Outcome.Failed, "not understood: \"" + text + "\""); return 2; }
            return Apply(off, on, protocol, id);
        }
        public static int Off() { return Apply(Extra.All, Extra.None, null, null); }     // --extras-off (by hand)

        // SouthTray reads this text from the helper file of 1.7 (see ResetSetup.HelperLevel): a helper with it recognizes
        // NordVPN's OpenVPN tunnel too (ServiceReset.TunnelConnected) and never restarts the service under a connected VPN
        const string TunnelCheckMarker = "tunnel check: NordLynx and OpenVPN adapters";
        static int Apply(Extra off, Extra on, string protocol, string id)
        {
            if (!ServiceLock.Take(4 * 60000)) { Finish(id, Outcome.Failed, "not started - another change of NordVPN's services has been running for 4 minutes"); return 1; }
            List<string> done = new List<string>();
            Outcome outcome = Outcome.Ok;
            try
            {
                Note("wanted off: " + (off == Extra.None ? "nothing" : NordExtras.Names(off)) + (on == Extra.None ? "" : "; may run: " + NordExtras.Names(on)) + "; protocol: " + (protocol == null ? "unchanged" : NordExtras.ProtocolName(protocol)) +
                     "; " + TunnelCheckMarker + ": " + (ServiceReset.TunnelConnected() ? "connected" : "not connected"));
                Step(done, ref outcome, delegate
                {
                    if ((off & Extra.ThreatProtection) != 0) { if (Stop(NordExtras.TpService, NordExtras.TpProcesses)) done.Add("Threat Protection service off"); }
                    else if ((on & Extra.ThreatProtection) != 0 && GiveBack(NordExtras.TpService)) done.Add("Threat Protection service given back");
                });
                Step(done, ref outcome, delegate
                {
                    if ((off & Extra.Updater) != 0)
                    {
                        if (UpdateRunning()) { Note("a NordVPN update is being installed: the updater is left alone this time"); done.Add("updater left (an update runs)"); }
                        else if (Stop(NordExtras.Updater, new string[] { NordExtras.UpdaterProcess })) done.Add("NordVPN's updater off");
                    }
                    else if ((on & Extra.Updater) != 0 && GiveBack(NordExtras.Updater)) done.Add("NordVPN's updater given back");
                });
                // analytics: the data consent NordVPN's app and service read at their start
                Step(done, ref outcome, delegate
                {
                    int consent = NordExtras.Consent;
                    if ((off & Extra.Analytics) != 0)
                    {
                        if (consent != NordExtras.EssentialOnly)
                        {
                            Remember(NordExtras.ConsentKey, consent < 0 ? 0 : consent);
                            NordExtras.SetConsent(NordExtras.EssentialOnly);
                            Note("data consent: essential only (was " + NordExtras.ConsentName(consent) + "); applies at NordVPN's next start");
                            done.Add("analytics: essential only");
                        }
                    }
                    else if ((on & Extra.Analytics) != 0 && GiveBackConsent()) done.Add("analytics consent given back");
                });
                // NordVPN's settings file: switches off, switches given back, the protocol
                Outcome s = Settings(off & (Extra.ThreatProtection | Extra.DarkWebMonitor), on & (Extra.ThreatProtection | Extra.DarkWebMonitor), protocol, done);
                if (s > outcome) outcome = s;
                Finish(id, outcome, done.Count > 0 ? string.Join("; ", done.ToArray()) : "nothing to change");
                return Code(outcome);
            }
            catch (Exception ex) { Finish(id, Outcome.Failed, (done.Count > 0 ? string.Join("; ", done.ToArray()) + "; then " : "") + ex.Message); return 1; }
            finally { ServiceLock.Release(); }
        }
        // one step; a failure makes the whole a partial result (or failed, when nothing else worked) and the next step runs
        static void Step(List<string> done, ref Outcome outcome, Action step)
        {
            try { step(); }
            catch (Exception ex) { Note("FAILED: " + ex.Message); done.Add("FAILED: " + ex.Message); if (outcome < Outcome.Partial) outcome = Outcome.Partial; }
        }

        // The settings part, in one restart of nordvpn-service and one transaction (NordExtras.Edit). Deferred while
        // NordVPN's tunnel is connected, or when the settings cannot be read. Checked again with the service running:
        // what is not as asked makes the result partial. If the service does not run with the new settings, the files
        // from before are put back.
        static Outcome Settings(Extra off, Extra on, string protocol, List<string> done)
        {
            string problem;
            List<string> toFalse = NordExtras.SwitchesOn(off, out problem);
            List<string> toTrue = NordExtras.SwitchedOffBySouthTray(on);
            // "auto" means: SouthTray leaves NordVPN's protocol alone - so a protocol SouthTray changed goes back to what it
            // was before (if that was recorded; otherwise NordVPN's "auto")
            string target = protocol;
            bool giveBack = false;
            if (protocol == "auto")
            {
                Dictionary<string, int> st = NordExtras.State(); int b;
                if (st.ContainsKey(NordExtras.ProtocolKey) && st.TryGetValue(NordExtras.ProtocolBeforeKey, out b)) { target = NordExtras.Protocols[b]; giveBack = true; }
            }
            bool protocolPending = target != null && (giveBack ? !NordExtras.ProtocolIs(target) : NordExtras.ProtocolPending(target));
            if (giveBack && !protocolPending) { Forget(NordExtras.ProtocolKey); Forget(NordExtras.ProtocolBeforeKey); }
            if (toFalse.Count == 0 && toTrue.Count == 0 && !protocolPending) return Outcome.Ok;
            string what = (toFalse.Count > 0 ? "off: " + string.Join(", ", toFalse.ToArray()) : "") + (toTrue.Count > 0 ? (toFalse.Count > 0 ? "; " : "") + "on again: " + string.Join(", ", toTrue.ToArray()) : "") +
                          (protocolPending ? (toFalse.Count + toTrue.Count > 0 ? "; " : "") + "protocol " + NordExtras.ConnectionProtocol + " -> " + NordExtras.ProtocolName(target) + (giveBack ? " (as before SouthTray changed it)" : "") : "");
            if (problem.Length > 0) { Note("NordVPN's settings cannot be read or applied (" + problem + "): left as they are"); done.Add("settings left (cannot read them: " + problem + ")"); return Outcome.Deferred; }
            if (ServiceReset.TunnelConnected()) { Note("NordVPN's settings (" + what + ") left, because the VPN is connected"); done.Add("settings left (VPN connected)"); return Outcome.Deferred; }
            // remembered before the change: what SouthTray switches off, and the protocol from before its first change
            foreach (string k in toFalse) Remember(NordExtras.SwitchPrefix + k, 1);
            if (protocolPending && protocol != "auto") { int before = NordExtras.ProtocolIndexNow(); if (before >= 0) Remember(NordExtras.ProtocolBeforeKey, before); }
            int changed = 0;
            Dictionary<string, byte[]> originals = null;
            ServiceReset.Result r = ServiceReset.Restart("extras", delegate { changed = NordExtras.Edit(toFalse, toTrue, protocolPending ? target : null, out originals); });
            if (r.ChangeFailed)
            {
                foreach (string k in toFalse) Forget(NordExtras.SwitchPrefix + k);
                Note("NordVPN's settings NOT changed: " + r.Change);
                done.Add("settings NOT changed (" + r.Change + ")");
                return Outcome.Failed;
            }
            if (!r.Running && originals != null && originals.Count > 0)
            {   // the service does not run with the changed settings: the files from before, and start it again
                Note("nordvpn-service does not run after the change - putting the settings from before back");
                ServiceReset.Result u = ServiceReset.Restart("extras undo", delegate { NordExtras.Restore(originals); });
                foreach (string k in toFalse) Forget(NordExtras.SwitchPrefix + k);
                done.Add("settings NOT changed (NordVPN's service did not run with them; " + (u.ChangeFailed ? "putting the old ones back FAILED: " + u.Change + " - a copy is in " + ResetPaths.SettingsBackup : "the old ones are back") + ")");
                return Outcome.Failed;
            }
            List<string> wrong = NordExtras.NotAsWanted(toFalse, toTrue, protocolPending ? target : null);
            Note("NordVPN's settings: " + what + " (" + changed + " values); nordvpn-service restarted" + (r.Ok ? "" : " - see reset-nordvpn.log") + (wrong.Count > 0 ? "; NOT as asked: " + string.Join(", ", wrong.ToArray()) : ""));
            foreach (string k in toTrue) if (!wrong.Contains(k)) Forget(NordExtras.SwitchPrefix + k);
            if (toFalse.Count > 0) done.Add(NordExtras.Names(NordExtras.Of(toFalse)) + " off in NordVPN's settings");
            if (toTrue.Count > 0) done.Add(NordExtras.Names(NordExtras.Of(toTrue)) + " switched on again in NordVPN's settings");
            if (protocolPending)
            {
                bool ok = NordExtras.ProtocolIs(target);
                if (ok) { if (protocol == "auto") { Forget(NordExtras.ProtocolKey); Forget(NordExtras.ProtocolBeforeKey); } else Remember(NordExtras.ProtocolKey, 1); }
                done.Add(ok ? "protocol " + NordExtras.ProtocolName(target) + (giveBack ? " (as before)" : "") : "protocol NOT changed");
            }
            if (wrong.Count > 0) { done.Add("not as asked: " + string.Join(", ", wrong.ToArray())); return Outcome.Partial; }
            return Outcome.Ok;
        }

        static void Forget(string key)
        {
            Dictionary<string, int> s = NordExtras.State();
            if (s.Remove(key)) Save(s);
        }
        static void Remember(string key, int before)
        {
            Dictionary<string, int> s = NordExtras.State();
            if (s.ContainsKey(key)) return;                     // the first one counts
            s[key] = before;
            Save(s);
        }
        static void Save(Dictionary<string, int> s)
        {
            if (s.Count == 0) { foreach (string f in new string[] { NordExtras.StateFile, OldNames.StateFile }) { try { File.Delete(f); } catch { } } return; }
            List<string> l = new List<string>();
            foreach (KeyValuePair<string, int> kv in s) l.Add(kv.Key + "=" + kv.Value);
            string tmp = NordExtras.StateFile + ".new";
            File.WriteAllLines(tmp, l.ToArray());
            if (File.Exists(NordExtras.StateFile)) File.Replace(tmp, NordExtras.StateFile, null, true); else File.Move(tmp, NordExtras.StateFile);
            try { File.Delete(OldNames.StateFile); } catch { }        // its entries are in the new one (State reads it while there is no new one)
        }

        // a service SouthTray disabled gets its start type back (and is started if it started automatically)
        static bool GiveBack(string service)
        {
            Dictionary<string, int> s = NordExtras.State();
            int type;
            if (!s.TryGetValue(service, out type)) return false;
            if (Exists(service))
            {
                ServiceApi.SetStartType(service, type);
                if (type == ServiceApi.Automatic)
                    using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(service)) { if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Stopped) sc.Start(); }
                Note(service + ": " + (type == ServiceApi.Automatic ? "automatic start again, started" : "manual start again"));
            }
            s.Remove(service);
            Save(s);
            return true;
        }

        // the data consent from before SouthTray set "essential only" - unless someone changed it meanwhile
        static bool GiveBackConsent()
        {
            Dictionary<string, int> s = NordExtras.State();
            int before;
            if (!s.TryGetValue(NordExtras.ConsentKey, out before)) return false;
            if (NordExtras.Consent == NordExtras.EssentialOnly)
            {
                NordExtras.SetConsent(before);
                Note("data consent: " + NordExtras.ConsentName(before) + " again; applies at NordVPN's next start");
            }
            else Note("data consent changed meanwhile (" + NordExtras.ConsentName(NordExtras.Consent) + "): left as it is");
            s.Remove(NordExtras.ConsentKey);
            Save(s);
            return true;
        }

        // --extras-on, and removing SouthTray: everything SouthTray changed comes back - the services' start types (so that
        // NordVPN updates itself again), the data consent, the switches it switched off and the protocol from before.
        // The settings only while NordVPN's VPN is off: otherwise Deferred, and the record stays for the next try.
        public static Outcome On()
        {
            if (!ServiceLock.Take(4 * 60000)) { Note("on: another change of NordVPN's services has been running for 4 minutes - nothing given back"); return Outcome.Failed; }
            Outcome o = Outcome.Ok;
            try
            {
                Dictionary<string, int> s = NordExtras.DisabledBySouthTray();
                if (s.Count == 0) Note("on: SouthTray had disabled no service");
                foreach (string service in new List<string>(s.Keys)) { try { GiveBack(service); } catch (Exception ex) { Note("on: " + service + " NOT given back: " + ex.Message); o = Outcome.Failed; } }
                try { GiveBackConsent(); } catch (Exception ex) { Note("on: data consent NOT given back: " + ex.Message); o = Outcome.Failed; }
                // the protocol from before SouthTray's first change, if that was recorded (older versions did not)
                bool before = NordExtras.State().ContainsKey(NordExtras.ProtocolBeforeKey);
                List<string> done = new List<string>();
                Outcome set = Settings(Extra.None, Extra.ThreatProtection | Extra.DarkWebMonitor, before ? "auto" : null, done);
                if (done.Count > 0) Note("on: " + string.Join("; ", done.ToArray()));
                if (set > o) o = set;
                if (o == Outcome.Ok) { Forget(NordExtras.ProtocolKey); Forget(NordExtras.ProtocolBeforeKey); }
                return o;
            }
            catch (Exception ex) { Note("on FAILED: " + ex.Message); return Outcome.Failed; }
            finally { ServiceLock.Release(); }
        }

        static bool Exists(string service)
        {
            try { using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(service)) { System.ServiceProcess.ServiceControllerStatus s = sc.Status; return true; } }
            catch { return false; }
        }

        // disabled, stopped, processes gone; true when anything had to be done
        static bool Stop(string service, string[] processes)
        {
            if (!Exists(service)) return false;
            bool changed = false;
            using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(service))
            {
                if (sc.StartType != System.ServiceProcess.ServiceStartMode.Disabled)
                {
                    Note(service + ": disabled (was " + sc.StartType.ToString().ToLowerInvariant() + " start)");
                    Remember(service, (int)sc.StartType == ServiceApi.Automatic ? ServiceApi.Automatic : ServiceApi.Manual);
                    ServiceApi.SetStartType(service, ServiceApi.Disabled);
                    changed = true;
                }
                sc.Refresh();
                if (sc.Status != System.ServiceProcess.ServiceControllerStatus.Stopped)
                {
                    try { sc.Stop(); } catch { }
                    try { sc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20)); } catch { }
                    sc.Refresh();
                    Note(service + ": " + (sc.Status == System.ServiceProcess.ServiceControllerStatus.Stopped ? "stopped" : "did not stop within 20 s"));
                    changed = true;
                }
            }
            foreach (string name in processes)
                foreach (Process p in Process.GetProcessesByName(name))
                {
                    try { if (p.HasExited) continue; int id = p.Id; p.Kill(); p.WaitForExit(5000); Note("ended " + name + " (" + id + ")"); changed = true; }
                    catch (InvalidOperationException) { }                // ended by itself in the meantime
                    catch (Exception ex) { Note("could not end " + name + ": " + ex.Message); }
                    finally { p.Dispose(); }
                }
            return changed;
        }

        static bool UpdateRunning()
        {
            foreach (Process p in Process.GetProcesses())
            {
                try { if (p.ProcessName.StartsWith("NordVPNInstall", StringComparison.OrdinalIgnoreCase) || p.ProcessName.StartsWith("NordVPNSetup", StringComparison.OrdinalIgnoreCase) || p.ProcessName.StartsWith("NordUpdaterSetup", StringComparison.OrdinalIgnoreCase)) return true; }
                catch { }
                finally { p.Dispose(); }
            }
            return false;
        }
    }

    // ------------------------------------------------------------------ installing a NordVPN update
    // Only while NordVPN's own updater is kept off does SouthTray offer updates. This downloads the newest version from
    // NordVPN's own update feed (NordFeed in Shared.cs) and runs it only if:
    //   1. every address, the feed's and the installer's and every redirect, is https at ...nordcdn.com; at most 600 MB
    //   2. its SHA-256 is the one in the feed
    //   3. Windows confirms a valid signature (trusted root, not changed), and the signer is NordVPN: CN and O
    //      "nordvpn s.a.", C "PA" - and, when the installed NordVPN.exe is signed, the same subject as its signer.
    //      Publisher rollover: a renewed certificate keeps that subject; its thumbprint is not pinned.
    //   4. the arguments are exactly "/silent" (what the feed has always given)
    // It is downloaded to a new file in a new folder (only administrators can write in Program Files), run, and followed
    // until it ends (at most 30 minutes); then the installed version must be the one downloaded.
    static class AdminUpdate
    {
        static void Note(string text) { AdminSetup.Note("update: " + text); }
        static readonly string[] Arguments = { "/silent" };

        // the signer is NordVPN (see above); why not, otherwise
        static string Publisher(string file)
        {
            X509Certificate2Holder s = new X509Certificate2Holder(Authenticode.Signer(file));
            if (s.Cert == null) return "not signed";
            string cn = s.Part("CN"), o = s.Part("O"), c = s.Part("C");
            if (!string.Equals(cn, "nordvpn s.a.", StringComparison.OrdinalIgnoreCase) || !string.Equals(o, "nordvpn s.a.", StringComparison.OrdinalIgnoreCase) || c != "PA") return "signed by " + s.Cert.Subject;
            string app = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NordVPN\\NordVPN.exe");
            X509Certificate2Holder a = new X509Certificate2Holder(File.Exists(app) && Authenticode.Verify(app) == Authenticode.Valid ? Authenticode.Signer(app) : null);
            if (a.Cert != null && !string.Equals(a.Cert.Subject, s.Cert.Subject, StringComparison.Ordinal)) return "signed by " + s.Cert.Subject + ", not by the publisher of the installed NordVPN (" + a.Cert.Subject + ")";
            return "";
        }
        sealed class X509Certificate2Holder
        {
            public readonly System.Security.Cryptography.X509Certificates.X509Certificate2 Cert;
            public X509Certificate2Holder(System.Security.Cryptography.X509Certificates.X509Certificate2 c) { Cert = c; }
            // one part of the subject (RFC 4514 parsing by Windows)
            public string Part(string name)
            {
                if (Cert == null) return "";
                foreach (string p in Cert.SubjectName.Decode(System.Security.Cryptography.X509Certificates.X500DistinguishedNameFlags.UseNewLines).Split('\n'))
                {
                    int eq = p.IndexOf('=');
                    if (eq > 0 && p.Substring(0, eq).Trim() == name) return p.Substring(eq + 1).Trim().Trim('"');
                }
                return "";
            }
        }

        public static int Run()
        {
            if (!ServiceLock.Take(4 * 60000)) { Note("not started - another change of NordVPN's services has been running for 4 minutes"); return 1; }
            string folder = "", file = "";
            bool running = false;
            try
            {
                string installed;
                NordFeed.Release r = NordFeed.Newer(out installed);
                if (r == null) { Note("NordVPN " + installed + " is the newest version"); return 0; }
                Uri url;
                if (!Uri.TryCreate(r.Url, UriKind.Absolute, out url) || url.Scheme != "https" || !NordFeed.Hosts(url)) throw new Exception("installer not from https://...nordcdn.com: " + r.Url);
                if (!Regex.IsMatch(r.Hash, "^[0-9A-Fa-f]{64}$")) throw new Exception("the feed gives no SHA-256 for the installer");
                if (Array.IndexOf(Arguments, r.Arguments.Trim()) < 0) throw new Exception("unexpected installer arguments: \"" + r.Arguments + "\" (SouthTray runs it only with " + string.Join(" or ", Arguments) + ")");
                folder = Path.Combine(ResetPaths.Updates, Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(folder);
                file = Path.Combine(folder, "NordVPNInstall-" + r.Version + ".exe");
                Note("downloading NordVPN " + r.Version + " (installed: " + installed + ") from " + url.GetLeftPart(UriPartial.Path));
                SafeHttp.Download(url.AbsoluteUri, NordFeed.Hosts, 600L * 1048576, file, 60000);
                string hash;
                using (FileStream fs = File.OpenRead(file))
                using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create()) hash = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
                if (!string.Equals(hash, r.Hash, StringComparison.OrdinalIgnoreCase)) throw new Exception("the installer's SHA-256 is not the one in the feed");
                int trust = Authenticode.Verify(file);
                if (trust != Authenticode.Valid) throw new Exception("Windows does not confirm the installer's signature (0x" + trust.ToString("x8") + ")");
                string who = Publisher(file);
                if (who.Length > 0) throw new Exception("the installer is not NordVPN's: " + who);
                Note("checked: SHA-256 as in the feed, valid signature of nordvpn s.a.; running it " + r.Arguments.Trim());
                ProcessStartInfo si = new ProcessStartInfo(file, r.Arguments.Trim());
                si.UseShellExecute = false; si.WorkingDirectory = folder;
                int code;
                using (Process p = Process.Start(si))
                {
                    running = true;
                    if (!p.WaitForExit(30 * 60000)) { Note("the installer is still running after 30 minutes - its outcome is not known yet (installed now: " + NordFeed.Installed + ")"); return 3; }
                    running = false;
                    code = p.ExitCode;
                }
                string now = NordFeed.Installed;
                bool updated = now == r.Version;
                Note("NordVPN installer finished, exit code " + code + (code == 3010 ? " (Windows has to restart)" : "") + "; installed now: " + now + (updated ? "" : " - NOT " + r.Version));
                return updated ? (code == 3010 ? 7 : 0) : 3;
            }
            catch (Exception ex) { Note("FAILED: " + ex.Message); return 1; }
            finally
            {
                if (!running) { try { if (folder.Length > 0 && Directory.Exists(folder)) Directory.Delete(folder, true); } catch { } }
                ServiceLock.Release();
            }
        }
    }
}
