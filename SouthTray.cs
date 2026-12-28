// SouthTray - a small tray tool that controls NordVPN without keeping its window app (NordVPN.exe) running, and that can
// connect with the OpenVPN community client instead.
//
// How it works. It does not use NordVPN's private pipes or service interfaces, but it does depend on files of the app
// that are not documented and can change with any update: its log and its Meshnet settings database.
//   status      read from Windows: the NordLynx adapter, its addresses, gateway and DNS servers
//   connect     NordVPN's documented command line: NordVPN.exe -c [-g "country"], -d
//               (the app has to be running for that; it is started in the tray and ended again afterwards)
//               Only "fastest server" and countries: there NordVPN picks a working server itself. See class Target.
//               Whether an attempt is finished is read from the app's log (Nord.AppStates).
//   Meshnet     the app's own setting "Meshnet:Enabled" in its SQLite file is changed while the app is closed; the app
//               applies it at its next start
//   devices     the Meshnet device list the app writes to its log, plus a ping to each address
//   location    one request to api.nordvpn.com/v1/helpers/ips/insights after a change (settings.txt: lookup=0 switches it off)
//   OpenVPN     the community client, started through OpenVPN's Interactive Service and driven through its management
//               interface; NordVPN's public server API and config files. See class OpenVpn.
//
// The one rule that must never be broken (it cost a night without network on 2026-11-28):
//   The NordVPN app is only ended in a settled state. A route into the tunnel does NOT mean "connected": routes and DNS
//   are set when connecting starts. Ended in the middle of that, nothing finishes or aborts the connection - the timeout
//   lives in the app - and the PC stays offline, because a newly started app needs the network to sign in.
//   So: the app's own log must say Connected or Disconnected, unchanged for some seconds, and real traffic must pass,
//   before the app is ended. Afterwards traffic is checked again, and if it is gone the NordVPN service is restarted
//   through the scheduled task "Reset NordVPN connection" (set up by Install-SouthTrayDev.ps1, or by "Set up reset" in the
//   window - see ResetSetup; works without network).
//   Only one thread or process at a time may control the app: the actions and the tray's "close the app" check hold
//   Nord.TakeAppControl while they work.
//
// Entry points and assembly metadata stay at the root. See src/ for the implementation.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("SouthTray")]
[assembly: AssemblyDescription("Unofficial tray control for NordVPN: status, connect, location, Meshnet")]

namespace SouthTray
{
    // ------------------------------------------------------------------ start
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            // the last chance to learn why the program ended: an exception on a thread that nothing catches
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e) { Log.Write("unexpected error, SouthTray ends: " + e.ExceptionObject); };
            // TLS: the system's defaults (TLS 1.2 and 1.3), because the exe declares .NET 4.8 (TargetFramework in Shared.cs).
            // High DPI: declared in SouthTray.manifest.

            //   --uninstall              undo what this exe set up on this PC (asks for administrator rights if needed). The tasks
            //                            and their helper stay while another copy or account may use them; --uninstall --all: not
            // What needs administrator rights is done by SouthTray-admin.exe (see ResetSetup).
            bool all = args.Length == 2 && args[1] == "--all";
            if (args.Length > 0 && args[0] == "--uninstall" && args.Length != 1 && !all) return 2;
            if (args.Length > 0 && args[0] == "--do" && (args.Length != 2 || !CommandLine.Valid(args[1]))) return 2;
            if (args.Length > 0 && args[0] == "--dump" && args.Length != 2 && !(args.Length == 3 && args[2] == "--full")) return 2;
            if (args.Length > 0 && args[0] == "--uninstall") { Application.EnableVisualStyles(); return ResetSetup.Uninstall(all); }

            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);

            // Without the tray icon:  --dump <file>   what the tool sees
            //                         (to share: device names and addresses, user and PC names left out; --dump <file> --full keeps them)
        //                         --do connect[:group:<country>|:quick] | disconnect | mesh:on | mesh:off | reset   one operation
            //                         --do give-back   what AppStart changed; for the install scripts, when they remove SouthTray
            //                         (and ovpn-connect, ovpn-disconnect, ovpn-bypass:<list>, ovpn-only:<list>, ovpn-config: see Do)
            // Only in a test build (Build-SouthTrayPortable.ps1 -TestHooks):
            //                         --render <file.png>   picture of the window and the icons
            //                         --idle-test           the window's closing by itself
            //                         --notice-test <folder>  the warnings with made-up states, and pictures of them
            //                         --do cancel-test | start-app | ovpn-authtest
            TakeOver.Settings();
            if (args.Length >= 2 && args[0] == "--dump") return Dump(args[1], args.Length >= 3 && args[2] == "--full");
            if (args.Length > 0 && args[0] == "--do") return args.Length == 2 ? Do(args[1]) : 2;
            if (args.Length > 0 && args[0] == "--dump") return 2;
#if TESTHOOKS
            if (args.Length >= 2 && args[0] == "--render") { using (Tray t = new Tray()) t.RenderPanel(args[1]); return 0; }
            if (args.Length >= 1 && args[0] == "--idle-test") { using (Tray t = new Tray()) t.IdleTest(); return 0; }
            if (args.Length == 2 && args[0] == "--notice-test") { using (Tray t = new Tray()) { string wrong = t.NoticeTest(args[1]); File.WriteAllText(Path.Combine(args[1], "notices.txt"), wrong.Length == 0 ? "ok" : wrong); return wrong.Length == 0 ? 0 : 1; } }
            if (args.Length >= 3 && args[0] == "--render-analysis") { AnalysisForm.RenderTest(args[1], int.Parse(args[2]), Paths.DataDirectory); return 0; }
#endif

            bool first;
            using (Mutex m = new Mutex(true, OldNames.InstanceLock, out first))
            {
                if (!first)
                {   // Already running (it starts with Windows): ask that one to open its window. This is what a shortcut does.
                    try { AllowSetForegroundWindow(-1); using (EventWaitHandle e = EventWaitHandle.OpenExisting(ShowEvent)) e.Set(); } catch { }
                    return 0;
                }
                Application.ThreadException += delegate(object s, ThreadExceptionEventArgs e)
                {
                    Log.Write("error: " + e.Exception);
                    MessageBox.Show(e.Exception.Message, "SouthTray", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                };
                TakeOver.Autostart();
                using (EventWaitHandle show = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEvent))
                {
                    Tray tray;
                    try { tray = new Tray(); }
                    catch (Exception ex) { MessageBox.Show("Cannot start SouthTray: " + ex.Message, "SouthTray"); return 1; }
                    RegisteredWaitHandle listener = ThreadPool.RegisterWaitForSingleObject(show, delegate { tray.OpenWindow(); }, null, -1, false);
                    try { Application.Run(tray); }
                    finally { listener.Unregister(null); tray.Dispose(); }
                }
            }
            return 0;
        }
        const string ShowEvent = OldNames.ShowEvent;
        [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int processId);

        static int Do(string what)
        {
            if (!CommandLine.Valid(what)) return 2;
            ConnectionCoordinator ops = new ConnectionCoordinator();
            ops.Progress = delegate(string text) { Log.Write("  " + text); };
            bool owned = false;
            try
            {
                // the tray (its actions and its app check) must not work on the NordVPN app at the same time
                owned = Nord.TakeAppControl(0);
                if (!owned) { Log.Write("--do " + what + ": waiting for the tray to finish what it is doing"); owned = Nord.TakeAppControl(10 * 60000); }
                if (!owned) throw new Exception("another SouthTray action has been running for 10 minutes");
                string[] p = what.Split(':');
                if (p[0] == "give-back")
                {
                    List<string> done = new List<string>();
                    AppStart.TakeOverFromLog();
                    bool complete = AppStart.GiveBackAll(done);
                    foreach (string text in done) Log.Write("--do give-back: " + text);
                    return complete ? 0 : 1;
                }
                // the tray holds the management connection of a running openvpn, and the route list
                bool routes = p[0] == "ovpn-bypass" || p[0] == "ovpn-only";
                if (routes || ((p[0] == "connect" || p[0] == "ovpn-connect" || p[0] == "ovpn-disconnect") && OpenVpn.SavedSessionStatus() != "ended"))
                {
                    Mutex trayInstance;
                    if (Mutex.TryOpenExisting(OldNames.InstanceLock, out trayInstance))
                    {
                        trayInstance.Dispose();
                        throw new InvalidOperationException("Exit the tray before changing the OpenVPN " + (routes ? "route list" : "connection") + " from the CLI.");
                    }
                }
                ops.Preferences = Settings.Load();
                if (p[0] == "connect" || p[0] == "ovpn-connect")
                {
                    if (OpenVpn.SavedSessionStatus() == "unverified") throw new IOException("Check the previous OpenVPN session first.");
                    if (OpenVpn.SavedSessionStatus() == "running") OpenVpn.Attach(ops.Preferences);
                    Target t = p.Length == 1 ? ops.Preferences.Last : p[1] == "quick" ? new Target() : new Target { Kind = "group", Value = p[2].Trim() };
                    ops.Preferences.Client = p[0] == "connect" ? "nordvpn" : "openvpn";
                    ops.ConnectAny(t);
                }
                // the choice is taken back first: nothing may connect again while (or because) this disconnects
                else if (p[0] == "disconnect") { ops.ForgetConnection(); ops.Disconnect(); }
                else if (p[0] == "mesh" && p.Length == 2 && (p[1] == "on" || p[1] == "off")) ops.Meshnet(p[1] == "on");
                else if (p[0] == "reset") { bool back = ops.RecoverNetwork("Reset requested."); Log.Write("  " + ops.Result + (back ? ConnectionCoordinator.VpnNow(Tray.ReadState()) : "")); return back ? 0 : 1; }
#if TESTHOOKS
                else if (p[0] == "cancel-test") ops.CancelTest();
                else if (p[0] == "start-app") ops.StartAppOnly();
                else if (p[0] == "ovpn-authtest") ops.OpenVpnAuthTest();
#endif
                else if (p[0] == "ovpn-disconnect") { OpenVpn.Attach(ops.Preferences); ops.ForgetConnection(); ops.DisconnectOpenVpn(); }
                else if (p[0] == "ovpn-bypass" || p[0] == "ovpn-only")
                {   // ovpn-bypass:<name>,<name> (or "none"): everything through the tunnel except these entries of
                    // bypass-networks.txt; ovpn-only:<name>,<name>: only these entries (names as in the window, case does
                    // not matter) - what the choice and the tick boxes do. The tray must not run (it holds the management connection).
                    ops.Preferences.RequireRoutes();
                    string arg = what.Substring(what.IndexOf(':') + 1).Trim();
                    List<string> want = CommandLine.RouteNames(arg);
                    foreach (string n in want)
                        if (!ops.Preferences.Bypass.Exists(delegate(RouteEntry e) { return string.Equals(e.Name, n, StringComparison.OrdinalIgnoreCase); }))
                            throw new Exception("bypass-networks.txt has no entry \"" + n + "\"; it has: " + (ops.Preferences.Bypass.Count == 0 ? "none" : string.Join(", ", ops.Preferences.Bypass.ConvertAll(delegate(RouteEntry e) { return e.Name; }).ToArray())));
                    bool only = p[0] == "ovpn-only";
                    foreach (RouteEntry e in ops.Preferences.Bypass) e.Tick(only, want.Exists(delegate(string n) { return string.Equals(e.Name, n, StringComparison.OrdinalIgnoreCase); }));
                    ops.Preferences.SaveRouteChoice(only);
                    OpenVpn.Attach(ops.Preferences);
                    ops.ApplyOpenVpnBypass();
                }
                else if (p[0] == "ovpn-config")
                {   // writes the config for the first recommended server, without connecting
                    Target t = p.Length == 1 ? ops.Preferences.Last : p[1] == "quick" ? new Target() : Target.Parse(string.Join("|", p, 1, p.Length - 1));
                    ops.Preferences.RequireRoutes();
                    List<OpenVpnServer> s = OpenVpn.Recommend(t, 1, ops.Preferences.OpenVpnTcp);
                    Log.Write("--do ovpn-config: " + OpenVpn.WritePreview(s[0], ops.Preferences) + " for " + s[0].Name);
                }
                else { Log.Write("--do: not understood: " + what); return 2; }
                if (ops.Result.Length > 0) Log.Write("--do " + what + ": " + ops.Result);
                return 0;
            }
            catch (Exception ex) { Log.Write("--do " + what + " FAILED: " + ex.Message); return 1; }
            finally { if (owned) Nord.ReleaseAppControl(); }
        }

        static int Dump(string file, bool full)
        {
            StringBuilder sb = new StringBuilder();
            bool failed = false;
            try
            {
                sb.AppendLine(full ? "SouthTray diagnostics (full: device names and addresses, user and PC names included)" : "SouthTray diagnostics (for sharing: device names and addresses, user and PC names left out; --full keeps them)");
                ConnectionCoordinator ops = new ConnectionCoordinator(); ops.Preferences = Settings.Load();
                NetState st = Tray.ReadState();
                bool win; DateTime started; bool app = Nord.AppRunning(out win, out started);
                if (full) sb.AppendLine("SouthTray         : " + Paths.Self + (Paths.Portable ? "  (portable)" : "  (installed)") + ";  settings and log in " + Paths.DataDirectory);
                if (full) sb.AppendLine("NordVPN.exe      : " + (Nord.Installed ? Paths.NordExe : "not found"));
                if (!full) sb.AppendLine("Portable: " + Paths.Portable + "; NordVPN installed: " + Nord.Installed);
                sb.AppendLine("app running      : " + app + (app ? "  window open: " + win + "  since " + started.ToString("HH:mm:ss") : ""));
                sb.AppendLine("adapter present  : " + st.Adapter);
                sb.AppendLine("NordVPN tunnel   : " + st.NordTunnelUp + "; OpenVPN session: " + OpenVpn.SavedSessionStatus());
                sb.AppendLine("IPv4 route       : " + st.Route + " (a separate OpenVPN session may own the management connection)");
                sb.AppendLine("Meshnet on       : " + st.Mesh + (st.MeshIp.Length > 0 && full ? "  (" + st.MeshIp + ")" : ""));
                bool? ms = Nord.MeshSetting();
                sb.AppendLine("Meshnet setting  : " + (ms == null ? "none" : ms.Value.ToString()));
                if (full) sb.AppendLine("last target      : " + ops.Preferences.Last.Label + "  [" + ops.Preferences.Last + "]");
                Stopwatch sw = Stopwatch.StartNew(); CountryList l = ops.Countries();
                sb.AppendLine("countries        : " + l.Countries.Count + ", read in " + sw.ElapsedMilliseconds + " ms" + (full && l.Countries.Count > 0 ? "; first " + l.Countries[0] + ", last " + l.Countries[l.Countries.Count - 1] + "; Germany listed: " + l.Countries.Contains("Germany") : ""));
                List<Nord.AppEvent> ev = Nord.AppStates(DateTime.Now.AddMinutes(-30));
                sb.AppendLine("app reports      : " + (ev.Count == 0 ? "nothing in the last 30 minutes" : ev[ev.Count - 1].State + " at " + ev[ev.Count - 1].When.ToString("yyyy-MM-dd HH:mm:ss") + " (" + ev.Count + " state lines)"));
                List<Nord.AppEvent> all = Nord.AppStates(DateTime.MinValue);
                sb.AppendLine("app log, recent  : " + all.Count + " state lines" + (all.Count > 0 ? ", " + all[0].When.ToString("yyyy-MM-dd HH:mm:ss") + " to " + all[all.Count - 1].When.ToString("yyyy-MM-dd HH:mm:ss") + " (" + all[all.Count - 1].State + ")" : ""));
                bool resetReady; string resetOutdated, resetProblem; ResetSetup.Check(out resetReady, out resetOutdated, out resetProblem);
                sb.AppendLine("traffic passes   : " + Nord.Probe() + ";  local network answers: " + Nord.LocalNetworkUp());
                if (full) sb.AppendLine("reset task       : " + ResetTask.Kind + (resetReady ? ", ready" : ", NOT ready") + (resetOutdated.Length > 0 ? "; " + resetOutdated : "") + (resetProblem.Length > 0 ? "; " + resetProblem : "") + ";  helper " + ResetSetup.HelperText());
                else sb.AppendLine("Reset task ready: " + resetReady);
                sb.AppendLine("block if interrupted: " + (ops.Preferences.BlockInterrupted ? "yes" : "no") + ";  task " + (BlockTask.Usable(BlockTask.Info) ? "ready" : "not set up (or older)"));
                string tpState, updState;
                NordExtras.ServiceOn(NordExtras.TpService, out tpState); NordExtras.ServiceOn(NordExtras.Updater, out updState);
                List<string> extrasOn = NordExtras.SwitchesOn(Extra.All);
                string unreadable; NordExtras.SwitchesOn(Extra.All, out unreadable);
                sb.AppendLine("NordVPN extras   : kept off: " + (ops.Preferences.KeepOff == Extra.None ? "none (left alone)" : NordExtras.Names(ops.Preferences.KeepOff)) + ";  task " + (ExtrasTask.Exists ? (ExtrasTask.TakesWishes ? "ready" : "not usable (not SouthTray's, or older)") : "not set up") + (unreadable.Length > 0 ? ";  settings NOT readable: " + (full ? unreadable : "unknown") : ""));
                sb.AppendLine("  data consent   : " + NordExtras.ConsentName(NordExtras.Consent) + " (" + NordExtras.Consent + ")");
                if (full) sb.AppendLine("  protocol       : NordVPN app " + NordExtras.ConnectionProtocol + " (SouthTray: " + NordExtras.ProtocolName(ops.Preferences.NordProtocol) + (NordExtras.ProtocolPending(ops.Preferences.NordProtocol) ? ", to be applied" : "") + "), OpenVPN client " + (ops.Preferences.OpenVpnTcp ? "TCP" : "UDP"));
                if (full) sb.AppendLine("  services       : Threat Protection " + tpState + ";  updater " + updState + ";  disabled by SouthTray: " + string.Join(", ", new List<string>(NordExtras.DisabledBySouthTray().Keys).ToArray()));
                if (full) sb.AppendLine("  switches on    : " + (extrasOn.Count == 0 ? "none" : string.Join(", ", extrasOn.ToArray())) + "   (" + NordExtras.SettingsFiles(false).Length + " settings file(s))");
                if (ops.Preferences.AllowUpdater) sb.AppendLine("NordVPN update   : managed by NordVPN");
                else try { string inst; NordFeed.Release r = NordFeed.Newer(out inst); sb.AppendLine("NordVPN update   : installed " + inst + ", " + (r == null ? "the newest" : r.Version + " available")); }
                catch (Exception ex) { failed = true; sb.AppendLine("NordVPN update   : check failed: " + (full ? ex.Message : ex.GetType().Name)); }
                sb.AppendLine("services         : nordvpn-service pid " + ServiceApi.ServicePid("nordvpn-service") + ", " + OpenVpnSetup.ServiceName + " pid " + ServiceApi.ServicePid(OpenVpnSetup.ServiceName) + ";  administrator account: " + ResetSetup.AdminMember());
                sb.AppendLine("bypass networks  : " + ops.Preferences.Bypass.Count + " in bypass-networks.txt, " + OpenVpn.Ticked(ops.Preferences).Count + " ticked for \"" + (ops.Preferences.OnlyListed ? "only these through the tunnel" : "everything except these through the tunnel") + "\"" +
                              (full ? ": " + string.Join("; ", OpenVpn.Ticked(ops.Preferences).ConvertAll(delegate(RouteEntry e) { return e.Name + " " + e.Details; }).ToArray()) : "") +
                              (ops.Preferences.BypassProblem.Length > 0 ? ";  not understood: " + (full ? ops.Preferences.BypassProblem : "some lines") : ""));
                sb.AppendLine("openvpn          : " + OpenVpn.CountLeftovers() + " process(es) left behind, not under SouthTray's control");
                List<Peer> peers; string self; DateTime when;
                bool map = Nord.ReadMeshMap(out peers, out self, out when);
                sb.AppendLine("device list      : " + (map ? peers.Count + " devices, from " + when.ToString("yyyy-MM-dd HH:mm:ss") + (full ? ", this PC: " + self + " = " + Nord.DeviceName(self) : "") : "none in the app's log"));
                if (full)
                {
                    foreach (Peer peer in peers)
                    {
                        string name = peer.Ip.Length == 0 ? "" : Nord.DeviceName(peer.Ip);
                        sb.AppendLine("  " + name.PadRight(28) + peer.Ip.PadRight(18) + peer.Os);
                    }
                }
                // NordVPN's address service only when the location lookup is on (settings.txt: lookup=1)
                if (!ops.Preferences.Lookup) sb.AppendLine("location lookup  : off (lookup=0) - not asked");
                else
                {
                    try { Insights i = Nord.GetInsights(); sb.AppendLine("location lookup  : protected " + i.Protected + (full ? ", " + i.City + ", " + i.Country : "")); }
                    catch (Exception ex) { failed = true; sb.AppendLine("location lookup  : failed: " + (full ? ex.Message : ex.GetType().Name)); }
                }
                using (Process me = Process.GetCurrentProcess()) sb.AppendLine("this process     : " + (me.WorkingSet64 / 1048576) + " MB working set, " + (me.PrivateMemorySize64 / 1048576) + " MB private");
            }
            catch (Exception ex)
            {
                sb.AppendLine(full ? "ERROR: " + ex : "Diagnostic check failed: " + ex.GetType().Name);
                failed = true;
            }
            try { File.WriteAllText(file, sb.ToString()); }
            catch (Exception ex) { Log.Write("Cannot write diagnostic file: " + ex.Message); return 1; }
            return failed ? 1 : 0;
        }
    }
}
