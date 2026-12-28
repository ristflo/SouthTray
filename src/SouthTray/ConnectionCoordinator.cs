using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

namespace SouthTray
{
    // Traffic stopped after the NordVPN app was closed: the tunnel is gone (or, if the reset failed, the network too).
    // Never answered by connecting again within the same action.
    sealed class TunnelLostException : Exception { public TunnelLostException(string text) : base(text) { } }

    sealed class ConnectionCoordinator
    {
        public Settings Preferences;
        public Action<string> Progress = delegate { };
        public string Result = "";
        CountryList countries;

        public CountryList Countries()
        {
            CountryList c = countries;
            FileInfo f = new FileInfo(Paths.ServerFile);
            if (c == null || (f.Exists && f.LastWriteTimeUtc != c.FileTime)) { c = CountryList.Load(); countries = c; }
            // no server list of the NordVPN app (not installed, or never run): ask NordVPN's API instead
            if (c.Countries.Count == 0) { try { c.Countries = OpenVpn.ApiCountries(); } catch (Exception ex) { Log.Write("country list from NordVPN's API not readable: " + ex.Message); } }
            return c;
        }

        static bool WaitFor(Func<bool> condition, int seconds)
        {
            DateTime end = DateTime.Now.AddSeconds(seconds);
            while (DateTime.Now < end) { if (condition()) return true; Thread.Sleep(500); }
            return condition();
        }

        void RequireNord() { if (!Nord.Installed) throw new Exception("NordVPN is not installed (NordVPN.exe not found)."); }

        // Makes sure the app runs and listens to commands. Returns the time it was started (by Windows, the user or here).
        DateTime EnsureApp()
        {
            bool win; DateTime st;
            if (Nord.AppRunning(out win, out st))
            {
                if ((DateTime.Now - st).TotalSeconds < 40) { Progress("Waiting for the NordVPN app ..."); Nord.WaitReady(st, 45000); }
                return st;
            }
            Progress("Starting the NordVPN app in the background ...");
            DateTime t = DateTime.Now;
            Nord.StartApp();
            Nord.WaitReady(t, 50000);
            return Nord.AppRunning(out win, out st) ? st : t;
        }

        // Waits until the app itself reports the wanted state after "sent", unchanged for a few seconds.
        // needTransition: for a connect the app must first have reported that it is working on it - an old "Connected" does not count.
        // Returns "" when reached, otherwise what went wrong. Never longer than "seconds".
        string WaitSettled(DateTime sent, string wanted, bool needTransition, int seconds)
        {
            DateTime end = DateTime.Now.AddSeconds(seconds);
            string last = "";
            while (DateTime.Now < end)
            {
                Thread.Sleep(700);
                List<Nord.AppEvent> ev = Nord.AppStates(sent);
                if (ev.Count == 0) { if ((DateTime.Now - sent).TotalSeconds > 25) return NoReaction; continue; }
                bool transition = false;
                foreach (Nord.AppEvent e in ev) if (!Nord.IsSettled(e.State)) transition = true;
                Nord.AppEvent now = ev[ev.Count - 1];
                last = now.State;
                double stable = (DateTime.Now - now.When).TotalSeconds;
                if (now.State == wanted && stable >= 4 && (transition || !needTransition)) return "";
                // the app gave up: it reports the opposite settled state after having worked on it
                if (Nord.IsSettled(now.State) && now.State != wanted && transition && stable >= 6) return "NordVPN reports " + now.State;
            }
            return "no result after " + seconds + " s (the NordVPN app reports " + (last.Length > 0 ? last : "nothing") + ")";
        }
        const string NoReaction = "the NordVPN app did not react to the command";

        // ---- the one way SouthTray ends the NordVPN app: after a command, when it sits in the tray, to switch Meshnet, and
        // before NordVPN's settings are changed. Only on positive evidence: one app, a settled state it reported itself
        // since it was started, unchanged for some seconds, no window, and traffic passes (see the top of SouthTray.cs).
        // Afterwards traffic is checked again. If it is gone, the NordVPN service is restarted at once, once - whatever was
        // wanted, because that only gives the PC its network back; Result then says how that went. The caller holds
        // Nord.TakeAppControl until this returns.
        public enum Close { LeftOpen, Closed, Reset, Failed }
        public volatile bool Closing;                          // from ending the app until traffic is known to pass: no exit now
        static DateTime lostAfterClose = DateTime.MinValue;    // closing it cost the traffic: not again for an hour
        public Close CloseSettled(Nord.AppProcess app, bool meshMustFit, out string why)
        {
            why = "";
            if (AnalysisForm.IsOpen) { why = "the analysis window is open"; return Close.LeftOpen; }
            if (lostAfterClose != DateTime.MinValue && (DateTime.Now - lostAfterClose).TotalHours < 1) { why = "traffic stopped the last time it was closed"; return Close.LeftOpen; }
            Nord.AppEvent last;
            for (int i = 0; ; i++)
            {   // settled, but only a moment ago: wait for it
                why = Nord.NotSettled(app, out last);
                if (why.Length == 0 || i >= 3 || last == null || last.When < app.Started || !Nord.IsSettled(last.State)) break;
                Thread.Sleep(2000);
            }
            if (why.Length > 0) return Close.LeftOpen;
            bool? mesh = Nord.MeshSetting();
            if (meshMustFit && mesh != null && mesh.Value != Nord.GetState().Mesh && (DateTime.Now - app.Started).TotalSeconds < 120) { why = "Meshnet is still being set up"; return Close.LeftOpen; }
            if (!Nord.ProbeTwice()) { why = "no traffic passes at the moment"; return Close.LeftOpen; }
            Closing = true;
            try
            {
                if (!Nord.TryCloseSettled(app, last)) { why = "something changed during the check"; return Close.LeftOpen; }
                Log.Write("NordVPN app ended: it reported " + last.State + " at " + last.When.ToString("HH:mm:ss", CultureInfo.InvariantCulture));
                Thread.Sleep(4000);
                if (Nord.ProbeTwice()) return Close.Closed;
                lostAfterClose = DateTime.Now;
                Log.Write("no traffic after the NordVPN app was ended");
                const string lost = "Traffic stopped after the NordVPN app was closed.";
                try { return RecoverNetwork(lost) ? Close.Reset : Close.Failed; }
                catch (Exception ex) { Result = lost + " " + ex.Message; Log.Write(Result); return Close.Failed; }
            }
            finally { Closing = false; }
        }

        // After a command: ends the app that carried it out, if that is wanted and safe. connected: the command left a
        // connection, which a reset would have taken away again.
        void CloseAppIfWanted(DateTime appStarted, bool connected)
        {
            if (!Preferences.CloseNordApp || !Nord.AppRunning()) return;
            string why;
            Nord.AppProcess app = Nord.OnlyApp(out why);
            if (app != null && app.Window) return;
            if (app != null && app.Started != appStarted) why = "it was started anew";
            Close r = why.Length > 0 ? Close.LeftOpen : CloseSettled(app, true, out why);
            if (r == Close.LeftOpen) Log.Write("NordVPN app left running: " + why);
            if (r == Close.Failed || (r == Close.Reset && connected)) throw new TunnelLostException(Result);
        }

        // NordVPN's settings are changed only while no app runs (it would write its own back, and the helper never ends
        // it). "": none runs now; otherwise why one still does.
        string CloseForSettings()
        {
            if (!Nord.AppRunning()) return "";
            string why;
            Nord.AppProcess app = Nord.OnlyApp(out why);
            if (app == null) return Nord.AppRunning() ? why : "";
            if (app.Window) return "the NordVPN window is open";
            if ((DateTime.Now - app.Started).TotalSeconds < 40) { Progress("Waiting for the NordVPN app ..."); Nord.WaitReady(app.Started, 45000); }
            Close r = CloseSettled(app, false, out why);
            if (r == Close.LeftOpen) return "the NordVPN app still runs (" + why + ")";
            if (r != Close.Closed) throw new TunnelLostException(Result);
            return "";
        }

        // set when a reset gave the network back during the current action: its message gets the VPN state added
        public bool ResetDone;
        public static string VpnNow(NetState st)
        {
            if (st.RouteWarning) return " " + st.RouteMessage + ".";
            return st.OpenVpnTunnelUp ? " OpenVPN is connected." : st.NordTunnelUp ? " NordVPN is connected." : " You are not connected to the VPN now.";
        }

        // The way back when the tunnel swallows everything: restart the NordVPN service (scheduled task, needs no network).
        public bool RecoverNetwork(string why)
        {
            Progress("Resetting the NordVPN connection ...");
            DateTime asked = DateTime.Now;
            string id;
            bool started = Nord.ResetService(out id);
            bool back = false;
            if (started)
            {   // the task writes "finished" to its log when the service runs again (with this request's id, if it takes one)
                string completion = "";
                if (!WaitFor(delegate { return Nord.ResetFinished(asked, id, out completion); }, 725))
                    throw new TimeoutException("No reset result. Check " + ResetPaths.ResetLog + " before retrying.");
                if (!Nord.ResetSucceeded(completion, id))
                {
                    Result = "Reset failed or returned an invalid result: " + completion;
                    Log.Write(Result);
                    return false;
                }
                back = WaitFor(delegate { return !Nord.GetState().NordTunnelUp; }, 20);
                if (back) { Thread.Sleep(2000); back = Nord.ProbeTwice(); }
            }
            Log.Write("recovery (" + why + "): " + (back ? "the network is back, the VPN is disconnected" : started ? "the service was restarted, but traffic still does not pass" : "the reset task is missing or of an older version - \"Set up reset\" in the window, or restart the PC"));
            // no word about the VPN here: it may be connected again a moment later (SouthTray, NordVPN's auto-connect, the
            // user). The window and the notification add the VPN state when they show the message (VpnNow).
            Result = why + (back ? " The NordVPN service was restarted." : started ? " The automatic reset did not help: restart the PC."
                : " SouthTray could not reset the connection, because its reset task is not set up or of an older version: press \"Set up reset\" in the window (works without network), or restart the PC.");
            if (back) ResetDone = true;
            return back;
        }

        public void Connect(Target t)
        {
            RequireNord();
            string args = t.Kind == "group" ? "-c -g \"" + t.Value + "\"" : "-c";
            Stopwatch sw = Stopwatch.StartNew();
            DateTime appStarted = EnsureApp();
            Progress("Connecting to " + t.Label + " ...");
            DateTime sent = DateTime.Now;
            Nord.Send(args);
            // Normally done within 10 s; the app tries a second server after 15 s. Not done after 40 s: stop it, see Cancel.
            string problem = WaitSettled(sent, "Connected", true, 40);
            bool unchanged = problem == NoReaction && Nord.GetState().NordTunnelUp && Nord.Probe();   // already connected there: NordVPN had nothing to do
            if (unchanged)
            {   // silence alone proves nothing: this very app must have reported Connected, as its last state, and the place must be the same
                string unread;
                Nord.AppEvent e = Nord.LastEvent(Paths.NordLogs, out unread);
                if (e == null || e.State != "Connected" || e.When < appStarted || t.ToString() != Preferences.Last.ToString())
                    throw new InvalidOperationException("NordVPN did not confirm the " + (t.ToString() != Preferences.Last.ToString() ? "new location" : "connection") + ". The existing connection was left alone.");
            }
            if (unchanged) problem = "";
            if (problem.Length == 0 && !Nord.GetState().NordTunnelUp) problem = "the app reports Connected, but Windows shows no tunnel";
            if (problem.Length == 0 && !Nord.ProbeTwice()) problem = "connected, but no traffic passes";
            if (problem.Length == 0 && Nord.Route("1.1.1.1", false, Nord.GetState().Tap) != RouteStatus.Tunnel)
                throw new Exception("NordVPN tunnel up, but its IPv4 route could not be verified. Check the route before continuing.");
            if (problem.Length > 0)
            {
                Log.Write("connect [" + args + "] failed: " + problem);
                Cancel(appStarted, "Not connected to " + t.Label + ": " + problem + ".");
            }
            Preferences.Last = t; Preferences.Save();
            Result = unchanged ? "Connected (NordVPN made no change)." : "Connected to " + t.Label + " after " + Math.Round(sw.Elapsed.TotalSeconds) + " s";
            // NordVPN quietly picks any server when it does not know the name it was given: say so
            if (t.Kind == "group" && Preferences.Lookup)
            {
                try
                {
                    Insights i = Nord.GetInsights();
                    if (i.Protected && i.Country.Length > 0 && !string.Equals(i.Country, t.Value, StringComparison.OrdinalIgnoreCase))
                        Result = "Connected, but in " + i.Country + " instead of " + t.Value + ": NordVPN chose the server itself.";
                }
                catch { }
            }
            Log.Write("connect [" + args + "]: " + Result);
            CloseAppIfWanted(appStarted, true);
        }

        // A connection attempt that does not finish must not be left to itself: while it runs, NordVPN blocks all other
        // traffic. Tell the app to stop; if that does not bring the network back, restart the service. Always throws.
        void Cancel(DateTime appStarted, string why)
        {
            Progress("Cancelling ...");
            DateTime sent = DateTime.Now;
            // could not be sent: what follows still finds out whether the network is there, and gets it back if not
            try { Nord.Send("-d"); }
            catch (Exception ex) { Log.Write("the command to disconnect could not be sent: " + ex.Message); }
            // Done when the app reports Disconnected - or reports nothing at all for 8 s while Windows shows no tunnel:
            // then the attempt had not got far enough to be reported.
            string problem = "no result after 30 s";
            for (DateTime end = DateTime.Now.AddSeconds(30); DateTime.Now < end; Thread.Sleep(700))
            {
                List<Nord.AppEvent> ev = Nord.AppStates(sent);
                if (ev.Count == 0) { if ((DateTime.Now - sent).TotalSeconds >= 8 && !Nord.GetState().NordTunnelUp) { problem = ""; break; } continue; }
                Nord.AppEvent last = ev[ev.Count - 1];
                problem = "the NordVPN app reports " + last.State;
                if (last.State == "Disconnected" && (DateTime.Now - last.When).TotalSeconds >= 3 && !Nord.GetState().NordTunnelUp) { problem = ""; break; }
            }
            bool traffic = Nord.ProbeTwice();
            Log.Write("cancelled: " + (problem.Length == 0 ? "NordVPN reports Disconnected" : problem) + "; traffic " + (traffic ? "passes" : "does NOT pass"));
            if (traffic && problem.Length == 0)
            {
                try { CloseAppIfWanted(appStarted, false); } catch (TunnelLostException ex) { throw new TunnelLostException(why + " " + ex.Message); }
                throw new Exception(why + " The attempt was cancelled; you are not connected to the VPN.");
            }
            if (traffic) throw new Exception(why + " NordVPN did not confirm the cancellation; its app was left running - open it to see more.");
            RecoverNetwork(why + " Cancelling did not bring the network back.");
            throw new Exception(Result);
        }

#if TESTHOOKS
        // For testing only ("--do cancel-test"): starts a connection and cancels it two seconds later,
        // the way an attempt that hangs is cancelled.
        public void CancelTest()
        {
            RequireNord();
            DateTime appStarted = EnsureApp();
            Nord.Send("-c");
            Thread.Sleep(2000);
            try { Cancel(appStarted, "Test."); } catch (Exception ex) { Result = ex.Message; Log.Write("cancel test: " + ex.Message); }
        }

        // For testing only ("--do start-app"): starts the app in the background the way every command does, and nothing else.
        public void StartAppOnly() { RequireNord(); EnsureApp(); Result = "The NordVPN app is running."; }
#endif

        public void Disconnect()
        {
            RequireNord();
            if (!Nord.GetState().NordTunnelUp) { Result = "Not connected."; return; }
            Stopwatch sw = Stopwatch.StartNew();
            DateTime appStarted = EnsureApp();
            Progress("Disconnecting ...");
            DateTime sent = DateTime.Now;
            Nord.Send("-d");
            string problem = WaitSettled(sent, "Disconnected", false, 40);
            if (problem.Length == 0 && Nord.GetState().NordTunnelUp) problem = "the app reports Disconnected, but the tunnel is still there";
            if (problem.Length == 0 && !Nord.ProbeTwice()) problem = "disconnected, but no traffic passes";
            if (problem.Length > 0)
            {
                Log.Write("disconnect failed: " + problem);
                // no traffic and no way to switch the tunnel off: that is what the reset is for
                if (!Nord.ProbeTwice()) { RecoverNetwork("NordVPN did not disconnect cleanly and no traffic passed."); throw new Exception(Result); }
                throw new Exception("Not disconnected: " + problem + ". The NordVPN app was left running; open it to see more.");
            }
            Result = "Disconnected after " + Math.Round(sw.Elapsed.TotalSeconds) + " s";
            Log.Write("disconnect: " + Result);
            CloseAppIfWanted(appStarted, false);
        }

        // ---- either client: what the tray's buttons and the double-click use
        // The NordVPN app's protocol, if a choice still waits, is applied on the way: that needs NordVPN's service
        // restarted without a tunnel. protocolNow: the choice is what this connection is for, so a failure ends it;
        // otherwise the connection is made all the same and says that the protocol still waits.
        public void ConnectAny(Target t, bool protocolNow = false)
        {
            bool wasNord = Nord.GetState().NordTunnelUp, wasOvpn = OpenVpn.Running;
            Target back = Preferences.Last;
            bool? previousTcp = wasOvpn ? OpenVpn.ConfigTcp : null;
            string previousClient = wasOvpn ? "openvpn" : "nordvpn";
            string extras = "";
            // the choice made in the window counts from here on; it is saved once the connection is made
            if (Preferences.Trying.Length > 0) { Preferences.Client = Preferences.Trying; Preferences.Trying = ""; }
            try
            {
                if (Preferences.OpenVpnMode) ConnectOpenVpn(t);
                else
                {
                    // everything this needs is checked before anything is stopped
                    RequireNord();
                    OpenVpn.RequireKnownSessions();
                    string wanted = Preferences.NordProtocol, waits = "";
                    bool pending = NordExtras.ProtocolPending(wanted);
                    if (pending && !ExtrasTask.TakesWishes) waits = "SouthTray's helper is not set up for it";
                    else if (wanted != "auto" && !NordExtras.ProtocolKnown) waits = "NordVPN's settings have no protocol SouthTray knows";
                    if (waits.Length > 0 && protocolNow) throw new Exception("The protocol " + NordExtras.ProtocolName(wanted) + " cannot be set: " + waits + ".");
                    if (OpenVpn.Running) StopOpenVpn();
                    if (pending && waits.Length == 0)
                    {
                        if (Nord.GetState().NordTunnelUp) Disconnect();
                        try { ApplyExtras(false, true, true); extras = " " + Result; }
                        catch (InvalidOperationException ex) { if (protocolNow) throw; waits = ex.Message.TrimEnd('.'); }
                    }
                    Connect(t);
                    Result += extras + (waits.Length > 0 ? " The protocol " + NordExtras.ProtocolName(wanted) + " is not set yet: " + waits + "." : "");
                }
            }
            catch (TunnelLostException) { throw; }
            catch (Exception ex)
            {
                if (!wasNord && !wasOvpn) throw;
                Preferences.Client = previousClient;
                if (previousTcp.HasValue) Preferences.OpenVpnTcp = previousTcp.Value;
                if (ex is TimeoutException || Nord.GetState().NordTunnelUp || OpenVpn.Running)
                {
                    Preferences.Save();
                    throw;
                }
                string again;
                try
                {
                    Progress("Connecting again as before ...");
                    // with NordVPN's settings as they are now: SouthTray does not guess what each profile had before
                    if (wasOvpn) ConnectOpenVpn(back); else Connect(back);
                    Preferences.RestoreOnStartup = true;
                    Preferences.Save();
                    again = " Connected again with " + previousClient + ".";
                }
                catch (Exception rex) { again = " The connection from before could NOT be restored: " + rex.Message; }
                Log.Write("client change failed: " + ex.Message + again);
                throw new Exception(ex.Message + again);
            }
            Preferences.RestoreOnStartup = true; Preferences.Save();
        }
        // A disconnect that is meant: saved before anything is stopped, so that nothing sets the connection up again
        public void ForgetConnection() { if (Preferences.RestoreOnStartup) { Preferences.RestoreOnStartup = false; Preferences.Save(); } }
        public void DisconnectAny()
        {
            ForgetConnection();
            List<string> done = new List<string>();
            if (OpenVpn.Running) { DisconnectOpenVpn(); done.Add(Result); }
            if (Nord.GetState().NordTunnelUp) { Disconnect(); done.Add(Result); }
            Result = done.Count > 0 ? string.Join(" ", done.ToArray()) : "Not connected.";
        }
        // waits until traffic passes (after a restart the network may take a while)
        public bool WaitForNetwork(int seconds) { return WaitFor(delegate { return Nord.Probe(); }, seconds); }

        // ---- OpenVPN
        public void ConnectOpenVpn(Target t)
        {
            Preferences.RequireRoutes();
            OpenVpn.RequireUsableRoutes(Preferences);
            OpenVpn.RequireKnownSessions();
            OpenVpnSetup.Readiness ready = OpenVpn.Ready();
            if (!ready.Ready) throw new Exception(ready.Exe ? "OpenVPN cannot be used yet - missing: " + ready.Missing + "." : "OpenVPN is not installed: click \"Install OpenVPN\" in the window.");
            string[] cred = OpenVpn.Credentials(Preferences);
            if (cred[0].Length == 0 || cred[1].Length == 0) throw new Exception("The NordVPN service credentials for OpenVPN are missing: \"Service credentials\" in the window.");
            Stopwatch sw = Stopwatch.StartNew();
            Progress("Asking NordVPN for an OpenVPN server" + (t.Kind == "group" ? " in " + t.Value : "") + " ...");
            List<OpenVpnServer> servers = OpenVpn.Recommend(t, 3, Preferences.OpenVpnTcp);
            string problem = "";
            foreach (OpenVpnServer s in servers)
            {
                Progress("Connecting to " + s.Name + " with OpenVPN ...");
                string config = OpenVpn.MakeConfig(s, Preferences);
                if (Nord.GetState().NordTunnelUp) { Progress("Disconnecting NordVPN's own tunnel first ..."); Disconnect(); }
                OpenVpn.Start(config, cred[0], cred[1]);
                try
                {
                    problem = WaitOpenVpn(30);
                    if (problem.Length == 0) problem = OpenVpnTraffic("connected");
                }
                catch { OpenVpn.Stop(); throw; }
                if (problem.Length == 0)
                {
                    OpenVpn.ConfirmPolicy();
                    Preferences.Last = t; Preferences.Save();
                    Result = "Connected to " + s.Name + " with OpenVPN after " + Math.Round(sw.Elapsed.TotalSeconds) + " s." + BypassText(Preferences);
                    Log.Write("openvpn connect " + s.Host + ": " + Result);
                    return;
                }
                Log.Write("openvpn connect " + s.Host + " failed: " + problem);
                if (!OpenVpn.Stop()) { problem += "; openvpn could not be ended"; break; }
                if (problem.StartsWith(CredentialsRefused)) break;          // the next server will not accept them either
            }
            throw new Exception("Not connected with OpenVPN: " + problem + ".");
        }
        const string CredentialsRefused = "NordVPN refused the login (wrong service credentials - or, for a few minutes, too many devices or recent sessions on the account)";

        // "" when openvpn reports CONNECTED within the time, otherwise what went wrong
        string WaitOpenVpn(int seconds)
        {
            DateTime end = DateTime.Now.AddSeconds(seconds);
            while (DateTime.Now < end)
            {
                Thread.Sleep(500);
                OpenVpnManagementConnection m = OpenVpn.Session;
                if (m != null && m.AuthFailed) return CredentialsRefused + " (check them under \"Service credentials\")";
                if (!OpenVpn.Running)
                {
                    string tail = OpenVpn.LogTail(3);
                    if (tail.IndexOf("AUTH_FAILED", StringComparison.OrdinalIgnoreCase) >= 0) return CredentialsRefused + " (check them under \"Service credentials\")";
                    string why = m != null && m.Fatal.Length > 0 ? m.Fatal : tail;
                    return "openvpn ended" + (why.Length > 0 ? ": " + why : "");
                }
                if (m != null && m.State == "CONNECTED") return "";
            }
            OpenVpnManagementConnection last = OpenVpn.Session;
            return "no connection within " + seconds + " s" + (last != null && last.State.Length > 0 ? " (last state " + last.State + ")" : "");
        }
        // Right after openvpn connected: "" when traffic passes, otherwise what does not. With only the listed networks in the
        // tunnel the usual check goes out directly and says nothing about the tunnel: that is checked as well then.
        static string OpenVpnTraffic(string connected)
        {
            Thread.Sleep(1500);
            // Windows first checks whether another device has the tunnel's address, and uses its routes only after that: seconds
            WaitFor(delegate { return OpenVpn.CheckRoute() == RouteStatus.Tunnel || !OpenVpn.Running; }, 8);
            if (OpenVpn.CheckRoute() != RouteStatus.Tunnel) return connected + ", but the intended tunnel route is not verified";
            if (!OpenVpn.AppliedOnly) return Nord.ProbeTwice() ? "" : connected + ", but no traffic passes";
            if (OpenVpn.TunnelPasses()) return "";
            Thread.Sleep(2000);
            return OpenVpn.TunnelPasses() ? "" : connected + ", but nothing passes through the tunnel";
        }
        static string Few(List<string> names)
        {
            List<string> b = new List<string>(names);
            if (b.Count > 3) { int more = b.Count - 2; b.RemoveRange(2, more); b.Add(more + " more"); }
            return string.Join(", ", b.ToArray());
        }
        public static string BypassText(Settings c)
        {
            List<string> b = OpenVpn.Ticked(c).ConvertAll(delegate(RouteEntry e) { return e.Name; });
            if (c.OnlyListed)
            {
                string note = OnlyNote(c);
                return (b.Count > 0 ? " Only through the tunnel: " + Few(b) + "; everything else goes out directly." : "") + (note.Length > 0 ? " " + note : "");
            }
            return b.Count > 0 ? " Not through the tunnel: " + Few(b) + "." : "";
        }
        // what is probably not meant with "only the ticked networks through the tunnel"; "" when nothing is
        public static string OnlyNote(Settings c)
        {
            if (!c.OnlyListed) return "";
            List<RouteEntry> ticked = OpenVpn.Ticked(c);
            if (ticked.Count == 0) return "No network is ticked: nothing goes through the tunnel.";
            List<string> priv = new List<string>();
            foreach (RouteEntry e in ticked) if (e.Networks.Exists(OpenVpn.IsPrivate)) priv.Add(e.Name);
            return priv.Count == 0 ? "" : "Private networks cannot be reached through NordVPN: " + Few(priv) + ".";
        }
        // openvpn processes that earlier attempts left behind (OpenVpn.FindLeftovers)
        public void EndLeftovers()
        {
            Progress("Ending leftover openvpn processes ...");
            int ended = OpenVpn.EndLeftovers(), left = OpenVpn.LeftoverCount;
            bool ok = Nord.ProbeTwice();
            Result = (ended == 0 && left == 0 ? "No leftover openvpn process runs any more" : "Ended " + ended + " leftover openvpn process" + (ended == 1 ? "" : "es")) +
                     (left > 0 ? "; " + left + " could not be ended" : "") + (ok ? "." : ", but no traffic passes.");
            Log.Write("openvpn leftovers: " + Result);
        }
        public void StopOpenVpn()
        {
            Progress("Stopping OpenVPN ...");
            if (!OpenVpn.Stop()) throw new Exception("openvpn could not be ended: the connection may still be up. Try again, or end openvpn.exe in Task Manager.");
        }
        public void DisconnectOpenVpn()
        {
            Progress("Disconnecting OpenVPN ...");
            StopOpenVpn();
            bool ok = Nord.ProbeTwice();
            Result = "Disconnected (OpenVPN)" + (ok ? "." : ", but no traffic passes.");
            Log.Write("openvpn disconnect: " + Result);
        }
        // The bypass options changed while openvpn runs: rewrite them in its config, end openvpn and start it again with it -
        // the same server, about 10 s without tunnel; traffic goes out directly meanwhile. Not a restart in place (SIGHUP):
        // with the address set through the Interactive Service (ip-win32 netsh), openvpn 2.7.10 then skips deleting the
        // routes into the tunnel ("route gateway is not reachable"), and the old ones stay; and 2.7.9 hung in about half of
        // those restarts while closing the TAP adapter. An ended openvpn's routes and DNS rules are removed by the service.
        // Falls back to a full reconnect.
        // "In effect" means more than the same networks in the config: that openvpn connected with them and traffic passed
        // (OpenVpn.PolicyConfirmed). A session that was only started, or taken over, is checked first.
        bool InEffect()
        {
            if (OpenVpn.AppliedBypass() != OpenVpn.BypassKey(Preferences)) return false;
            if (OpenVpn.PolicyConfirmed) return true;
            if (!OpenVpn.Connected || OpenVpnTraffic("connected").Length > 0) return false;
            OpenVpn.ConfirmPolicy();
            return true;
        }
        public void ApplyOpenVpnBypass()
        {
            Preferences.RequireRoutes();
            OpenVpn.RequireUsableRoutes(Preferences);
            if (!OpenVpn.Running) { Result = "Saved: applies at the next OpenVPN connection."; return; }
            if (InEffect()) { Result = "Already in effect." + BypassText(Preferences); return; }
            OpenVpn.RequireKnownSessions();
            Stopwatch sw = Stopwatch.StartNew();
            for (int round = 0; round < 3; round++)                 // the options may change again while this runs
            {
                string want = OpenVpn.BypassKey(Preferences);
                if (round > 0 && InEffect()) break;
                Progress("Changing what goes through the tunnel ...");
                string candidate = OpenVpn.RewriteBypass(Preferences);
                if (candidate == null)
                {   // the running config is not one SouthTray can rebuild: a new one
                    ConnectOpenVpn(Preferences.Last);
                    Result = "Applied by connecting anew. " + Result;
                    return;
                }
                string problem;
                try
                {
                    string[] cred = OpenVpn.Credentials(Preferences);
                    OpenVpn.Start(candidate, cred[0], cred[1]);     // ends the running one first
                    problem = WaitOpenVpn(30);
                    if (problem.Length == 0) problem = OpenVpnTraffic("connected again");
                }
                catch (Exception ex) { problem = ex.Message; }
                if (problem.Length > 0)
                {
                    Log.Write("openvpn bypass change in place failed: " + problem + " - connecting anew");
                    // the last one only, and only its end
                    try { File.WriteAllText(Path.Combine(OpenVpn.Dir, "openvpn-failed-restart.log"), Nord.ReadTail(OpenVpn.LogFile, 64 * 1024)); } catch { }
                    ConnectOpenVpn(Preferences.Last);                       // writes a new config with the current options
                    Result = "Applied by connecting anew. " + Result;
                    return;
                }
                OpenVpn.ConfirmPolicy();
                Log.Write("openvpn bypass now: " + want + " (tunnel restarted, same server)");
            }
            if (!InEffect()) throw new Exception("The latest route change is still pending. Try again.");
            Result = "Applied while connected (the tunnel was restarted in " + Math.Round(sw.Elapsed.TotalSeconds) + " s)." + (BypassText(Preferences).Length > 0 ? BypassText(Preferences) : " Everything goes through the tunnel, except private networks.");
        }

        // the OpenVPN tunnel passes no traffic: end openvpn (that removes its routes), then connect once more
        public void RecoverOpenVpn(string why)
        {
            Progress("Reconnecting OpenVPN ...");
            StopOpenVpn();
            Thread.Sleep(2000);
            Log.Write("openvpn recovery (" + why + "): openvpn ended; traffic " + (Nord.ProbeTwice() ? "passes" : "does NOT pass") + " without it");
            ConnectOpenVpn(Preferences.Last);
            Result = why + " " + Result;
        }
#if TESTHOOKS
        // For testing only ("--do ovpn-authtest"): the whole start with credentials that must be refused. Changes no route.
        public void OpenVpnAuthTest()
        {
            string keep = Preferences.OvpnCred;
            Preferences.OvpnCred = OpenVpn.Protect("southtray-test-user\nwrong-password");
            try { ConnectOpenVpn(new Target()); Result = "UNEXPECTED: connected"; }
            catch (Exception ex) { Result = ex.Message; }
            finally { Preferences.OvpnCred = keep; }
            Log.Write("openvpn auth test: " + Result);
        }
#endif

        // ---- NordVPN's extras (see src\SouthTray.Shared\NordExtras.cs): the task "SouthTray extras" keeps the unticked ones
        // off and gives the ticked ones back. Changing NordVPN's settings restarts its service, which disconnects its VPN and
        // switches Meshnet off: the task does that only while NordVPN's tunnel is down and its app is closed. disconnectFirst:
        // disconnect here first and connect again afterwards; without it, a connected VPN stays and only the services are
        // dealt with. Meshnet is brought back. mustChange: settings that cannot be changed now are an error, not left for later.
        public bool OnlyLeft;                 // the last ApplyExtras left NordVPN's settings for later: nothing worth a notification
        public void ApplyExtras(bool disconnectFirst, bool allowSettings = true, bool mustChange = false)
        {
            OnlyLeft = false;
            if (!ExtrasTask.TakesWishes) throw new InvalidOperationException("SouthTray's task for NordVPN's extras is not set up, or its helper is older than this SouthTray: tick or untick an extra to set it up.");
            string updating = PendingUpdate.Blocks();
            if (updating.Length > 0) throw new InvalidOperationException("NordVPN's extras were left as they are: " + updating + ".");
            Extra off = Preferences.KeepOff;
            string unreadable;
            List<string> on = NordExtras.SwitchesOn(off, out unreadable);
            if (unreadable.Length > 0 && (off & (Extra.ThreatProtection | Extra.DarkWebMonitor)) != 0) Log.Write("NordVPN's settings cannot be read: " + unreadable);
            // switches that came back on after SouthTray had switched them off: doing it again would not last. The helper is
            // told to leave the switches of that extra alone.
            Extra skip = NordExtras.Of(on.FindAll(Preferences.AccountSwitches.Contains));
            on.RemoveAll(delegate(string k) { return (NordExtras.Of(new string[] { k }) & skip) != 0; });
            List<string> turnOff = new List<string>(on);
            on.AddRange(NordExtras.SwitchedOffBySouthTray(Extra.All & ~off));       // switched on again: needs the service restart too
            string protocol = allowSettings && NordExtras.ProtocolPending(Preferences.NordProtocol) ? Preferences.NordProtocol : null;
            if (!allowSettings) on.Clear();
            if (protocol != null) on.Add("protocol");             // also needs the service restart
            Target back = Preferences.Last;
            bool reconnect = on.Count > 0 && disconnectFirst && Nord.GetState().NordTunnelUp;
            if (!disconnectFirst && Nord.GetState().NordTunnelUp) { on.Clear(); allowSettings = false; protocol = null; }
            // nothing to change in NordVPN's settings (or only switches that are left): the helper leaves them alone
            if (on.Count == 0) allowSettings = false;
            if (!allowSettings) turnOff.Clear();
            DateTime asked = DateTime.Now;
            string id = RequestId.New(), left = "", triedBefore = Preferences.ExtrasTried;
            bool reserved = false;
            try
            {
                if (reconnect) Disconnect();
                if (on.Count > 0)
                {
                    left = CloseForSettings();
                    if (left.Length > 0)
                    {
                        if (reconnect || mustChange) throw new InvalidOperationException("NordVPN's settings were not changed: " + left + ".");
                        on.Clear(); turnOff.Clear(); allowSettings = false; protocol = null;
                    }
                }
                if (on.Count > 0)
                {   // the once-a-day limit counts from here, whatever becomes of this action afterwards
                    Preferences.ExtrasTried = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
                    Preferences.Save(); reserved = true;
                }
                Progress(on.Count > 0 ? "Changing NordVPN settings ..." : "Applying extra preferences ...");
                if (!ExtrasTask.Run(NordExtras.Wishes(off, protocol, id, allowSettings, skip)))
                    throw new InvalidOperationException("Cannot start " + ResetPaths.ExtrasTaskPath);
            }
            catch (TunnelLostException) { throw; }
            catch (Exception ex)
            {
                if (reserved) GiveBackTry(triedBefore);                 // it never started
                if (!reconnect || Nord.GetState().NordTunnelUp) throw;
                string recovery;
                try { Connect(back); recovery = Result; }
                catch (Exception reconnectError) { recovery = "Reconnect failed: " + reconnectError.Message; }
                throw new InvalidOperationException(ex.Message + " " + recovery, ex);
            }
            string line = "";
            bool finished = WaitFor(delegate { string l; bool r = Nord.ExtrasFinished(asked, id, out l); line = l; return r; }, 725);
            if (!finished) throw new TimeoutException("Extras outcome unknown. Check " + ExtrasTask.Log + " before retrying.");
            // "extras finished (id <id>, ok|deferred|partial|failed): <what was done>"
            Match outcome = Regex.Match(line, "^extras finished \\(id " + id + ", (ok|deferred|partial|failed)\\): (.+)$");
            string how = outcome.Groups[1].Value;
            string done = outcome.Success ? "NordVPN's extras (" + how + "): " + outcome.Groups[2].Value : "Invalid extras result.";
            Log.Write(done);
            if (how == "deferred" && reserved) GiveBackTry(triedBefore);
            // the switches that are off now, before any NordVPN app runs again: only one of these can "come back on"
            if (turnOff.Count > 0 && (how == "ok" || how == "partial"))
            {
                List<string> still = NordExtras.SwitchesOn(off, out unreadable);
                Preferences.SwitchWatch = unreadable.Length > 0 ? new List<string>() : turnOff.FindAll(delegate(string k) { return !still.Contains(k); });
                try { Preferences.Save(); } catch (Exception ex) { Log.Write("switched-off extras not noted: " + ex.Message); }
            }
            if (on.Count > 0)
            {
                WaitForNetwork(60);
                if (Nord.MeshSetting() == true && !Nord.GetState().Mesh) { try { Meshnet(null); } catch (TunnelLostException) { throw; } catch (Exception ex) { Log.Write("Meshnet not restored after the extras: " + ex.Message); } }
            }
            if (reconnect)
            {
                try { Connect(back); done += " " + Result; }
                catch (Exception ex) { throw new InvalidOperationException(done + " Reconnect failed: " + ex.Message, ex); }
            }
            // The NordVPN app sets some switches from the Nord account at its start (Dark Web Monitor). It was started just
            // now to bring Meshnet back or to connect again: does one come back? Later starts are watched by the tray.
            if (Preferences.SwitchWatch.Count > 0 && Nord.AppRunning())
            {
                List<string> returned = new List<string>();
                WaitFor(delegate { returned = Returned(Preferences, NordExtras.SwitchesOn(off), DateTime.Now); return returned.Count > 0 || !Nord.AppRunning(); }, 10);
                if (returned.Count > 0)
                {
                    LeaveReturned(Preferences, returned);
                    done += " " + NordExtras.Names(NordExtras.Of(returned)) + " was switched on again, probably from your Nord account: switch it off in the NordVPN app.";
                }
            }
            if (left.Length > 0) { done += " NordVPN's settings are left for later: " + left + "."; OnlyLeft = how == "ok"; }
            Result = done;
            if (!outcome.Success || how == "failed" || how == "partial" || (how == "deferred" && (allowSettings || mustChange)))
                throw new InvalidOperationException(done);
        }
        void GiveBackTry(string before)
        {
            Preferences.ExtrasTried = before;
            try { Preferences.Save(); } catch (Exception ex) { Log.Write("the time of the last extras change was not put back: " + ex.Message); }
        }
        // Of the switches that are on, those SouthTray switched off and saw off, at most three days ago: something switched
        // them on again. Later than that, it was more likely the user.
        internal static List<string> Returned(Settings s, List<string> on, DateTime now)
        {
            DateTime t;
            if (s.SwitchWatch.Count == 0 || !DateTime.TryParseExact(s.ExtrasTried, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out t) || (now - t).TotalDays > 3) return new List<string>();
            return on.FindAll(s.SwitchWatch.Contains);
        }
        // from now on they are left as they are, until they are seen off or their extra may run again
        internal static void LeaveReturned(Settings s, List<string> returned)
        {
            List<string> all = new List<string>(s.AccountSwitches);
            foreach (string k in returned) if (!all.Contains(k)) all.Add(k);
            s.AccountSwitches = all;
            s.SwitchWatch = s.SwitchWatch.FindAll(delegate(string k) { return !returned.Contains(k); });
            Log.Write(NordExtras.Names(NordExtras.Of(returned)) + " switched on again after SouthTray had switched it off (" + string.Join(", ", returned.ToArray()) + "): SouthTray leaves it until it is off");
            try { s.Save(); } catch (Exception ex) { Log.Write("switches that came back not saved: " + ex.Message); }
        }

        // Installs the newest NordVPN (SouthTray-admin.exe --update-nordvpn: from NordVPN's feed, hash and signature
        // checked). NordVPN's own VPN is disconnected first and connected again afterwards; the installer may switch
        // the extras back on, so they are switched off again.
        public void UpdateNordVpn()
        {
            string updating = PendingUpdate.Blocks();
            if (updating.Length > 0) throw new InvalidOperationException("Not started: " + updating + ".");
            bool wasVpn = Nord.GetState().NordTunnelUp;
            Target back = Preferences.Last;
            if (wasVpn) { Progress("Disconnecting before the update ..."); Disconnect(); }
            string before = NordFeed.Installed;
            Progress("Updating NordVPN (download and installation, a few minutes) ...");
            int exitCode;
            // longer than the helper takes at most (download 15 minutes, installer 30)
            string problem = ResetSetup.Request("--update-nordvpn", 50 * 60000, out exitCode);
            if (exitCode == 8 || exitCode == -2)
                throw new TimeoutException("The installer may still be running. Check installation before reconnecting.");
            string after = NordFeed.Installed;
            Log.Write("NordVPN update: " + before + " -> " + after + (problem.Length > 0 ? " (" + problem + ")" : ""));
            WaitForNetwork(120);
            // the installer may have switched extras on again; nothing to do when it was never started (administrator rights
            // not given). An unknown outcome of the helper ends this here: nothing else may work on NordVPN then.
            if (exitCode != -1 && Preferences.KeepOff != Extra.None && ExtrasTask.TakesWishes)
            {
                try { ApplyExtras(false); }
                catch (TimeoutException) { throw; }
                catch (TunnelLostException) { throw; }
                catch (Exception ex) { Log.Write("extras after the update: " + ex.Message); }
            }
            if (Nord.MeshSetting() == true && !Nord.GetState().Mesh) { try { Meshnet(null); } catch (TunnelLostException) { throw; } catch (Exception ex) { Log.Write("Meshnet not restored after the update: " + ex.Message); } }
            Version oldVersion, newVersion;
            bool updated = (exitCode == 0 || exitCode == 7) && Version.TryParse(before, out oldVersion) &&
                Version.TryParse(after, out newVersion) && newVersion > oldVersion;
            string done = updated ? "NordVPN updated to " + after + (exitCode == 7 ? ". Restart Windows." : ".") :
                "NordVPN update not confirmed. " + problem;
            if (wasVpn) { Connect(back); done += " " + Result; }
            Result = done;
            if (!updated) throw new Exception(done);
        }

        // on = null: only bring Meshnet into the state the app's setting asks for (used at sign-in)
        public void Meshnet(bool? on)
        {
            RequireNord();
            bool? setting = Nord.MeshSetting();
            if (setting == null) throw new Exception("Meshnet has never been set up in the NordVPN app. Switch it on there once.");
            bool want = on ?? setting.Value;
            Stopwatch sw = Stopwatch.StartNew();
            // With the VPN connected, switching Meshnet makes NordVPN rebuild the tunnel. Do that in safe steps instead:
            // disconnect, switch, connect again.
            bool reconnect = on != null && Nord.GetState().NordTunnelUp;
            Target back = Preferences.Last;
            bool win; DateTime st;
            // what would stop the switch is checked before anything is disconnected
            if (on != null && Nord.AppRunning(out win, out st) && win) throw new Exception("The NordVPN window is open. Close it first, or use its own Meshnet switch.");
            try { if (reconnect) Disconnect(); MeshnetSwitch(on, setting.Value, want, sw, reconnect, back); }
            catch (TunnelLostException) { throw; }
            catch (TimeoutException) { throw; }
            catch (Exception ex)
            {   // the VPN was on before: bring it back, and say whether that worked
                if (!reconnect || Nord.GetState().NordTunnelUp) throw;
                string again;
                try { Progress("Connecting again ..."); Connect(back); again = " The VPN was connected again."; Log.Write("reconnected after the failed Meshnet switch"); }
                catch (Exception rex) { again = " The VPN could NOT be connected again: " + rex.Message; Log.Write("no reconnect after the failed Meshnet switch: " + rex.Message); }
                throw new Exception(ex.Message + again);
            }
        }
        void MeshnetSwitch(bool? on, bool settingValue, bool want, Stopwatch sw, bool reconnect, Target back)
        {
            bool win; DateTime st;
            bool running = Nord.AppRunning(out win, out st);
            if (on != null && running)
            {   // The setting can only be changed while the app is closed: ended under the same rule as everywhere else
                // (CloseSettled). If traffic stops with it, the service is reset and Meshnet's setting is not touched.
                if (win) throw new Exception("The NordVPN window is open. Close it first, or use its own Meshnet switch.");
                if ((DateTime.Now - st).TotalSeconds < 40) { Progress("Waiting for the NordVPN app ..."); Nord.WaitReady(st, 45000); }
                string why;
                Nord.AppProcess app = Nord.OnlyApp(out why);
                Close closed = app == null ? Close.LeftOpen : CloseSettled(app, false, out why);
                if (closed == Close.LeftOpen) throw new Exception("The NordVPN app was not closed to switch Meshnet: " + why + ". Try again in a moment, or use the switch in the NordVPN app.");
                if (closed != Close.Closed) throw new TunnelLostException(Result + " Meshnet was not switched.");
                running = Nord.AppRunning(out win, out st);
                if (running) throw new Exception("The NordVPN app was started again meanwhile, so Meshnet was not switched. Try again.");
            }
            if (on != null && settingValue != want) Nord.SetMeshSetting(want);
            Progress((want ? "Switching Meshnet on" : "Switching Meshnet off") + " (the NordVPN app runs for a moment) ...");
            DateTime t = DateTime.Now;
            bool tunnelBefore = Nord.GetState().NordTunnelUp;
            if (!running) { Nord.StartApp(); st = t; }
            DateTime appStarted = st;
            bool ok = WaitFor(delegate { return Nord.GetState().Mesh == want; }, 75);
            if (ok && want)
            {   // the device list appears in the app's log a little later
                WaitFor(delegate { List<Peer> p; string s; DateTime w; try { return Nord.ReadMeshMap(out p, out s, out w) && w >= t.AddSeconds(-2); } catch { return false; } }, 15);
            }
            if (ok && !running && Nord.AppRunning(out win, out st)) appStarted = st;
            if (ok) Nord.WaitReady(appStarted, 40000);
            RefreshPeers();
            if (!ok)
            {
                Log.Write("meshnet " + (want ? "on" : "off") + " failed - the NordVPN app is left running");
                throw new Exception("Meshnet did not switch " + (want ? "on" : "off") + ". The NordVPN app was left running; open it to see why.");
            }
            string done = "Meshnet is " + (want ? "on" : "off") + " (took " + Math.Round(sw.Elapsed.TotalSeconds) + " s)";
            Log.Write("meshnet: " + done);
            if (reconnect) { Connect(back); Result = done + ". " + Result; }          // Connect ends the app when it is safe
            else if (EndResumed(tunnelBefore)) Result = done + ". NordVPN had connected the VPN by itself; it was disconnected again.";
            else { Result = done; CloseAppIfWanted(appStarted, Nord.GetState().NordTunnelUp); }
        }

        // When the app starts, it resumes a connection that was lost without a disconnect (its "LastVpnStateResumer", also with
        // auto-connect off). Started for Meshnet only, that is not wanted while OpenVPN is chosen or the VPN was disconnected.
        internal static bool Unwanted(Settings p, bool tunnelBefore, bool tunnelNow, bool window)
        {
            return tunnelNow && !tunnelBefore && !window && (p.OpenVpnMode || !p.RestoreOnStartup);
        }
        // Meshnet is there: the app has decided by then whether it resumes, but may still be connecting. true: disconnected
        bool EndResumed(bool tunnelBefore)
        {
            if (tunnelBefore || !Preferences.OpenVpnMode && Preferences.RestoreOnStartup) return false;
            WaitFor(delegate { return !Nord.Working(); }, 45);
            bool window; DateTime started;
            Nord.AppRunning(out window, out started);
            if (!Unwanted(Preferences, tunnelBefore, Nord.GetState().NordTunnelUp, window)) return false;
            Log.Write("NordVPN connected the VPN by itself when its app was started for Meshnet: disconnecting, " + (Preferences.OpenVpnMode ? "OpenVPN is chosen" : "the VPN was disconnected by choice"));
            Disconnect();                                                   // ends the app when it is safe
            return true;
        }

        // Takes over the device list from the app's log if it is newer than the stored one. Names already known are kept.
        static readonly object peersGate = new object();
        public bool RefreshPeers()
        {
            try
            {
                List<Peer> peers; string self; DateTime when;
                if (!Nord.ReadMeshMap(out peers, out self, out when)) return false;
                string stamp = when.ToString("yyyy-MM-dd HH:mm:ss.fffffff", System.Globalization.CultureInfo.InvariantCulture);
                lock (peersGate)        // the window, an action and the tray's app check may all get here
                {
                    if (string.CompareOrdinal(stamp, Preferences.PeersTime) < 0) return false;
                    foreach (Peer p in peers) foreach (Peer old in Preferences.Peers) if (p.Ip.Length > 0 && old.Ip == p.Ip) p.Name = old.Name;
                    if (stamp == Preferences.PeersTime && peers.Count == Preferences.Peers.Count)
                    {
                        bool same = true;
                        for (int i = 0; i < peers.Count; i++)
                            if (peers[i].Ip != Preferences.Peers[i].Ip || peers[i].Os != Preferences.Peers[i].Os || peers[i].Name != Preferences.Peers[i].Name) same = false;
                        if (same) return false;
                    }
                    Preferences.Peers = peers; Preferences.PeersTime = stamp;
                }
                Preferences.Save();
                return true;
            }
            catch (Exception ex) { Log.Write("Meshnet device list not readable: " + ex.Message); return false; }
        }
    }
}
