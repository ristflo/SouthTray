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

        // Ends the app if that is wanted - and only if it is safe: the app reports a settled state and traffic passes.
        // Afterwards traffic is checked again; if it is gone, the NordVPN service is restarted at once.
        void CloseAppIfWanted(DateTime appStarted)
        {
            if (!Preferences.CloseNordApp) return;
            if (AnalysisForm.IsOpen) { Log.Write("NordVPN app left running: the analysis window is open"); return; }
            bool win; DateTime st;
            if (!Nord.AppRunning(out win, out st) || win || st != appStarted) return;
            List<Nord.AppEvent> ev = Nord.AppStates(appStarted.AddSeconds(-2));
            // only on positive evidence: a state the app reported, and a settled one. Nothing reported (log changed,
            // rotated, not readable): leave it running.
            if (ev.Count == 0) { Log.Write("NordVPN app left running: it reported no state that can be read"); return; }
            if (!Nord.IsSettled(ev[ev.Count - 1].State)) { Log.Write("NordVPN app left running: it reports " + ev[ev.Count - 1].State); return; }
            if ((DateTime.Now - ev[ev.Count - 1].When).TotalSeconds < 4) Thread.Sleep(4000);
            bool? mesh = Nord.MeshSetting();
            if (mesh != null && mesh.Value != Nord.GetState().Mesh && (DateTime.Now - st).TotalSeconds < 120) { Log.Write("NordVPN app left running: Meshnet is still being set up"); return; }
            if (!Nord.ProbeTwice()) { Log.Write("NordVPN app left running: no traffic passes at the moment"); return; }
            if (!Nord.TryCloseSettled(st, ev[ev.Count - 1])) return;
            Log.Write("NordVPN app ended after the command");
            Thread.Sleep(4000);
            if (Nord.ProbeTwice()) return;
            Log.Write("no traffic after the NordVPN app was ended");
            RecoverNetwork("Traffic stopped after the NordVPN app was closed.");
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
            Log.Write("recovery (" + why + "): " + (back ? "the network is back, the VPN is disconnected" : started ? "the service was restarted, but traffic still does not pass" : "the reset task is missing - \"Set up reset\" in the window, or restart the PC"));
            // no word about the VPN here: it may be connected again a moment later (SouthTray, NordVPN's auto-connect, the
            // user). The window and the notification add the VPN state when they show the message (VpnNow).
            Result = why + (back ? " The NordVPN service was restarted." : " The automatic reset did not help: restart the PC.");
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
            if (unchanged && t.ToString() != Preferences.Last.ToString())
                throw new InvalidOperationException("NordVPN did not confirm the new location. The existing connection was left alone.");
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
            CloseAppIfWanted(appStarted);
        }

        // A connection attempt that does not finish must not be left to itself: while it runs, NordVPN blocks all other
        // traffic. Tell the app to stop; if that does not bring the network back, restart the service. Always throws.
        void Cancel(DateTime appStarted, string why)
        {
            Progress("Cancelling ...");
            DateTime sent = DateTime.Now;
            Nord.Send("-d");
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
            if (traffic && problem.Length == 0) { CloseAppIfWanted(appStarted); throw new Exception(why + " The attempt was cancelled; you are not connected to the VPN."); }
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
            CloseAppIfWanted(appStarted);
        }

        // ---- either client: what the tray's buttons and the double-click use
        public void ConnectAny(Target t, bool applyProtocol = false)
        {
            bool wasNord = Nord.GetState().NordTunnelUp, wasOvpn = OpenVpn.Running;
            Target back = Preferences.Last;
            bool? previousTcp = wasOvpn ? OpenVpn.ConfigTcp : null;
            string previousClient = wasOvpn ? "openvpn" : "nordvpn";
            string previousProtocol = NordExtras.ConnectionProtocol;
            string extras = "";
            try
            {
                if (Preferences.OpenVpnMode) ConnectOpenVpn(t);
                else
                {
                    RequireNord();
                    if (OpenVpn.Running) StopOpenVpn();
                    if (applyProtocol)
                    {
                        if (Nord.GetState().NordTunnelUp) Disconnect();
                        ApplyExtras(false);
                        extras = " " + Result;
                    }
                    Connect(t);
                    Result += extras;
                }
            }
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
                    if (wasOvpn) ConnectOpenVpn(back);
                    else
                    {
                        if (applyProtocol && previousProtocol.Length > 0 && previousProtocol != NordExtras.ConnectionProtocol)
                        {
                            Preferences.NordProtocol = NordExtras.ProtocolFromValue(previousProtocol);
                            ApplyExtras(false);
                        }
                        Connect(back);
                    }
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
        public void DisconnectAny()
        {
            Preferences.RestoreOnStartup = false; Preferences.Save();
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
                string config = OpenVpn.WriteConfig(s, Preferences);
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
        public void ApplyOpenVpnBypass()
        {
            Preferences.RequireRoutes();
            if (!OpenVpn.Running) { Result = "Saved: applies at the next OpenVPN connection."; return; }
            if (OpenVpn.AppliedBypass() == OpenVpn.BypassKey(Preferences)) { Result = "Already in effect." + BypassText(Preferences); return; }
            Stopwatch sw = Stopwatch.StartNew();
            for (int round = 0; round < 3; round++)                 // the options may change again while this runs
            {
                string want = OpenVpn.BypassKey(Preferences);
                if (OpenVpn.AppliedBypass() == want) break;
                Progress("Changing what goes through the tunnel ...");
                string candidate = OpenVpn.RewriteBypass(Preferences);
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
                    try { File.Copy(OpenVpn.LogFile, Path.Combine(OpenVpn.Dir, "openvpn-failed-restart.log"), true); } catch { }
                    ConnectOpenVpn(Preferences.Last);                       // writes a new config with the current options
                    Result = "Applied by connecting anew. " + Result;
                    return;
                }
                Log.Write("openvpn bypass now: " + want + " (tunnel restarted, same server)");
            }
            if (OpenVpn.AppliedBypass() != OpenVpn.BypassKey(Preferences)) throw new Exception("The latest route change is still pending. Try again.");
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

        // ---- NordVPN's extras (see NordExtras in Shared.cs): the task "SouthTray extras" keeps the unticked ones off and
        // gives the ticked ones back. Changing NordVPN's settings restarts its service, which disconnects its VPN and
        // switches Meshnet off: the task does that only while NordVPN's tunnel is down. disconnectFirst: disconnect here
        // first and connect again afterwards; without it, a connected VPN stays and only the services are dealt with.
        // Meshnet is brought back.
        public void ApplyExtras(bool disconnectFirst, bool allowSettings = true)
        {
            if (!ExtrasTask.TakesWishes || ResetSetup.HelperLevel() < AppInfo.HelperLevel) throw new Exception("SouthTray's task for NordVPN's extras is not set up, or its helper is older than this SouthTray: tick or untick an extra to set it up.");
            Extra off = Preferences.KeepOff;
            string unreadable;
            List<string> on = NordExtras.SwitchesOn(off, out unreadable);
            if (unreadable.Length > 0 && (off & (Extra.ThreatProtection | Extra.DarkWebMonitor)) != 0) Log.Write("NordVPN's settings cannot be read: " + unreadable);
            // switches the NordVPN app takes from the Nord account: switching them off here would not last
            List<string> fromAccount = Preferences.AccountSwitches;
            on.RemoveAll(fromAccount.Contains);
            List<string> turnOff = new List<string>(on);
            on.AddRange(NordExtras.SwitchedOffBySouthTray(Extra.All & ~off));       // switched on again: needs the service restart too
            string protocol = allowSettings && NordExtras.ProtocolPending(Preferences.NordProtocol) ? Preferences.NordProtocol : null;
            if (!allowSettings) on.Clear();
            if (protocol != null) on.Add("protocol");             // also needs the service restart
            Target back = Preferences.Last;
            bool reconnect = on.Count > 0 && disconnectFirst && Nord.GetState().NordTunnelUp;
            if (!disconnectFirst && Nord.GetState().NordTunnelUp) { on.Clear(); allowSettings = false; protocol = null; }
            // nothing to change in NordVPN's settings (or only switches from the account): the helper leaves them alone
            if (on.Count == 0) allowSettings = false;
            if (!allowSettings) turnOff.Clear();
            DateTime asked = DateTime.Now;
            string id = RequestId.New();
            try
            {
                if (reconnect) Disconnect();
                Progress(on.Count > 0 ? "Changing NordVPN settings ..." : "Applying extra preferences ...");
                if (!ExtrasTask.Run(NordExtras.Wishes(off, protocol, id, allowSettings)))
                    throw new InvalidOperationException("Cannot start " + ResetPaths.ExtrasTaskPath);
            }
            catch (Exception ex)
            {
                if (!reconnect || Nord.GetState().NordTunnelUp) throw;
                string recovery;
                try { Connect(back); recovery = Result; }
                catch (Exception reconnectError) { recovery = "Reconnect failed: " + reconnectError.Message; }
                throw new InvalidOperationException(ex.Message + " " + recovery, ex);
            }
            string line = "";
            bool finished = WaitFor(delegate { string l; bool r = Nord.ExtrasFinished(asked, id, out l); line = l; return r; }, 725);
            if (!finished) throw new TimeoutException("Extras outcome unknown. Check " + ExtrasTask.Log + " before retrying.");
            if (on.Count > 0)
            {
                WaitForNetwork(60);
                if (Nord.MeshSetting() == true && !Nord.GetState().Mesh) { try { Meshnet(null); } catch (Exception ex) { Log.Write("Meshnet not restored after the extras: " + ex.Message); } }
            }
            // "extras finished (id <id>, ok|deferred|partial|failed): <what was done>"
            Match outcome = Regex.Match(line, "^extras finished \\(id " + id + ", (ok|deferred|partial|failed)\\): (.+)$");
            string how = outcome.Groups[1].Value;
            string done = outcome.Success ? "NordVPN's extras (" + how + "): " + outcome.Groups[2].Value : "Invalid extras result.";
            Log.Write(done);
            if (reconnect)
            {
                try { Connect(back); done += " " + Result; }
                catch (Exception ex) { throw new InvalidOperationException(done + " Reconnect failed: " + ex.Message, ex); }
            }
            // The NordVPN app writes some switches from the Nord account at its start (Dark Web Monitor): while it runs (just
            // started to bring Meshnet back or to connect again, or already running), see whether what was switched off comes back.
            if (turnOff.Count > 0 && outcome.Success && (how == "ok" || how == "partial"))
            {
                List<string> returned = new List<string>();
                WaitFor(delegate { returned = NordExtras.SwitchesOn(off).FindAll(turnOff.Contains); return returned.Count > 0 || !Nord.AppRunning(); }, 10);
                if (returned.Count > 0)
                {
                    List<string> all = new List<string>(Preferences.AccountSwitches);
                    foreach (string k in returned) if (!all.Contains(k)) all.Add(k);
                    Preferences.AccountSwitches = all;
                    try { Preferences.Save(); } catch (Exception ex) { Log.Write("switches from the Nord account not saved: " + ex.Message); }
                    string names = NordExtras.Names(NordExtras.Of(returned));
                    Log.Write(names + " switched on again by the NordVPN app from the Nord account, right after SouthTray switched it off (" + string.Join(", ", returned.ToArray()) + "): SouthTray leaves it until it is off");
                    done += " " + names + " came back on from your Nord account: switch it off in the NordVPN app.";
                }
            }
            if (on.Count > 0 && how != "deferred" && outcome.Success)
            {
                Preferences.ExtrasTried = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
                Preferences.Save();
            }
            Result = done;
            if (!outcome.Success || how == "failed" || how == "partial" || (how == "deferred" && allowSettings))
                throw new InvalidOperationException(done);
        }

        // Installs the newest NordVPN (SouthTray-admin.exe --update-nordvpn: from NordVPN's feed, hash and signature
        // checked). NordVPN's own VPN is disconnected first and connected again afterwards; the installer may switch
        // the extras back on, so they are switched off again.
        public void UpdateNordVpn()
        {
            bool wasVpn = Nord.GetState().NordTunnelUp;
            Target back = Preferences.Last;
            if (wasVpn) { Progress("Disconnecting before the update ..."); Disconnect(); }
            string before = NordFeed.Installed;
            Progress("Updating NordVPN (download and installation, a few minutes) ...");
            int exitCode;
            string problem = ResetSetup.Request("--update-nordvpn", 40 * 60000, out exitCode);
            if (exitCode == 8 || exitCode == -2)
                throw new TimeoutException("The installer may still be running. Check installation before reconnecting.");
            string after = NordFeed.Installed;
            Log.Write("NordVPN update: " + before + " -> " + after + (problem.Length > 0 ? " (" + problem + ")" : ""));
            WaitForNetwork(120);
            if (Preferences.KeepOff != Extra.None && ExtrasTask.TakesWishes && ResetSetup.HelperLevel() >= AppInfo.HelperLevel) { try { ApplyExtras(false); } catch (Exception ex) { Log.Write("extras after the update: " + ex.Message); } }
            if (Nord.MeshSetting() == true && !Nord.GetState().Mesh) { try { Meshnet(null); } catch (Exception ex) { Log.Write("Meshnet not restored after the update: " + ex.Message); } }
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
            if (reconnect) Disconnect();
            try { MeshnetSwitch(on, setting.Value, want, sw, reconnect, back); }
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
            {   // The setting can only be changed while the app is closed. The app is ended under the same rule as everywhere
                // else (see the top of this file): it reports a settled state, unchanged for some seconds, and traffic passes.
                if (win) throw new Exception("The NordVPN window is open. Close it first, or use its own Meshnet switch.");
                if ((DateTime.Now - st).TotalSeconds < 40) { Progress("Waiting for the NordVPN app ..."); Nord.WaitReady(st, 45000); }
                List<Nord.AppEvent> before = Nord.AppStates(st.AddSeconds(-2));
                if (before.Count == 0) throw new Exception("The NordVPN app reports no state that can be read, so it is not closed to switch Meshnet. Use the switch in the NordVPN app.");
                if (!Nord.IsSettled(before[before.Count - 1].State)) throw new Exception("NordVPN is busy (" + before[before.Count - 1].State + "). Try again in a moment.");
                if ((DateTime.Now - before[before.Count - 1].When).TotalSeconds < 4) Thread.Sleep(4000);
                if (!Nord.ProbeTwice()) throw new Exception("No traffic passes at the moment, so the NordVPN app is not closed to switch Meshnet. Try again in a moment.");
                if (!Nord.TryCloseSettled(st, before[before.Count - 1])) throw new Exception("NordVPN changed during the check. Try again once it settles.");
                Thread.Sleep(800);
                running = Nord.AppRunning(out win, out st);
                if (running) throw new Exception("The NordVPN app could not be closed to switch Meshnet.");
            }
            if (on != null && settingValue != want) Nord.SetMeshSetting(want);
            Progress((want ? "Switching Meshnet on" : "Switching Meshnet off") + " (the NordVPN app runs for a moment) ...");
            DateTime t = DateTime.Now;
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
            else { Result = done; CloseAppIfWanted(appStarted); }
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
