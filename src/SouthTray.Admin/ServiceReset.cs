using System;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading;

namespace SouthTray
{
    // The same steps as Reset-NordVpnService.ps1 (which stays for running by hand), and the same log. The reset's last
    // line starts with "finished" - with the request's id: "finished (id <id>, ok|failed): ...", so that the tray takes
    // the line of its own request only. That line also goes into a small file of its own (RequestResult).
    // Nothing here ends the NordVPN app, in no state: while it connects, the timeout that ends a failed attempt lives in
    // it (see the rule at the top of SouthTray.cs). The reset works on the service alone; a change of NordVPN's settings
    // waits until no app runs.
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
        // null: the adapter could not be read
        static bool? HasGateway(NetworkInterface n)
        {
            try { foreach (GatewayIPAddressInformation g in n.GetIPProperties().GatewayAddresses) if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) return true; return false; }
            catch { return null; }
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
                    if (Carries(tap, HasGateway(n), HasDns(n))) return true;
                }
                return false;
            }
            catch { return true; }
        }
        // an adapter of NordVPN that is up: connected, unless both values were read and neither is there
        internal static bool Carries(bool tap, bool? gateway, bool? dns) { return tap || gateway != false || dns != false; }
        static bool? HasDns(NetworkInterface n)
        {
            try { foreach (IPAddress a in n.GetIPProperties().DnsAddresses) if (a.AddressFamily == AddressFamily.InterNetwork) return true; return false; }
            catch { return null; }
        }
        // for the log only: never a reason to stop
        static string TunnelText()
        {
            try
            {
                NetworkInterface t = Tunnel();
                if (t == null) return "tunnel adapter gone";
                bool? gateway = HasGateway(t);
                return "tunnel adapter " + t.OperationalStatus + ", default route into the tunnel: " + (gateway == null ? "unknown" : gateway.Value ? "yes" : "no");
            }
            catch (Exception ex) { return "tunnel adapter not readable (" + ex.Message + ")"; }
        }
        // why NordVPN's settings cannot be changed now: an app that runs could write them, too ("" when none runs)
        static string AppInTheWay()
        {
            try
            {
                Process[] apps = Process.GetProcessesByName("NordVPN");
                foreach (Process p in apps) p.Dispose();
                return apps.Length == 0 ? "" : "the NordVPN app is running";
            }
            catch (Exception ex) { return "whether the NordVPN app runs could not be checked (" + ex.Message + ")"; }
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
            if (!ServiceLock.Take(4 * 60000))
            {
                Finish(id, false, "not started - another change of NordVPN's services has been running for 4 minutes");
                return 1;
            }
            try
            {
                // the way back stays possible while an installer hangs; the tray does not ask for it by itself then
                string pending = PendingUpdate.Blocks();
                if (pending.Length > 0) Add("note: " + pending);
                Result r = Restart(null, null);
                Finish(id, r.Ok, r.Text);
                return r.Ok ? 0 : 1;
            }
            finally { ServiceLock.Release(); }
        }
        static void Finish(string id, bool ok, string text)
        {
            string line = "finished" + (id == null ? "" : " (id " + id + ", " + (ok ? "ok" : "failed") + ")") + ": " + text;
            RequestResult.Write(id, line);
            Add(line);
        }

        // Ok only when all three were seen: the service stopped, runs again, and traffic passes. Deferred: nothing was
        // touched. Changed: whileStopped ran to its end.
        public sealed class Result
        {
            public bool Stopped, Running, Traffic, Changed, ChangeFailed, Failed, Deferred;
            public string Text = "", Change = "";
            public bool Ok { get { return Stopped && Running && Traffic && !ChangeFailed && !Failed && !Deferred; } }
        }

        // what a restart does to the service, apart from Restart so that the offline tests can play a service that fails
        internal interface ISteps
        {
            bool Stop();                 // true: it is stopped now
            bool Start();                // true: it runs now
            bool Traffic();
            bool Running();              // asked again at the end: it may have crashed meanwhile
            void Say(string text);
        }
        // Once a stop was asked for, the start is always tried, whatever went wrong in between.
        internal static Result Cycle(ISteps s, Action whileStopped)
        {
            Result r = new Result(); string error = "";
            try
            {
                r.Stopped = s.Stop();
                if (!r.Stopped) s.Say("the service did not stop");
                if (whileStopped != null)
                {
                    if (!r.Stopped) { r.ChangeFailed = true; r.Change = "the service did not stop: nothing changed"; }
                    else
                    {
                        try { whileStopped(); r.Changed = true; }
                        catch (Exception ex) { r.ChangeFailed = true; r.Change = ex.Message; s.Say("change while stopped FAILED: " + ex.Message); }
                    }
                }
            }
            catch (Exception ex) { r.Failed = true; error = "stopping: " + ex.Message; }
            finally
            {
                if (whileStopped != null && !r.Changed && !r.ChangeFailed) { r.ChangeFailed = true; r.Change = "nothing changed (" + error + ")"; }
                try { r.Running = s.Start(); }
                catch (Exception ex) { r.Failed = true; error += (error.Length > 0 ? "; " : "") + "starting: " + ex.Message; }
            }
            try { r.Traffic = s.Traffic(); r.Running = s.Running(); }
            catch (Exception ex) { r.Failed = true; error += (error.Length > 0 ? "; " : "") + "checking: " + ex.Message; }
            r.Text = "service stopped: " + (r.Stopped ? "yes" : "NO") + ", runs again: " + (r.Running ? "yes" : "NO") + ", traffic passes: " + (r.Traffic ? "yes" : "NO") + (error.Length > 0 ? "; error " + error : "");
            return r;
        }

        sealed class RealService : ISteps
        {
            readonly System.ServiceProcess.ServiceController sc;
            public RealService(System.ServiceProcess.ServiceController controller) { sc = controller; }
            public void Say(string text) { Add(text); }
            public bool Running() { sc.Refresh(); return sc.Status == System.ServiceProcess.ServiceControllerStatus.Running; }
            // that removes the tunnel with its routes and DNS servers
            public bool Stop()
            {
                bool stopped = StopService(sc, Service, 25, Add);
                Thread.Sleep(1000);
                sc.Refresh(); Add("service " + sc.Status + ", " + TunnelText());
                return stopped && sc.Status == System.ServiceProcess.ServiceControllerStatus.Stopped;
            }
            public bool Start()
            {
                sc.Refresh();
                if (sc.Status != System.ServiceProcess.ServiceControllerStatus.Running && sc.Status != System.ServiceProcess.ServiceControllerStatus.StartPending) sc.Start();
                return WaitStatus(sc, System.ServiceProcess.ServiceControllerStatus.Running, 30);
            }
            // the network itself: a connection attempt that went wrong can leave the adapter without address and gateway
            public bool Traffic()
            {
                if (WaitTraffic(20)) return true;
                int routes = 0; bool unknown = false;
                foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (n.OperationalStatus != OperationalStatus.Up) continue;
                    bool? gateway = HasGateway(n);
                    if (gateway == null) unknown = true; else if (gateway.Value) routes++;
                }
                Add("no traffic 20 s after the restart; default routes: " + routes + (unknown ? " (an adapter could not be read)" : ""));
                if (routes > 0 || unknown) return false;
                DateTime end = DateTime.Now.AddSeconds(60);                    // for all adapters together: the task may run 15 minutes at most
                foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    bool dhcp = false;
                    try { dhcp = n.OperationalStatus == OperationalStatus.Up && Physical(n) && n.GetIPProperties().GetIPv4Properties().IsDhcpEnabled; } catch { }
                    int left = (int)(end - DateTime.Now).TotalMilliseconds;
                    if (!dhcp || left < 1000) continue;
                    ProcessStartInfo si = new ProcessStartInfo(ResetPaths.SystemTool("ipconfig.exe"), "/renew \"" + n.Name + "\"");
                    si.UseShellExecute = false; si.CreateNoWindow = true;
                    using (Process p = Process.Start(si)) { if (!p.WaitForExit(Math.Min(left, 30000))) { try { p.Kill(); } catch { } } }
                    Add("asked for a new DHCP lease on \"" + n.Name + "\"");
                }
                return WaitTraffic(25);
            }
        }

        // Stops a service; when it does not stop in time, its process is ended - the one Windows names for this service
        // right then, if it runs the service's program (ServiceApi.EndProcess). true: it is stopped
        public static bool StopService(System.ServiceProcess.ServiceController sc, string name, int seconds, Action<string> say)
        {
            sc.Refresh();
            if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Stopped) return true;
            try { if (sc.Status != System.ServiceProcess.ServiceControllerStatus.StopPending) sc.Stop(); }
            catch (Exception ex) { say(name + ": refused to stop (" + ex.Message + ")"); }
            if (WaitStatus(sc, System.ServiceProcess.ServiceControllerStatus.Stopped, seconds)) return true;
            string ended = ServiceApi.EndProcess(name);
            say(name + ": did not stop within " + seconds + " s - " + ended);
            return WaitStatus(sc, System.ServiceProcess.ServiceControllerStatus.Stopped, 10);
        }

        // Stops nordvpn-service, runs whileStopped (if it really stopped), starts it again and checks the traffic.
        // label null: the reset (the caller writes its "finished" line). Otherwise every line starts with "<label>: "
        // and the last one is "<label>: done: ...", so that it is never taken for the end of a reset. A failure of
        // whileStopped is in the result (ChangeFailed, Change), and the service is started again all the same.
        // With whileStopped, nothing is touched while the NordVPN app runs (Deferred) - except to put back the files from
        // before (evenWithApp). The caller holds ServiceLock.
        public static Result Restart(string label, Action whileStopped, bool evenWithApp = false)
        {
            prefix = label == null ? "" : label + ": ";
            try
            {
                using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(Service))
                {
                    string before; try { before = sc.Status.ToString(); } catch { before = "missing"; }
                    Add((label == null ? "reset requested" : "restart of the service") + " (SouthTray " + AppInfo.Version + "); before: service " + before + ", " + TunnelText());
                    if (whileStopped != null && !evenWithApp)
                    {
                        string why = AppInTheWay();
                        if (why.Length > 0) { Add("left for later: " + why); return new Result { Deferred = true, Text = why, Change = why }; }
                    }
                    Result res = Cycle(new RealService(sc), whileStopped);
                    res.Text += "; " + TunnelText();
                    if (label != null) Add("done: " + res.Text);
                    return res;
                }
            }
            finally { prefix = ""; }
        }
    }
}
