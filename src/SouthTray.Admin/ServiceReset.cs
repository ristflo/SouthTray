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
                    int session;
                    using (Process self = Process.GetCurrentProcess()) session = self.SessionId;
                    foreach (Process app in Process.GetProcessesByName("NordVPN"))
                    using (app)
                    {
                        if (app.SessionId != session) { Add("another session's app left running"); continue; }
                        if (whileStopped != null && app.MainWindowHandle != IntPtr.Zero)
                            throw new InvalidOperationException("Close the NordVPN window before applying settings.");
                        if (!app.HasExited) app.Kill();
                    }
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
}
