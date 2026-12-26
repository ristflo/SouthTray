using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace SouthTray
{
    // Where to connect: the fastest server, or a country. In both cases NordVPN picks the server itself.
    // Connecting to a server picked from NordVPN's list by name is deliberately not offered: servers that look idle there
    // can be dead, and NordVPN then retries without end while it blocks all other traffic. That happened twice.
    sealed class Target
    {
        public string Kind = "quick";      // quick | group
        public string Value = "";          // the country
        public string Label { get { return Kind == "group" ? Value : "fastest server"; } }
        public override string ToString() { return Kind + "|" + Value; }
        public static Target Parse(string text)
        {
            Target t = new Target();
            string[] p = (text ?? "").Split('|');
            if (p.Length >= 2 && p[0] == "group" && p[1].Length > 0) { t.Kind = "group"; t.Value = p[1]; }
            return t;
        }
    }

    sealed class Peer { public string Name = "", Ip = "", Os = ""; }

    sealed class Settings
    {
        public bool CloseNordApp = true;       // end the NordVPN app whenever it runs without an open window
        // NordVPN's extras: ticked (true) = SouthTray leaves it as NordVPN has it (and gives back only what it changed itself);
        // unticked = SouthTray keeps it off. By default (no value in settings.txt) NordVPN's updater and its analytics are
        // kept off, Threat Protection and Dark Web Monitor left alone. A saved value always wins.
        public bool AllowThreat = true, AllowDarkWeb = true, AllowUpdater = false, AllowAnalytics = false;
        public Extra KeepOff
        {
            get
            {
                return (AllowThreat ? Extra.None : Extra.ThreatProtection) | (AllowDarkWeb ? Extra.None : Extra.DarkWebMonitor) |
                       (AllowUpdater ? Extra.None : Extra.Updater) | (AllowAnalytics ? Extra.None : Extra.Analytics);
            }
        }
        public string ExtrasTried = "";        // when SouthTray last changed NordVPN's settings by itself (yyyy-MM-dd HH:mm:ss): at most once a day
        // switches of NordVPN's settings that the NordVPN app set on again from the Nord account right after SouthTray had
        // switched them off (Dark Web Monitor follows the account): SouthTray leaves them and says so, until they are off.
        // Replaced as a whole, never changed in place (read on other threads).
        public List<string> AccountSwitches = new List<string>();
        public string UpdateNotified = "";     // the NordVPN version a notice was shown for
        public bool Lookup = true;             // ask api.nordvpn.com where the connection ends
        public Target Last = new Target();
        public string Client = "nordvpn";      // nordvpn | openvpn: what connects the VPN
        public bool RestoreOnStartup;                   // the VPN was connected by choice: connect again after a restart
        // OpenVPN: which traffic goes into the tunnel. false: everything except the ticked networks; true: only the ticked
        // networks, everything else goes out directly. Each of the two keeps its own ticks (RouteEntry.BypassSelected, IncludeSelected).
        public bool OnlyListed;
        // OpenVPN: the networks of that list, from bypass-networks.txt (RouteList), not from settings.txt.
        // Replaced as a whole when entries are added or removed, so that a reader on another thread never sees half a change.
        public List<RouteEntry> Bypass = new List<RouteEntry>();
        public string BypassProblem = "";      // lines of bypass-networks.txt that were not understood
        public string OvpnCred = "";           // OpenVPN: NordVPN service credentials, protected for this Windows account
        public bool OpenVpnTcp;                   // OpenVPN: TCP instead of UDP
        public string NordProtocol = "auto";   // the NordVPN app's protocol, see NordExtras.Protocols ("auto": NordVPN's choice, left alone)
        public bool OpenVpnMode { get { return Client == "openvpn"; } }
        public string Self = "";               // name of this device in Meshnet
        public string PeersTime = "";
        public List<Peer> Peers = new List<Peer>();

        List<string> baseline;
        public static Settings Load()
        {
            Settings s = new Settings();
            List<RouteEntry> old = s.ReadValues(ReadSettings());
            s.baseline = s.Values();
            s.LoadBypass(old);
            return s;
        }

        static string[] ReadSettings()
        {
            try { return File.ReadAllLines(Paths.SettingsFile, new UTF8Encoding(false, true)); }
            catch (FileNotFoundException) { return new string[0]; }
            catch (DirectoryNotFoundException) { return new string[0]; }
        }

        List<RouteEntry> ReadValues(IEnumerable<string> lines)
        {
            Settings s = this;
            List<RouteEntry> old = null;
            List<string> custom = new List<string>();
            s.Peers = new List<Peer>();
            foreach (string line in lines)
                {
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = line.Substring(0, eq).Trim(), v = line.Substring(eq + 1);
                    if (k == "close_nordvpn_app") s.CloseNordApp = v.Trim() != "0";
                    else if (k == "allow_threat_protection") s.AllowThreat = v.Trim() != "0";
                    else if (k == "allow_dark_web_monitor") s.AllowDarkWeb = v.Trim() != "0";
                    else if (k == "allow_nordvpn_updater") s.AllowUpdater = v.Trim() != "0";
                    else if (k == "allow_analytics") s.AllowAnalytics = v.Trim() != "0";
                    else if (k == "extras_settings_changed") s.ExtrasTried = v.Trim();
                    else if (k == "extras_from_account")
                    {
                        List<string> keys = new List<string>();
                        foreach (string key in v.Split(',')) { string t = key.Trim(); if (Regex.IsMatch(t, "^\\w+$") && !keys.Contains(t)) keys.Add(t); }
                        s.AccountSwitches = keys;
                    }
                    else if (k == "nordvpn_update_notified") s.UpdateNotified = v.Trim();
                    else if (k == "lookup") s.Lookup = v.Trim() != "0";
                    else if (k == "last") s.Last = Target.Parse(v);
                    else if (k == "client") s.Client = v.Trim() == "openvpn" ? "openvpn" : "nordvpn";
                    else if (k == "want_vpn") s.RestoreOnStartup = v.Trim() == "1";
                    // up to 1.8 (see RouteList.AddOld)
                    else if (k == "ovpn_bypass_192168") RouteList.AddOld(ref old, "Local networks", v.Trim() == "1", "192.168.0.0/16", "");
                    else if (k == "ovpn_bypass_custom") { List<string> l; string bad; if (OpenVpn.ParseNetworks(v, out l, out bad)) custom = l; }
                    else if (k == "ovpn_credentials") s.OvpnCred = v.Trim();
                    else if (k == "ovpn_protocol") s.OpenVpnTcp = v.Trim() == "tcp";
                    else if (k == "ovpn_only_listed") s.OnlyListed = v.Trim() == "1";
                    else if (k == "nordvpn_protocol") s.NordProtocol = Array.IndexOf(NordExtras.Protocols, v.Trim()) >= 0 ? v.Trim() : "auto";
                    else if (k == "self") s.Self = v;
                    else if (k == "peers_time") s.PeersTime = v;
                    else if (k == "peer")
                    {
                        string[] p = v.Split('|');
                        if (p.Length >= 3) { Peer peer = new Peer(); peer.Name = p[0]; peer.Ip = p[1]; peer.Os = p[2]; s.Peers.Add(peer); }
                    }
                }
            foreach (string n in custom) RouteList.AddOld(ref old, n, true, n, "");
            return old;
        }
        // bypass-networks.txt; created when missing - from the old settings keys, plus the release's default entries
        public void RequireRoutes()
        {
            if (BypassProblem.Length > 0) throw new IOException("Cannot apply bypass-networks.txt: " + BypassProblem);
        }
        void LoadBypass(List<RouteEntry> old)
        {
            if (!File.Exists(RouteList.FilePath))
            {
                Bypass = RouteList.WithDefaults(old ?? new List<RouteEntry>());
                try { RouteList.Save(Bypass, true); }
                catch (Exception ex) { BypassProblem = ex.Message; }
            }
            else ReloadRoutes();
        }
        bool ReloadRoutes()
        {
            string problem;
            List<RouteEntry> candidate = RouteList.Load(out problem);
            BypassProblem = problem;
            if (problem.Length > 0)
            {
                Log.Write("bypass-networks.txt unchanged: " + problem);
                return false;
            }
            Bypass = candidate;
            return true;
        }
        public bool ReloadBypassIfChanged()
        {
            return (BypassProblem.Length > 0 || RouteList.ChangedOutside) && ReloadRoutes();
        }
        public void SaveBypass()
        {
            RequireRoutes();
            try { RouteList.Save(Bypass); }
            catch (Exception ex) { ReloadRoutes(); BypassProblem = ex.Message; throw; }
        }

        public void SaveRouteChoice(bool only)
        {
            bool priorMode = OnlyListed;
            string backup = RouteList.FilePath + "." + Guid.NewGuid().ToString("N") + ".bak";
            RequireRoutes();
            RouteList.Save(Bypass, false, backup);
            try
            {
                OnlyListed = only;
                Save();
            }
            catch
            {
                OnlyListed = priorMode;
                if (RouteList.ChangedOutside || !File.Exists(backup))
                    throw new IOException("Route mode was not saved. Check the routing file and " + backup);
                File.Replace(backup, RouteList.FilePath, null, true);
                ReloadRoutes();
                throw;
            }
            File.Delete(backup);
        }

        // A process may retain a settings object across CLI actions. Only write fields
        // changed since this instance last loaded or saved, including the peer list as a group.
        static readonly object saveGate = new object();
        static readonly Mutex saveMutex = new Mutex(false, OldNames.SettingsLock);
        public void Save()
        {
            lock (saveGate)
            {
                bool owned = false;
                try
                {
                    try { owned = saveMutex.WaitOne(5000); } catch (AbandonedMutexException) { owned = true; }
                    if (!owned) throw new IOException("Another SouthTray process is saving settings. Try again.");
                    WriteFile();
                }
                catch (Exception ex)
                {
                    if (baseline != null) ReadValues(baseline);
                    Log.Write("settings not saved: " + ex.Message);
                    throw;
                }
                finally { if (owned) saveMutex.ReleaseMutex(); }
            }
        }
        List<string> Values()
        {
            List<string> l = new List<string>();
            l.Add("close_nordvpn_app=" + (CloseNordApp ? "1" : "0"));
            l.Add("allow_threat_protection=" + (AllowThreat ? "1" : "0"));
            l.Add("allow_dark_web_monitor=" + (AllowDarkWeb ? "1" : "0"));
            l.Add("allow_nordvpn_updater=" + (AllowUpdater ? "1" : "0"));
            l.Add("allow_analytics=" + (AllowAnalytics ? "1" : "0"));
            l.Add("extras_settings_changed=" + ExtrasTried);
            l.Add("extras_from_account=" + string.Join(",", AccountSwitches.ToArray()));
            l.Add("nordvpn_update_notified=" + UpdateNotified);
            l.Add("lookup=" + (Lookup ? "1" : "0"));
            l.Add("last=" + Last);
            l.Add("client=" + Client);
            l.Add("want_vpn=" + (RestoreOnStartup ? "1" : "0"));
            l.Add("ovpn_credentials=" + OvpnCred);
            l.Add("ovpn_protocol=" + (OpenVpnTcp ? "tcp" : "udp"));
            l.Add("ovpn_only_listed=" + (OnlyListed ? "1" : "0"));
            l.Add("nordvpn_protocol=" + NordProtocol);
            l.Add("self=" + Self);
            l.Add("peers_time=" + PeersTime);
            foreach (Peer p in new List<Peer>(Peers)) l.Add("peer=" + p.Name + "|" + p.Ip + "|" + p.Os);
            return l;
        }

        static string Field(string line)
        {
            int equals = line.IndexOf('=');
            return equals < 0 ? "" : line.Substring(0, equals).Trim();
        }
        List<string> Merge(out List<string> persisted)
        {
            List<string> current = Values();
            persisted = current;
            if (baseline == null) return current;
            string[] disk = ReadSettings();
            Settings latest = new Settings();
            latest.ReadValues(disk);
            persisted = latest.Values();
            List<string> merged = new List<string>(persisted);
            HashSet<string> changed = new HashSet<string>();
            foreach (string line in current) if (!baseline.Contains(line)) changed.Add(Field(line));
            foreach (string line in baseline) if (!current.Contains(line)) changed.Add(Field(line));
            merged.RemoveAll(delegate(string line) { return changed.Contains(Field(line)); });
            foreach (string line in current) if (changed.Contains(Field(line))) merged.Add(line);
            HashSet<string> known = new HashSet<string>(current.ConvertAll(Field));
            known.Add("peer");
            foreach (string line in disk)
                if (!known.Contains(Field(line)) && !Field(line).StartsWith("ovpn_bypass_", StringComparison.Ordinal)) merged.Add(line);
            return merged;
        }
        public void RefreshPreferences()
        {
            lock (saveGate)
            {
                List<string> persisted;
                List<string> merged = Merge(out persisted);
                if (string.Join("\n", Values()) != string.Join("\n", merged)) ReadValues(merged);
                baseline = persisted;
            }
        }
        void WriteFile()
        {
            Directory.CreateDirectory(Paths.DataDirectory);
            List<string> persisted;
            List<string> merged = Merge(out persisted);
            string tmp = Paths.SettingsFile + ".new";
            File.WriteAllLines(tmp, merged.ToArray());
            if (File.Exists(Paths.SettingsFile)) File.Replace(tmp, Paths.SettingsFile, null, true);
            else File.Move(tmp, Paths.SettingsFile);
            ReadValues(merged);
            baseline = Values();
        }
    }
}
