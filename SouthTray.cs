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
// Files: Shared.cs (shared with SouthTray-admin.exe), this file (the tray), SouthTrayAdmin.cs (everything that needs
// administrator rights). Build: Build-SouthTrayPortable.ps1 (the C# 5 compiler that is part of Windows; no other
// dependencies). Install on this PC: Install-SouthTrayDev.ps1. The exe runs from any folder and keeps its settings there.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("SouthTray")]
[assembly: AssemblyDescription("Unofficial tray control for NordVPN: status, connect, location, Meshnet")]

namespace SouthTray
{
    // ------------------------------------------------------------------ small helpers
    static class Paths
    {
        static readonly string Local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        public static readonly string Self = Assembly.GetExecutingAssembly().Location;
        public static readonly string Installed = Path.Combine(Local, "WindowsOptimization\\SouthTray");
        // Installed (Install-SouthTrayDev.ps1): settings and log in %LOCALAPPDATA%\WindowsOptimization\SouthTray.
        // Portable (the exe anywhere else, e.g. copied to another PC): settings and log next to the exe, if that folder is writable.
        public static readonly bool Portable = !string.Equals(Path.GetDirectoryName(Self).TrimEnd('\\'), Installed, StringComparison.OrdinalIgnoreCase);
        public static readonly string Home = Portable && Writable(Path.GetDirectoryName(Self)) ? Path.GetDirectoryName(Self) : Portable ? Path.Combine(Local, "SouthTray") : Installed;
        static bool Writable(string dir)
        {
            try
            {
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\'), d = dir.TrimEnd('\\');
                if (string.Equals(d, pf, StringComparison.OrdinalIgnoreCase) || d.StartsWith(pf + "\\", StringComparison.OrdinalIgnoreCase)) return false;
                // a new file with a unique name, created only if it does not exist, and removed when closed
                string probe = Path.Combine(dir, "SouthTray-" + Guid.NewGuid().ToString("N") + ".write-test");
                using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) { }
                return true;
            }
            catch { return false; }
        }
        public static readonly string SettingsFile = Path.Combine(Home, "settings.txt");
        public static readonly string LogFile = Path.Combine(Home, "SouthTray.log");
        public static readonly string NordData = Path.Combine(Local, "NordVPN");
        public static readonly string NordLogs = Path.Combine(NordData, "logs");
        public static readonly string MeshDb = Path.Combine(NordData, "Settings\\meshnet.db");
        public static readonly string ServerFile = Path.Combine(NordData, "servers_v2.json");

        static string nordExe;
        public static string NordExe
        {
            get
            {
                if (nordExe != null) return nordExe;
                string found = null;
                try
                {   // the nordvpn:// link handler names the program
                    using (RegistryKey k = Registry.ClassesRoot.OpenSubKey("nordvpn\\shell\\open\\command"))
                    {
                        string cmd = k == null ? null : k.GetValue("") as string;
                        Match m = cmd == null ? Match.Empty : Regex.Match(cmd, "^\"([^\"]+)\"");
                        if (m.Success && File.Exists(m.Groups[1].Value)) found = m.Groups[1].Value;
                    }
                }
                catch { }
                if (found == null)
                {
                    string def = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NordVPN\\NordVPN.exe");
                    if (File.Exists(def)) found = def;
                }
                nordExe = found ?? "";
                return nordExe;
            }
        }
    }

    // The first start under the new name: settings, log and autostart entry of the copy that was called NordTray (up to 1.10).
    // A portable copy finds its settings in its own folder; otherwise they are copied from the old folder, which stays.
    static class TakeOver
    {
        public static void Settings()
        {
            try
            {
                string oldLog = Path.Combine(Paths.Home, OldNames.App + ".log");
                if (File.Exists(oldLog) && !File.Exists(Paths.LogFile)) File.Move(oldLog, Paths.LogFile);
            }
            catch { }       // an old copy may still write to it
            try
            {
                if (File.Exists(Paths.SettingsFile)) return;
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                foreach (string old in new string[] { Path.Combine(local, "WindowsOptimization\\" + OldNames.App), Path.Combine(local, OldNames.App) })
                {
                    if (!File.Exists(Path.Combine(old, "settings.txt")) || Paths.Portable && Paths.Home == Path.GetDirectoryName(Paths.Self)) continue;
                    // the running OpenVPN connection first: its record and config; the settings last, so that a failure is tried again
                    foreach (string f in new string[] { "openvpn\\session.dat", "openvpn\\" + OldNames.Config, "bypass-networks.txt", "settings.txt" })
                    {
                        string from = Path.Combine(old, f), to = Path.Combine(Paths.Home, f);
                        if (!File.Exists(from) || File.Exists(to)) continue;
                        Directory.CreateDirectory(Path.GetDirectoryName(to));
                        File.Copy(from, to);
                    }
                    Log.Write("settings taken over from " + old + " (the program was called " + OldNames.App + " before)");
                    return;
                }
            }
            catch (Exception ex) { Log.Write("settings of the old copy not taken over: " + ex.Message); }
        }
        // The old autostart entry becomes this copy's when it started a copy in this very folder, or one that is gone
        public static void Autostart()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                {
                    string v = k == null ? null : k.GetValue(OldNames.App) as string;
                    if (v == null) return;
                    string exe = v.Trim().Trim('"');
                    if (File.Exists(exe) && !ResetPaths.SamePath(Path.GetDirectoryName(exe), Path.GetDirectoryName(Paths.Self))) return;
                    if (k.GetValue("SouthTray") == null) k.SetValue("SouthTray", "\"" + Paths.Self + "\"");
                    k.DeleteValue(OldNames.App, false);
                    Log.Write("autostart entry taken over from " + OldNames.App);
                }
            }
            catch (Exception ex) { Log.Write("autostart entry of the old copy not taken over: " + ex.Message); }
        }
    }

    // Takes out what identifies the person or the PC in a text meant for sharing: the PC's and the user's name, the
    // profile folder, Meshnet addresses (100.64.0.0/10) and local IPv4 addresses
    static class Redact
    {
        public static string Text(string text)
        {
            string r = text;
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (profile.Length > 3) r = Regex.Replace(r, Regex.Escape(profile), "%USERPROFILE%", RegexOptions.IgnoreCase);
            foreach (string name in new string[] { Environment.MachineName, Environment.UserName, Environment.UserDomainName })
                if (!string.IsNullOrEmpty(name) && name.Length >= 3) r = Regex.Replace(r, "\\b" + Regex.Escape(name) + "\\b", "<" + (name == Environment.MachineName ? "pc" : "user") + ">", RegexOptions.IgnoreCase);
            r = Regex.Replace(r, "\\b100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.\\d{1,3}\\.\\d{1,3}\\b", "100.x.x.x");
            r = Regex.Replace(r, "\\b(10|192\\.168|172\\.(1[6-9]|2[0-9]|3[01]))(\\.\\d{1,3}){2,3}\\b", delegate(Match m) { return m.Value.StartsWith("10.") && m.Value.EndsWith(".0.0") ? m.Value : "<local address>"; });
            return r;
        }
    }

    static class Log
    {
        static readonly object gate = new object();
        public static void Write(string text)
        {
            try { lock (gate) SmallLog.Append(Paths.LogFile, text); }       // keeps the newer half when it grows past 256 KB
            catch { }
        }
    }

    // Minimal JSON reader: objects become Dictionary<string, object>, arrays List<object>, numbers double. Strict (RFC 8259):
    // the whole text must be one value (nothing after it), only JSON's escapes and numbers, at most 64 levels deep, 8 MB.
    sealed class Json
    {
        readonly string s; int i;
        Json(string text) { s = text; }
        public static object Parse(string text)
        {
            if (text.Length > 8 * 1048576) throw new FormatException("JSON: larger than 8 MB");
            Json j = new Json(text); j.Ws();
            object v = j.Value(0); j.Ws();
            if (j.i != text.Length) throw new FormatException("JSON: text after the end at " + j.i);
            return v;
        }
        public static Dictionary<string, object> Obj(object o) { return o as Dictionary<string, object>; }
        public static string Str(Dictionary<string, object> d, string key)
        {
            object v; if (d == null || !d.TryGetValue(key, out v) || v == null) return "";
            if (v is bool) return ((bool)v) ? "true" : "false";
            if (v is double) return ((double)v).ToString(CultureInfo.InvariantCulture);
            return v as string ?? "";
        }
        void Ws() { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++; }
        void Expect(char c) { if (i >= s.Length || s[i] != c) throw new FormatException("JSON: expected " + c + " at " + i); i++; }
        object Value(int depth)
        {
            if (depth > 64) throw new FormatException("JSON: nested deeper than 64 levels");
            if (i >= s.Length) throw new FormatException("JSON: unexpected end");
            char c = s[i];
            if (c == '{')
            {
                i++; Dictionary<string, object> d = new Dictionary<string, object>(); Ws();
                if (i < s.Length && s[i] == '}') { i++; return d; }
                while (true)
                {
                    Ws(); string k = Text(); Ws(); Expect(':'); Ws(); d[k] = Value(depth + 1); Ws();
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect('}'); return d;
                }
            }
            if (c == '[')
            {
                i++; List<object> l = new List<object>(); Ws();
                if (i < s.Length && s[i] == ']') { i++; return l; }
                while (true)
                {
                    Ws(); l.Add(Value(depth + 1)); Ws();
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect(']'); return l;
                }
            }
            if (c == '"') return Text();
            if (string.CompareOrdinal(s, i, "true", 0, 4) == 0) { i += 4; return true; }
            if (string.CompareOrdinal(s, i, "false", 0, 5) == 0) { i += 5; return false; }
            if (string.CompareOrdinal(s, i, "null", 0, 4) == 0) { i += 4; return null; }
            Match m = Regex.Match(s.Substring(i, Math.Min(64, s.Length - i)), "^-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?");
            if (!m.Success || m.Length == 0) throw new FormatException("JSON: unexpected character at " + i);
            i += m.Length;
            return double.Parse(m.Value, CultureInfo.InvariantCulture);
        }
        string Text()
        {
            Expect('"'); StringBuilder sb = new StringBuilder();
            while (true)
            {
                if (i >= s.Length) throw new FormatException("JSON: unterminated string");
                char c = s[i++];
                if (c == '"') break;
                if (c < 0x20) throw new FormatException("JSON: control character in a string at " + (i - 1));
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) throw new FormatException("JSON: unterminated string");
                char e = s[i++];
                switch (e)
                {
                    case 'n': sb.Append('\n'); break;
                    case 't': sb.Append('\t'); break;
                    case 'r': sb.Append('\r'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'u':
                        int code;
                        if (i + 4 > s.Length || !int.TryParse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code)) throw new FormatException("JSON: bad \\u escape at " + i);
                        sb.Append((char)code); i += 4; break;
                    case '"': case '\\': case '/': sb.Append(e); break;
                    default: throw new FormatException("JSON: unknown escape \\" + e + " at " + (i - 1));
                }
            }
            return sb.ToString();
        }
    }

    // ------------------------------------------------------------------ data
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
        public string UpdateNotified = "";     // the NordVPN version a notice was shown for
        public bool Lookup = true;             // ask api.nordvpn.com where the connection ends
        public Target Last = new Target();
        public string Client = "nordvpn";      // nordvpn | openvpn: what connects the VPN
        public bool WantVpn;                   // the VPN was connected by choice: connect again after a restart
        // OpenVPN: which traffic goes into the tunnel. false: everything except the ticked networks; true: only the ticked
        // networks, everything else goes out directly. Each of the two keeps its own ticks (BypassEntry.On, OnlyOn).
        public bool OnlyListed;
        // OpenVPN: the networks of that list, from bypass-networks.txt (BypassList), not from settings.txt.
        // Replaced as a whole when entries are added or removed, so that a reader on another thread never sees half a change.
        public List<BypassEntry> Bypass = new List<BypassEntry>();
        public string BypassProblem = "";      // lines of bypass-networks.txt that were not understood
        public string OvpnCred = "";           // OpenVPN: NordVPN service credentials, protected for this Windows account
        public bool OvpnTcp;                   // OpenVPN: TCP instead of UDP
        public string NordProtocol = "auto";   // the NordVPN app's protocol, see NordExtras.Protocols ("auto": NordVPN's choice, left alone)
        public bool OpenVpnMode { get { return Client == "openvpn"; } }
        public string Self = "";               // name of this device in Meshnet
        public string PeersTime = "";
        public List<Peer> Peers = new List<Peer>();

        public static Settings Load()
        {
            Settings s = new Settings();
            List<BypassEntry> old = null; List<string> custom = new List<string>();      // networks from settings.txt up to 1.8
            try
            {
                if (File.Exists(Paths.SettingsFile))
                foreach (string line in File.ReadAllLines(Paths.SettingsFile))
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
                    else if (k == "nordvpn_update_notified") s.UpdateNotified = v.Trim();
                    else if (k == "lookup") s.Lookup = v.Trim() != "0";
                    else if (k == "last") s.Last = Target.Parse(v);
                    else if (k == "client") s.Client = v.Trim() == "openvpn" ? "openvpn" : "nordvpn";
                    else if (k == "want_vpn") s.WantVpn = v.Trim() == "1";
                    // up to 1.8 (see BypassList.AddOld)
                    else if (k == "ovpn_bypass_192168") BypassList.AddOld(ref old, "Local networks", v.Trim() == "1", "192.168.0.0/16", "");
                    else if (k == "ovpn_bypass_custom") { List<string> l; string bad; if (OpenVpn.ParseNetworks(v, out l, out bad)) custom = l; }
                    else if (k == "ovpn_credentials") s.OvpnCred = v.Trim();
                    else if (k == "ovpn_protocol") s.OvpnTcp = v.Trim() == "tcp";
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
            }
            catch (Exception ex) { Log.Write("settings not readable: " + ex.Message); }
            foreach (string n in custom) BypassList.AddOld(ref old, n, true, n, "");
            s.LoadBypass(old);
            return s;
        }
        // bypass-networks.txt; created when missing - from the old settings keys, plus the release's default entries
        void LoadBypass(List<BypassEntry> old)
        {
            string problem;
            if (File.Exists(BypassList.FilePath)) { Bypass = BypassList.Load(out problem); BypassProblem = problem; }
            else
            {
                Bypass = BypassList.WithDefaults(old ?? new List<BypassEntry>());
                BypassProblem = "";
                try { BypassList.Load(out problem); BypassList.Save(Bypass); if (old != null) Log.Write("bypass networks: moved from settings.txt to " + BypassList.FilePath); }
                catch (Exception ex) { Log.Write("bypass networks not saved: " + ex.Message); }
            }
            if (BypassProblem.Length > 0) Log.Write("bypass-networks.txt: " + BypassProblem);
        }
        // reads bypass-networks.txt again if it was changed outside this process; true when it was
        public bool ReloadBypassIfChanged()
        {
            if (!BypassList.ChangedOutside) return false;
            string problem; List<BypassEntry> l = BypassList.Load(out problem);
            Bypass = l; BypassProblem = problem;
            Log.Write("bypass-networks.txt read again: " + l.Count + " entr" + (l.Count == 1 ? "y" : "ies") + (problem.Length > 0 ? "; " + problem : ""));
            return true;
        }
        public void SaveBypass()
        {
            try { BypassList.Save(Bypass); }
            catch (Exception ex) { Log.Write("bypass networks not saved: " + ex.Message); }
        }

        // Written to settings.txt.new first and then swapped in: a crash or power loss in the middle never leaves half a file.
        // The tray and a "--do" process may both write it: one at a time (named mutex), and within a process one thread
        // at a time. The last writer wins: the tray does not read the file again while it runs.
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
                    if (!owned) { Log.Write("settings not saved: another SouthTray process held them for 5 s"); return; }
                    WriteFile();
                }
                catch (Exception ex) { Log.Write("settings not saved: " + ex.Message); }
                finally { if (owned) saveMutex.ReleaseMutex(); }
            }
        }
        void WriteFile()
        {
            Directory.CreateDirectory(Paths.Home);
            List<string> l = new List<string>();
            l.Add("close_nordvpn_app=" + (CloseNordApp ? "1" : "0"));
            l.Add("allow_threat_protection=" + (AllowThreat ? "1" : "0"));
            l.Add("allow_dark_web_monitor=" + (AllowDarkWeb ? "1" : "0"));
            l.Add("allow_nordvpn_updater=" + (AllowUpdater ? "1" : "0"));
            l.Add("allow_analytics=" + (AllowAnalytics ? "1" : "0"));
            l.Add("extras_settings_changed=" + ExtrasTried);
            l.Add("nordvpn_update_notified=" + UpdateNotified);
            l.Add("lookup=" + (Lookup ? "1" : "0"));
            l.Add("last=" + Last);
            l.Add("client=" + Client);
            l.Add("want_vpn=" + (WantVpn ? "1" : "0"));
            l.Add("ovpn_credentials=" + OvpnCred);
            l.Add("ovpn_protocol=" + (OvpnTcp ? "tcp" : "udp"));
            l.Add("ovpn_only_listed=" + (OnlyListed ? "1" : "0"));
            l.Add("nordvpn_protocol=" + NordProtocol);
            l.Add("self=" + Self);
            l.Add("peers_time=" + PeersTime);
            foreach (Peer p in new List<Peer>(Peers)) l.Add("peer=" + p.Name + "|" + p.Ip + "|" + p.Os);
            string tmp = Paths.SettingsFile + ".new";
            File.WriteAllLines(tmp, l.ToArray());
            if (!File.Exists(Paths.SettingsFile)) { File.Move(tmp, Paths.SettingsFile); return; }
            try { File.Replace(tmp, Paths.SettingsFile, null, true); }
            catch (PlatformNotSupportedException) { File.Copy(tmp, Paths.SettingsFile, true); File.Delete(tmp); }     // not NTFS
        }
    }

    sealed class NetState
    {
        public bool Adapter, Vpn, Mesh;        // Vpn: the tunnel of the NordVPN app
        public bool Tap;                       // ... and it runs over its OpenVPN adapter (TAP), not NordLynx
        public bool Ovpn;                      // the OpenVPN tunnel
        public string OvpnState = "";          // what openvpn reports (CONNECTED, RECONNECTING, ...)
        public string MeshIp = "";
        public bool Only;                      // ... and only the listed networks go into it (OpenVPN, Settings.OnlyListed)
        // where Windows sends what belongs into the tunnel - traffic for the internet (1.1.1.1), with Only NordVPN's DNS
        // server (OpenVpn.TunnelTest): 0 not known, 1 into the tunnel, 2 past it (another adapter)
        public int Route;
        public bool Any { get { return Vpn || Ovpn; } }
        public bool RoutedPast { get { return Any && Route == 2; } }
        public bool Same(NetState o) { return o != null && o.Adapter == Adapter && o.Vpn == Vpn && o.Tap == Tap && o.Ovpn == Ovpn && o.OvpnState == OvpnState && o.Mesh == Mesh && o.MeshIp == MeshIp && o.Only == Only && o.Route == Route; }
    }

    sealed class Insights { public string Ip = "", Country = "", City = ""; public bool Protected; }

    // The countries NordVPN has servers in, from the server list its app keeps (about 6 MB; only its last part is read)
    sealed class CountryList
    {
        public DateTime FileTime;
        public List<string> Countries = new List<string>();

        public static CountryList Load()
        {
            CountryList r = new CountryList();
            FileInfo f = new FileInfo(Paths.ServerFile);
            if (!f.Exists) return r;
            r.FileTime = f.LastWriteTimeUtc;
            string t;
            using (FileStream fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (fs.Length > 400 * 1024) fs.Seek(-400 * 1024, SeekOrigin.End);        // "Locations" comes near the end
                using (StreamReader sr = new StreamReader(fs, Encoding.UTF8)) t = sr.ReadToEnd();
            }
            int lo = t.LastIndexOf("\"Locations\":[", StringComparison.Ordinal);
            if (lo < 0) return r;
            int te = t.IndexOf("\"Technologies\":[", lo, StringComparison.Ordinal);
            if (te < 0) te = t.Length;
            foreach (Match m in Regex.Matches(t.Substring(lo, te - lo), "\"Country\":\\{\"Id\":\\d+,\"Name\":\"([^\"]+)\""))
            {
                string name = m.Groups[1].Value;
                if (name.IndexOf('\\') >= 0) name = Regex.Unescape(name);
                if (!r.Countries.Contains(name)) r.Countries.Add(name);
            }
            r.Countries.Sort(StringComparer.CurrentCultureIgnoreCase);
            return r;
        }
    }

    // ------------------------------------------------------------------ everything that touches NordVPN or Windows networking
    static class Nord
    {
        public static bool Installed { get { return Paths.NordExe.Length > 0; } }

        public static NetState GetState()
        {
            NetState st = new NetState();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string d = ni.Description ?? "";
                    bool lynx = d.IndexOf("NordLynx", StringComparison.OrdinalIgnoreCase) >= 0 || ni.Name == "NordLynx";
                    bool tap = !lynx && d.IndexOf("NordVPN", StringComparison.OrdinalIgnoreCase) >= 0;      // "TAP-NordVPN Windows Adapter": OpenVPN
                    if (!lynx && !tap) continue;
                    st.Adapter = true;
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (tap) { st.Vpn = true; st.Tap = true; continue; }
                    IPInterfaceProperties p = ni.GetIPProperties();
                    foreach (UnicastIPAddressInformation ua in p.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        byte[] b = ua.Address.GetAddressBytes();
                        if (b[0] == 100 && (b[1] & 0xC0) == 64) { st.Mesh = true; st.MeshIp = ua.Address.ToString(); }    // 100.64.0.0/10
                    }
                    // connected: all traffic is routed into the tunnel, and NordVPN's DNS servers are set on it
                    foreach (GatewayIPAddressInformation gw in p.GatewayAddresses) if (gw.Address.AddressFamily == AddressFamily.InterNetwork) st.Vpn = true;
                    foreach (IPAddress dns in p.DnsAddresses) if (dns.AddressFamily == AddressFamily.InterNetwork) st.Vpn = true;
                }
            }
            catch (Exception ex) { Log.Write("network state not readable: " + ex.Message); }
            return st;
        }

        // Where Windows sends traffic for an address (the internet: 1.1.1.1): the adapter of the best route to it
        // (GetBestInterface, the routing table as it is). 1: a VPN adapter (NordLynx, NordVPN's TAP adapter, or the TAP-Windows6 adapter of the
        // OpenVPN client); 2: another adapter - the tunnel may be up, but traffic does not go into it; 0: not known.
        [DllImport("iphlpapi.dll")] static extern int GetBestInterface(uint destination, out uint index);
        public static int Route() { return Route("1.1.1.1"); }
        public static int Route(string address)
        {
            try
            {
                uint index;
                if (GetBestInterface(BitConverter.ToUInt32(IPAddress.Parse(address).GetAddressBytes(), 0), out index) != 0) return 0;
                foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    IPv4InterfaceProperties p4;
                    try { p4 = n.GetIPProperties().GetIPv4Properties(); } catch { continue; }
                    if (p4 == null || p4.Index != index) continue;
                    string d = (n.Description ?? "") + " " + n.Name;
                    return d.IndexOf("NordLynx", StringComparison.OrdinalIgnoreCase) >= 0 || d.IndexOf("NordVPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                           d.IndexOf("TAP-Windows Adapter", StringComparison.OrdinalIgnoreCase) >= 0 ? 1 : 2;
                }
            }
            catch { }
            return 0;
        }

        // ---- the NordVPN window app
        public static bool AppRunning(out bool hasWindow, out DateTime started)
        {
            hasWindow = false; started = DateTime.MinValue; bool any = false;
            int session = Process.GetCurrentProcess().SessionId;
            foreach (Process p in Process.GetProcessesByName("NordVPN"))
            {
                try
                {
                    if (p.SessionId != session) continue;
                    any = true;
                    if (p.MainWindowHandle != IntPtr.Zero) hasWindow = true;
                    DateTime st = p.StartTime;
                    if (st > started) started = st;
                }
                catch { }
                finally { p.Dispose(); }
            }
            return any;
        }
        public static bool AppRunning() { bool w; DateTime s; return AppRunning(out w, out s); }

        public static void StartApp()
        {
            ProcessStartInfo si = new ProcessStartInfo(Paths.NordExe, "--auto-start");       // the way Windows starts it at sign-in: tray only
            si.UseShellExecute = false; si.WorkingDirectory = Path.GetDirectoryName(Paths.NordExe);
            using (Process p = Process.Start(si)) { if (p != null) HideLogo(p.Id); }
        }

        // ---- the logo the NordVPN app shows when it starts
        // At every start the app puts a small window with its logo in the middle of the screen for about 7 s, also when it
        // is started for the notification area only. No switch or setting turns that off (8.16.1.0: showing it is the first
        // thing the app does), and starting the app "hidden" does not apply to it. So the logo is taken off the screen from
        // here: the window is asked to hide (ShowWindowAsync), nothing else. The app acts on that about 0.1 s later, which
        // leaves a short blink instead of 7 s. A second start that only hands over a switch (Send) shows no logo.
        //
        // Do not try to be faster by changing the window itself. Making it transparent (SetLayeredWindowAttributes) was
        // tried: the app then cannot draw its logo and gives up starting ("Error during runtime" in its log). Hiding it
        // through the window manager (DWM cloak) is refused for a window of another program.
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
        [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr window, out int processId);
        [DllImport("user32.dll")] static extern bool IsWindow(IntPtr window);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] static extern bool ShowWindowAsync(IntPtr window, int command);

        static void HideLogo(int processId)
        {
            Thread t = new Thread(delegate()
            {
                try
                {
                    Stopwatch sw = Stopwatch.StartNew();
                    IntPtr logo = IntPtr.Zero; long found = 0, asked = 0; int times = 0;
                    while (sw.ElapsedMilliseconds < 20000)                      // the logo comes 2 to 3 s after the start
                    {
                        if (logo == IntPtr.Zero)
                        {
                            IntPtr h = IntPtr.Zero;                             // "SplashScreen" is what every WPF program calls such a window: take only the one of this start
                            while ((h = FindWindowEx(IntPtr.Zero, h, "SplashScreen", null)) != IntPtr.Zero)
                            {
                                int pid; GetWindowThreadProcessId(h, out pid);
                                if (pid == processId) { logo = h; found = sw.ElapsedMilliseconds; break; }
                            }
                            if (logo == IntPtr.Zero) { Thread.Sleep(5); continue; }
                        }
                        if (!IsWindow(logo) || !IsWindowVisible(logo))
                        {
                            long took = sw.ElapsedMilliseconds - found;
                            if (took > 1000) Log.Write("the NordVPN logo stayed on screen for " + took + " ms before it could be hidden");
                            return;
                        }
                        if (times == 0 || (sw.ElapsedMilliseconds - asked > 500 && times < 5)) { ShowWindowAsync(logo, 0); asked = sw.ElapsedMilliseconds; times++; }
                        Thread.Sleep(5);
                    }
                    if (logo != IntPtr.Zero) Log.Write("the NordVPN logo could not be hidden");
                }
                catch (Exception ex) { Log.Write("hiding the NordVPN logo failed: " + ex.Message); }
            });
            t.IsBackground = true; t.Name = "hide NordVPN logo"; t.Start();
        }

        // Ends the app at once. It must not get the chance to quit normally: a normal quit switches Meshnet off.
        public static void EndApp()
        {
            int session = Process.GetCurrentProcess().SessionId;
            foreach (Process p in Process.GetProcessesByName("NordVPN"))
            {
                try
                {
                    if (p.SessionId != session) continue;
                    p.Refresh();
                    if (p.MainWindowHandle != IntPtr.Zero) { Log.Write("NordVPN app not ended: its window was opened"); continue; }     // the user opened it meanwhile
                    p.Kill(); p.WaitForExit(5000);
                }
                catch (Exception ex) { Log.Write("could not end the NordVPN app: " + ex.Message); }
                finally { p.Dispose(); }
            }
        }

        public static void Send(string arguments)
        {
            ProcessStartInfo si = new ProcessStartInfo(Paths.NordExe, arguments);
            si.UseShellExecute = false; si.WorkingDirectory = Path.GetDirectoryName(Paths.NordExe);
            using (Process p = Process.Start(si)) { if (p != null) p.WaitForExit(20000); }
        }

        public static string ReadTail(string file, int bytes)
        {
            using (FileStream fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (fs.Length > bytes) fs.Seek(-bytes, SeekOrigin.End);
                using (StreamReader sr = new StreamReader(fs, Encoding.UTF8)) return sr.ReadToEnd();
            }
        }
        // ---- who may control the app. An action (tray or "--do" process) and the tray's "close the app" check must never
        // work on the app at the same time: the check could otherwise end the app while an action has just told it to
        // connect. A named mutex, so that it covers other SouthTray processes too. Release on the thread that took it.
        static readonly Mutex appControl = new Mutex(false, OldNames.AppLock);
        public static bool TakeAppControl(int timeoutMs)
        {
            try { return appControl.WaitOne(timeoutMs); }
            catch (AbandonedMutexException) { return true; }        // its holder ended without releasing it: now it is ours
        }
        public static void ReleaseAppControl() { try { appControl.ReleaseMutex(); } catch { } }

        // ---- the app's log
        static FileInfo[] AppLogs()
        {
            DirectoryInfo d = new DirectoryInfo(Paths.NordLogs);
            if (!d.Exists) return new FileInfo[0];
            FileInfo[] f = d.GetFiles("app-2*.log");
            // Newest first, by name (app-<date>.log, app-<date>_001.log ...). Not by time: Windows updates the time of a
            // file that is being written to only now and then, so it cannot be trusted for "has anything been logged since".
            Array.Sort(f, delegate(FileInfo a, FileInfo b) { return string.CompareOrdinal(b.Name, a.Name); });
            return f;
        }
        // The log has only the time of day; the day comes from the file's name (app-20261201.log), which is the day the file
        // was started. A line of yesterday's file must never be taken for a line of today.
        static DateTime FileDay(FileInfo f)
        {
            DateTime d;
            Match m = Regex.Match(f.Name, "^app-(\\d{8})");
            return m.Success && DateTime.TryParseExact(m.Groups[1].Value, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out d) ? d : f.LastWriteTime.Date;
        }
        static readonly Regex timeAtStart = new Regex("^\\[(\\d\\d):(\\d\\d):(\\d\\d)\\.(\\d{3})\\]");
        static bool TimeOfDay(string line, out TimeSpan tod)
        {
            tod = TimeSpan.Zero;
            Match m = timeAtStart.Match(line);
            if (!m.Success) return false;
            tod = new TimeSpan(0, int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), int.Parse(m.Groups[3].Value), int.Parse(m.Groups[4].Value));
            return true;
        }
        static DateTime Dated(DateTime day, TimeSpan tod)
        {
            DateTime when = day.Date + tod;
            if (when > DateTime.Now.AddMinutes(5)) when = when.AddDays(-1);         // only for a file without a date in its name
            return when;
        }
        // time at the start of the log line that contains position "at"
        static bool LineTime(string text, int at, DateTime day, out DateTime when)
        {
            when = DateTime.MinValue;
            int ls = text.LastIndexOf('\n', at) + 1;
            TimeSpan tod;
            if (!TimeOfDay(text.Substring(ls, Math.Min(16, text.Length - ls)), out tod)) return false;
            when = Dated(day, tod);
            return true;
        }

        // What the app itself reported about the VPN after "after", oldest first: Disconnected, FindingServer, Connecting, Connected ...
        // This, not the route table, says whether a connection attempt is finished.
        public sealed class AppEvent { public DateTime When; public string State; }
        static readonly Regex stateLine = new Regex("^\\[\\d\\d:\\d\\d:\\d\\d\\.\\d{3}\\].*?(?:VpnConnectionState change|Changing UI state to): (\\w+)");

        // What has been read of one log file. The app only appends, so each look reads only what was added since the last
        // one (the waits look several times a second). The first look reads the last 768 KB.
        sealed class LogScan
        {
            public DateTime Day;                           // the day of the line read last; it moves on when the time of day jumps back (midnight)
            public TimeSpan LastTod = TimeSpan.MinValue;
            public long Pos = -1;                          // bytes read, up to the end of the last complete line
            public readonly List<AppEvent> Events = new List<AppEvent>();
            public DateTime Ready = DateTime.MinValue;     // last "Finished Executing MainNavigationHandler": the app accepts commands
        }
        static readonly Dictionary<string, LogScan> scans = new Dictionary<string, LogScan>(StringComparer.OrdinalIgnoreCase);
        static readonly object scanGate = new object();
        const int FirstRead = 768 * 1024;

        // reads what was added to the file; call with scanGate held
        static LogScan Scan(FileInfo f)
        {
            LogScan c;
            if (!scans.TryGetValue(f.Name, out c)) { c = new LogScan(); scans[f.Name] = c; }
            using (FileStream fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                long len = fs.Length;
                bool partialFirst = false;
                if (c.Pos < 0 || len < c.Pos || len - c.Pos > 4 * FirstRead)
                {   // first look, a file that was replaced, or so much new that only its end matters
                    c.Events.Clear(); c.Ready = DateTime.MinValue; c.Day = FileDay(f); c.LastTod = TimeSpan.MinValue;
                    c.Pos = Math.Max(0, len - FirstRead);
                    partialFirst = c.Pos > 0;
                }
                if (len <= c.Pos) return c;
                byte[] b = new byte[len - c.Pos];
                fs.Seek(c.Pos, SeekOrigin.Begin);
                int got = 0, n;
                while (got < b.Length && (n = fs.Read(b, got, b.Length - got)) > 0) got += n;
                int end = Array.LastIndexOf(b, (byte)'\n', got - 1);         // '\n' never occurs inside a UTF-8 character
                if (got == 0 || end < 0) return c;                           // no complete line yet
                int start = partialFirst ? Array.IndexOf(b, (byte)'\n') + 1 : 0;
                c.Pos += end + 1;
                if (start > end) return c;
                foreach (string raw in Encoding.UTF8.GetString(b, start, end - start).Split('\n'))
                {
                    TimeSpan tod;
                    if (!TimeOfDay(raw, out tod)) continue;
                    if (c.LastTod != TimeSpan.MinValue && tod < c.LastTod - TimeSpan.FromHours(1)) c.Day = c.Day.AddDays(1);
                    c.LastTod = tod;
                    if (raw.IndexOf("VpnConnectionState change", StringComparison.Ordinal) >= 0 || raw.IndexOf("Changing UI state to", StringComparison.Ordinal) >= 0)
                    {
                        Match m = stateLine.Match(raw);
                        if (m.Success) { AppEvent e = new AppEvent(); e.When = Dated(c.Day, tod); e.State = m.Groups[1].Value; c.Events.Add(e); }
                    }
                    else if (raw.IndexOf("Finished Executing MainNavigationHandler", StringComparison.Ordinal) >= 0) c.Ready = Dated(c.Day, tod);
                }
                if (c.Events.Count > 4000) c.Events.RemoveRange(0, c.Events.Count - 2000);
            }
            return c;
        }
        // the newest log file, and the one before it while the newest is still small (it was only just started)
        static List<LogScan> RecentScans()
        {
            List<LogScan> r = new List<LogScan>();
            FileInfo[] logs = AppLogs();
            if (logs.Length == 0) return r;
            LogScan newest = Scan(logs[0]);
            if (newest.Pos < 200000 && logs.Length > 1) r.Add(Scan(logs[1]));
            r.Add(newest);
            return r;
        }
        public static List<AppEvent> AppStates(DateTime after)
        {
            List<AppEvent> r = new List<AppEvent>();
            try
            {
                lock (scanGate)
                    foreach (LogScan c in RecentScans())
                        foreach (AppEvent e in c.Events) if (e.When > after) r.Add(e);
            }
            catch (Exception ex) { Log.Write("NordVPN app log not readable: " + ex.Message); }
            return r;
        }
        // when the app last said that it accepts commands (DateTime.MinValue: not in the recent log)
        static DateTime AppReady()
        {
            DateTime r = DateTime.MinValue;
            lock (scanGate) foreach (LogScan c in RecentScans()) if (c.Ready > r) r = c.Ready;
            return r;
        }
        public static bool IsSettled(string state) { return state == "Connected" || state == "Disconnected"; }

        // Every forced end of the app leaves about 11 pipe connections behind in the NordVPN service, and the service keeps
        // polling each of them (roughly 20 read operations a second per pipe) until it is restarted. Normal after a restart: 13.
        public static int ServicePipes()
        {
            try { int n = 0; foreach (string p in Directory.GetFiles("\\\\.\\pipe\\")) if (p.IndexOf("nord-security\\v1\\", StringComparison.OrdinalIgnoreCase) >= 0) n++; return n; }
            catch { return 0; }
        }

        // ---- does traffic pass? One answering web server is enough.
        public static bool Probe()
        {
            foreach (string host in new string[] { "www.microsoft.com", "api.nordvpn.com", "www.cloudflare.com" })
            {
                try
                {
                    using (TcpClient c = new TcpClient())
                    {
                        IAsyncResult ar = c.BeginConnect(host, 443, null, null);
                        if (ar.AsyncWaitHandle.WaitOne(4000) && c.Connected) { c.EndConnect(ar); return true; }
                    }
                }
                catch { }
            }
            return false;
        }
        public static bool ProbeTwice() { if (Probe()) return true; Thread.Sleep(3000); return Probe(); }

        // the router of the real network answers: then missing traffic is the tunnel's fault, not the network's
        public static bool LocalNetworkUp()
        {
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string d = ni.Description ?? "";
                    if (ni.OperationalStatus != OperationalStatus.Up || d.IndexOf("Nord", StringComparison.OrdinalIgnoreCase) >= 0 || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (GatewayIPAddressInformation gw in ni.GetIPProperties().GatewayAddresses)
                    {
                        if (gw.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        try { using (Ping ping = new Ping()) { PingReply reply = ping.Send(gw.Address, 900); if (reply != null && reply.Status == IPStatus.Success) return true; } } catch { }
                    }
                }
            }
            catch { }
            return false;
        }

        // ---- the way back that needs no network: restart the NordVPN service through the scheduled task (see ResetSetup)
        // the reset (SouthTray-admin.exe, or Reset-NordVpnService.ps1 of older set-ups) ends its log with "<date> <time>  finished ...";
        // with an id (a task of 1.8): "finished (id <id>, ok|failed): ..." - then only the line of that request counts
        public static bool ResetFinished(DateTime asked, string id) { string line; return LogLineSince(ResetPaths.ResetLog, id == null ? "  finished" : "  finished (id " + id + ",", asked, out line); }
        // the extras task ends setup-southtray.log with "<date> <time>  extras finished (id <id>, <outcome>): ..."
        public static bool ExtrasFinished(DateTime asked, string id, out string line) { return LogLineSince(ExtrasTask.Log, id == null ? "  extras finished" : "  extras finished (id " + id + ",", asked, out line); }
        // the last line with the marker, if it was written at "asked" or later
        static bool LogLineSince(string file, string marker, DateTime asked, out string line)
        {
            line = "";
            try
            {
                if (!File.Exists(file)) return false;
                string tail = ReadTail(file, 16384);
                int at = tail.LastIndexOf(marker, StringComparison.Ordinal);
                if (at < 19) return false;
                int start = tail.LastIndexOf('\n', at) + 1, end = tail.IndexOf('\n', at);
                line = tail.Substring(at + 2, (end < 0 ? tail.Length : end) - at - 2).Trim();
                DateTime when;
                return DateTime.TryParseExact(tail.Substring(start, 19), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out when) && when >= asked.AddSeconds(-1);
            }
            catch { return false; }
        }
        // Starts the reset task - only one SouthTray set up (ResetTask.Run checks its definition). id: what the reset's last
        // log line will carry, or null when the task takes no id (set up by an older version).
        public static bool ResetService(out string id)
        {
            bool ok = false;
            id = null;
            try
            {
                TaskInfo info = ResetTask.Info;
                string want = ResetTask.KindOf(info) == ResetKind.Admin && ResetTask.TakesId(info) ? RequestId.New() : null;
                ok = ResetTask.Run(want);
                if (ok) id = want;
            }
            catch (Exception ex)
            {   // This is the way back when the PC is offline: if Task Scheduler's interface fails, try its command line too -
                // only for a task SouthTray found to be its own when it started (ResetSetup.Check)
                if (!ResetSetup.CheckedOurs) { Log.Write("reset task not started: " + ex.Message); return false; }
                Log.Write("reset task not started through Task Scheduler (" + ex.Message + ") - trying schtasks.exe");
                try
                {
                    ProcessStartInfo si = new ProcessStartInfo(ResetPaths.SystemTool("schtasks.exe"), "/run /tn \"" + ResetPaths.TaskPath + "\"");
                    si.UseShellExecute = false; si.CreateNoWindow = true;
                    using (Process p = Process.Start(si)) ok = p != null && p.WaitForExit(15000) && p.ExitCode == 0;
                }
                catch (Exception ex2) { Log.Write("schtasks.exe failed too: " + ex2.Message); }
            }
            Log.Write("reset of the NordVPN service requested: " + (ok ? "started" : "the task could not be started"));
            return ok;
        }

        // The app accepts commands once its main page is loaded; its log says when. Without that line: 32 s after the start.
        public static void WaitReady(DateTime started, int timeoutMs)
        {
            DateTime end = DateTime.Now.AddMilliseconds(timeoutMs);
            while (DateTime.Now < end)
            {
                Thread.Sleep(1000);
                double age = (DateTime.Now - started).TotalSeconds;
                if (age < 6) continue;
                try { if (AppReady() >= started.AddSeconds(-1)) { Thread.Sleep(1500); return; } }
                catch { }
                if (age >= 32) return;
            }
        }

        // ---- Meshnet setting of the app (SQLite file in the user's profile; SQLite is part of Windows as winsqlite3.dll)
        [DllImport("winsqlite3.dll")] static extern int sqlite3_open_v2(byte[] filename, out IntPtr db, int flags, IntPtr vfs);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_close(IntPtr db);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_busy_timeout(IntPtr db, int ms);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int n, out IntPtr stmt, IntPtr tail);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_bind_text(IntPtr stmt, int index, byte[] value, int n, IntPtr destructor);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_step(IntPtr stmt);
        [DllImport("winsqlite3.dll")] static extern IntPtr sqlite3_column_text(IntPtr stmt, int col);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_column_bytes(IntPtr stmt, int col);
        [DllImport("winsqlite3.dll")] static extern int sqlite3_finalize(IntPtr stmt);
        static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }

        static string Sql(bool write, string sql, string arg)
        {
            IntPtr db; string result = null;
            int rc = sqlite3_open_v2(Z(Paths.MeshDb), out db, write ? 2 : 1, IntPtr.Zero);
            if (rc != 0) { sqlite3_close(db); throw new Exception("the Meshnet settings of the NordVPN app cannot be opened (code " + rc + ")"); }
            try
            {
                sqlite3_busy_timeout(db, 3000);
                IntPtr st;
                rc = sqlite3_prepare_v2(db, Z(sql), -1, out st, IntPtr.Zero);
                if (rc != 0) throw new Exception("the Meshnet settings of the NordVPN app have an unexpected layout (code " + rc + ")");
                try
                {
                    if (arg != null) { byte[] v = Encoding.UTF8.GetBytes(arg); sqlite3_bind_text(st, 1, v, v.Length, new IntPtr(-1)); }
                    rc = sqlite3_step(st);
                    if (rc == 100)
                    {
                        IntPtr p = sqlite3_column_text(st, 0); int n = sqlite3_column_bytes(st, 0);
                        if (p != IntPtr.Zero) { byte[] b = new byte[n]; Marshal.Copy(p, b, 0, n); result = Encoding.UTF8.GetString(b); }
                    }
                    else if (rc != 101) throw new Exception("the Meshnet settings of the NordVPN app could not be " + (write ? "changed" : "read") + " (code " + rc + ")");
                }
                finally { sqlite3_finalize(st); }
            }
            finally { sqlite3_close(db); }
            return result;
        }

        // null: the app has no Meshnet setting yet (Meshnet was never switched on in the app)
        public static bool? MeshSetting()
        {
            try
            {
                if (!File.Exists(Paths.MeshDb)) return null;
                string v = Sql(false, "SELECT Value FROM Settings WHERE Key='Meshnet:Enabled'", null);
                if (v == null) return null;
                return string.Equals(v, "True", StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception ex) { Log.Write(ex.Message); return null; }
        }
        public static void SetMeshSetting(bool on)
        {
            Sql(true, "UPDATE Settings SET Value=? WHERE Key='Meshnet:Enabled'", on ? "True" : "False");
            if (MeshSetting() != on) throw new Exception("the Meshnet setting of the NordVPN app could not be changed");
        }

        // ---- Meshnet devices: the last "Meshnet map" the app wrote to its log
        // Up to 3 x 4 MB are searched; the result is kept while the files have not grown.
        static string mapKey;
        static bool mapFound;
        static List<Peer> mapPeers = new List<Peer>();
        static string mapSelf = "";
        static DateTime mapWhen;
        static readonly object mapGate = new object();
        public static bool ReadMeshMap(out List<Peer> peers, out string self, out DateTime when)
        {
            FileInfo[] logs = AppLogs();
            StringBuilder key = new StringBuilder();
            for (int n = 0; n < logs.Length && n < 3; n++)
            {
                long len = 0;
                try { using (FileStream fs = new FileStream(logs[n].FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) len = fs.Length; } catch { }
                key.Append(logs[n].Name).Append(':').Append(len).Append(' ');
            }
            lock (mapGate)
            {
                if (key.ToString() != mapKey)
                {
                    mapFound = SearchMeshMap(logs, out mapPeers, out mapSelf, out mapWhen);
                    mapKey = key.ToString();
                }
                peers = new List<Peer>();
                foreach (Peer p in mapPeers) { Peer c = new Peer(); c.Name = p.Name; c.Ip = p.Ip; c.Os = p.Os; peers.Add(c); }     // callers change names
                self = mapSelf; when = mapWhen;
                return mapFound;
            }
        }
        static bool SearchMeshMap(FileInfo[] logs, out List<Peer> peers, out string self, out DateTime when)
        {
            peers = new List<Peer>(); self = ""; when = DateTime.MinValue;
            for (int n = 0; n < logs.Length && n < 3; n++)
            {
                string tail = ReadTail(logs[n].FullName, 4 * 1024 * 1024);
                int at = tail.LastIndexOf("Meshnet map: {", StringComparison.Ordinal);
                if (at < 0) continue;
                int start = at + "Meshnet map: ".Length, end = tail.IndexOf('\n', start);
                if (end < 0) continue;                                           // line not complete yet
                Dictionary<string, object> map = Json.Obj(Json.Parse(tail.Substring(start, end - start).Trim()));
                if (map == null) continue;
                self = FirstIp(map);
                object list;
                if (map.TryGetValue("peers", out list) && list is List<object>)
                    foreach (object o in (List<object>)list)
                    {
                        Dictionary<string, object> d = Json.Obj(o);
                        if (d == null) continue;
                        Peer p = new Peer(); p.Ip = FirstIp(d); p.Os = Json.Str(d, "os");      // the name in the log is shortened: see DeviceName
                        peers.Add(p);
                    }
                // the log only has the time of day: the day comes from the file's name
                if (!LineTime(tail, at, FileDay(logs[n]), out when)) when = logs[n].LastWriteTime;
                return true;
            }
            return false;
        }
        static string FirstIp(Dictionary<string, object> d)
        {
            object v; List<object> l;
            if (!d.TryGetValue("ip_addresses", out v) || (l = v as List<object>) == null) return "";
            foreach (object o in l) { string s = o as string; if (!string.IsNullOrEmpty(s)) return s; }
            return "";
        }

        // ---- names of Meshnet devices: NordVPN shortens them in its log, but Windows can look an address up while Meshnet is on
        [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, ExactSpelling = true)]
        static extern int DnsQuery(string name, short type, int options, IntPtr extra, out IntPtr results, IntPtr reserved);
        [DllImport("dnsapi.dll")] static extern void DnsRecordListFree(IntPtr list, int freeType);

        // the nickname if the device has one, otherwise its Meshnet name without ".nord"; "" if Windows knows no name
        public static string DeviceName(string ip)
        {
            string[] o = ip.Split('.');
            if (o.Length != 4) return "";
            IntPtr list; string nord = "", other = "";
            if (DnsQuery(o[3] + "." + o[2] + "." + o[1] + "." + o[0] + ".in-addr.arpa", 12, 0, IntPtr.Zero, out list, IntPtr.Zero) != 0 || list == IntPtr.Zero) return "";
            try
            {
                for (IntPtr rec = list; rec != IntPtr.Zero; rec = Marshal.ReadIntPtr(rec, 0))
                {
                    if (Marshal.ReadInt16(rec, IntPtr.Size * 2) != 12) continue;                       // PTR records only
                    string n = Marshal.PtrToStringUni(Marshal.ReadIntPtr(rec, IntPtr.Size * 2 + 16)) ?? "";
                    if (n.EndsWith(".nord", StringComparison.OrdinalIgnoreCase)) { if (nord.Length == 0) nord = n.Substring(0, n.Length - 5); }
                    else if (other.Length == 0) other = n;
                }
            }
            finally { DnsRecordListFree(list, 1); }
            return other.Length > 0 ? other : nord;
        }

        // ---- where the connection ends, as NordVPN sees it
        public static Insights GetInsights()
        {
            {
                Dictionary<string, object> d = Json.Obj(Json.Parse(SafeHttp.Text("https://api.nordvpn.com/v1/helpers/ips/insights", SafeHttp.HostEndsWith("api.nordvpn.com"), 256 * 1024, 8000)));
                Insights i = new Insights();
                i.Ip = Json.Str(d, "ip"); i.Country = Json.Str(d, "country"); i.City = Json.Str(d, "city"); i.Protected = Json.Str(d, "protected") == "true";
                return i;
            }
        }
    }

    // ------------------------------------------------------------------ OpenVPN instead of the NordVPN app
    // The OpenVPN community client (2.7) connects to NordVPN's OpenVPN servers with the "service credentials" of the
    // Nord account. How it is run, without administrator rights:
    //   - openvpn.exe is started by OpenVPN's Interactive Service (pipe \\.\pipe\openvpn\service), which runs it as this
    //     user and sets routes and DNS for it - and removes them again when openvpn.exe ends, however it ends. A config
    //     outside OpenVPN's own config folder is allowed for members of Administrators or "OpenVPN Administrators".
    //   - SouthTray talks to it through its management interface (127.0.0.1, a random port and password): state,
    //     username/password (never written to a file), stop.
    //   - openvpn.exe keeps running when SouthTray ends; SouthTray finds it again through openvpn\session.dat.
    // Safety: unlike the NordVPN app, OpenVPN blocks nothing. No persist-tun: while it reconnects, the routes are gone
    // and traffic goes out directly, so a dead server never leaves the PC offline.
    // Installed without OpenVPN's own DCO driver (NordVPN uses the same driver, ovpn-dco, and must keep its version);
    // openvpn runs with --disable-dco on the TAP-Windows6 adapter instead.
    sealed class OvpnServer { public string Name = "", Host = "", Ip = ""; public int Load; }

    // Networks with their own route while OpenVPN is connected: one line of bypass-networks.txt, one tick box in the window.
    // It has a tick for each of the two ways to route (Settings.OnlyListed): a network to keep out of the tunnel (the
    // campus, the LAN) is rarely one to send into it - with one shared tick, changing the way would send the LAN's own
    // DNS servers into the tunnel.
    sealed class BypassEntry
    {
        public string Name = "";
        public bool On;                                        // ticked for "everything except": Networks go out directly
        public bool OnlyOn;                                    // ticked for "only": Networks go through the tunnel
        public bool Ticked(bool only) { return only ? OnlyOn : On; }
        public void Tick(bool only, bool value) { if (only) OnlyOn = value; else On = value; }
        public List<string> Networks = new List<string>();     // a.b.c.d/n, normalized (OpenVpn.ParseNetworks)
        public List<string> Domains = new List<string>();      // names answered by the DNS servers of the network one is on
        public string NetworksText { get { return string.Join(", ", Networks.ToArray()); } }
        public string Details { get { return NetworksText + (Domains.Count > 0 ? "; DNS: " + string.Join(", ", Domains.ToArray()) : ""); } }
        public BypassEntry Copy()
        {
            BypassEntry e = new BypassEntry(); e.Name = Name; e.On = On; e.OnlyOn = OnlyOn;
            e.Networks = new List<string>(Networks); e.Domains = new List<string>(Domains);
            return e;
        }
    }

    // The networks that can go past the OpenVPN tunnel, in bypass-networks.txt next to settings.txt: SouthTray has none
    // built in. The window makes a tick box of each line, adds lines ("Add") and removes them ("Remove ..."); the file
    // can also be edited by hand - the window reads it again when it opens and the file has changed.
    static class BypassList
    {
        public static string FilePath { get { return Path.Combine(Paths.Home, "bypass-networks.txt"); } }
        static readonly string[] Header = {
            "# SouthTray: networks with their own route while OpenVPN is connected - one tick box each in SouthTray's window.",
            "# One line per entry:   on | name | networks | DNS domains",
            "#   on / off     the tick for \"Everything through the tunnel, except\": on - these networks go out directly",
            "#                a second one after a slash is the tick for \"Only these through the tunnel\": off/on - these networks",
            "#                go through the tunnel, the rest goes out directly (none: off)",
            "#   name         as shown in the window (no \"|\"), unique",
            "#   networks     IPv4 addresses or networks, a.b.c.d or a.b.c.d/n (/2 to /32), separated by commas",
            "#   DNS domains  optional: names under these domains are answered by the DNS servers of the network you are on,",
            "#                if those servers lie in the networks of the line (reverse lookups of /8, /16 and /24 networks too);",
            "#                only with \"Everything ... except\": otherwise all names are answered by the network you are on",
            "# SouthTray rewrites this file when you tick, add or remove an entry in its window; it reads hand edits when its",
            "# window opens. Lines it does not understand are kept as comments starting with \"# not understood:\".",
            "# Example:   on | Campus | 10.0.0.0/8 | campus.example.org" };
        public const int MaxName = 40;
        static readonly object gate = new object();
        static DateTime stamp = DateTime.MinValue;             // the file's time when last read or written by this process
        static List<string> notUnderstood = new List<string>(); // kept when the file is written again

        // The entries a new list starts with: bypass-networks-default.txt next to SouthTray.exe, part of the release (in
        // its signed catalog), in the same form. Read once, when this account's list is created; never again.
        public static string DefaultsPath { get { return Path.Combine(Path.GetDirectoryName(Paths.Self), "bypass-networks-default.txt"); } }

        // reads this account's file; problem: the lines that were not understood ("" if none)
        public static List<BypassEntry> Load(out string problem)
        {
            lock (gate)
            {
                List<string> bad;
                List<BypassEntry> r = Read(FilePath, out bad, out problem);
                try { stamp = File.Exists(FilePath) ? File.GetLastWriteTimeUtc(FilePath) : DateTime.MinValue; } catch { stamp = DateTime.MinValue; }
                notUnderstood = bad;
                return r;
            }
        }
        // the entries of a file in this form (none if it does not exist), the lines not understood, and why
        public static List<BypassEntry> Read(string file, out List<string> bad, out string problem)
        {
            List<BypassEntry> r = new List<BypassEntry>(); bad = new List<string>(); problem = "";
            try
            {
                if (!File.Exists(file)) return r;
                foreach (string raw in File.ReadAllLines(file))
                {
                    string line = raw.Trim();
                    if (line.StartsWith("# not understood:", StringComparison.Ordinal)) { bad.Add(line.Substring(17).Trim()); continue; }
                    if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
                    BypassEntry e; string why;
                    if (!ParseLine(line, r, out e, out why)) { bad.Add(line); problem += (problem.Length > 0 ? "; " : "") + "\"" + line + "\": " + why; continue; }
                    r.Add(e);
                }
            }
            catch (Exception ex) { problem = "not readable: " + ex.Message; }
            return r;
        }
        // a new list: the given entries (from the old settings) and then each default entry whose name is not among them
        public static List<BypassEntry> WithDefaults(List<BypassEntry> first)
        {
            List<BypassEntry> r = new List<BypassEntry>(first);
            List<string> bad; string problem;
            foreach (BypassEntry d in Read(DefaultsPath, out bad, out problem))
                if (!r.Exists(delegate(BypassEntry x) { return string.Equals(x.Name, d.Name, StringComparison.OrdinalIgnoreCase); })) r.Add(d);
            if (problem.Length > 0) Log.Write("bypass-networks-default.txt: not understood: " + problem);
            return r;
        }
        static bool ParseLine(string line, List<BypassEntry> before, out BypassEntry e, out string why)
        {
            e = new BypassEntry(); why = "";
            string[] p = line.Split('|');
            if (p.Length < 3 || p.Length > 4) { why = "not on | name | networks | DNS domains"; return false; }
            Match on = Regex.Match(p[0].Trim().ToLowerInvariant(), "^(on|off)(?:\\s*/\\s*(on|off))?$");
            if (!on.Success) { why = "starts with neither on nor off (or on/off, off/on ...)"; return false; }
            e.On = on.Groups[1].Value == "on"; e.OnlyOn = on.Groups[2].Value == "on";
            if (!ValidName(p[1].Trim(), before, null, out why)) return false;
            e.Name = p[1].Trim();
            List<string> nets, domains; string bad;
            if (!ParseInput(p[2] + (p.Length == 4 ? "," + p[3] : ""), out nets, out domains, out bad)) { why = "not a network or domain: " + bad; return false; }
            if (nets.Count == 0) { why = "no network"; return false; }
            e.Networks = nets; e.Domains = domains;
            return true;
        }
        public static bool ValidName(string name, List<BypassEntry> list, BypassEntry except, out string why)
        {
            why = "";
            if (name.Length == 0) why = "no name";
            else if (name.Length > MaxName) why = "a name of more than " + MaxName + " characters";
            else if (name.IndexOf('|') >= 0 || Regex.IsMatch(name, "[\\x00-\\x1f]")) why = "a name with \"|\" or a control character";
            else foreach (BypassEntry o in list) if (o != except && string.Equals(o.Name, name, StringComparison.OrdinalIgnoreCase)) why = "a second entry named " + name;
            return why.Length == 0;
        }

        // What the "Add" field and a file line accept: IPv4 addresses and networks (a.b.c.d or a.b.c.d/n) and domain
        // names, separated by commas, semicolons or blanks. false and the first entry that is neither.
        public static bool ParseInput(string text, out List<string> networks, out List<string> domains, out string bad)
        {
            networks = new List<string>(); domains = new List<string>(); bad = "";
            List<string> ips = new List<string>();
            foreach (string raw in (text ?? "").Split(new char[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = raw.Trim().TrimEnd('.').ToLowerInvariant();
                if (Regex.IsMatch(t, @"^\d+\.\d+\.\d+\.\d+(/\d+)?$")) ips.Add(t);
                else if (t.Length <= 253 && Regex.IsMatch(t, @"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")) { if (!domains.Contains(t)) domains.Add(t); }
                else { bad = raw; return false; }
            }
            return OpenVpn.ParseNetworks(string.Join(",", ips.ToArray()), out networks, out bad);
        }

        // Written whole (a new file, then swapped in), with the header and the lines that were not understood
        public static void Save(List<BypassEntry> list)
        {
            lock (gate)
            {
                List<string> l = new List<string>(Header);
                l.Add("");
                foreach (BypassEntry e in list)
                    l.Add(((e.On ? "on" : "off") + (e.OnlyOn ? "/on" : "")).PadRight(3) + " | " + e.Name + " | " + e.NetworksText + (e.Domains.Count > 0 ? " | " + string.Join(", ", e.Domains.ToArray()) : ""));
                foreach (string b in notUnderstood) l.Add("# not understood: " + b);
                Directory.CreateDirectory(Paths.Home);
                string tmp = FilePath + ".new";
                File.WriteAllLines(tmp, l.ToArray(), new UTF8Encoding(false));
                if (!File.Exists(FilePath)) File.Move(tmp, FilePath);
                else
                {
                    try { File.Replace(tmp, FilePath, null, true); }
                    catch (PlatformNotSupportedException) { File.Copy(tmp, FilePath, true); File.Delete(tmp); }
                }
                stamp = File.GetLastWriteTimeUtc(FilePath);
            }
        }
        // the file was changed by someone else since this process last read or wrote it
        public static bool ChangedOutside
        {
            get { lock (gate) { try { return (File.Exists(FilePath) ? File.GetLastWriteTimeUtc(FilePath) : DateTime.MinValue) != stamp; } catch { return false; } } }
        }

        // Versions up to 1.8 had fixed tick boxes and an "Others" field in settings.txt; their meaning moves into the file
        // once, when it does not exist yet: one entry each (list: null until the first one).
        public static void AddOld(ref List<BypassEntry> list, string name, bool on, string nets, string domains)
        {
            if (list == null) list = new List<BypassEntry>();
            if (list.Exists(delegate(BypassEntry x) { return x.Name == name; })) return;
            BypassEntry e = new BypassEntry(); e.Name = name; e.On = on; string bad;
            ParseInput(nets + "," + domains, out e.Networks, out e.Domains, out bad);
            list.Add(e);
        }
    }

    static class OpenVpn
    {
        public const string ServiceName = OpenVpnSetup.ServiceName;
        public static readonly string Dir = Path.Combine(Paths.Home, "openvpn");
        const string ConfigName = "southtray.ovpn";
        // an openvpn started before the new name (NordTray) goes on with its old config until the next connection writes a new one
        static string ConfigFile { get { string n = Path.Combine(Dir, ConfigName), old = Path.Combine(Dir, OldNames.Config); return !File.Exists(n) && File.Exists(old) ? old : n; } }
        public static string CurrentConfig { get { return ConfigFile; } }
        // the config openvpn runs with uses TCP (null: no config)
        public static bool? ConfigTcp
        {
            get
            {
                try { foreach (string l in File.ReadAllLines(ConfigFile)) if (l.StartsWith("proto ")) return l.IndexOf("tcp", StringComparison.OrdinalIgnoreCase) >= 0; }
                catch { }
                return null;
            }
        }
        static string SessionFile { get { return Path.Combine(Dir, "session.dat"); } }
        public static string LogFile { get { return Path.Combine(Dir, "openvpn.log"); } }

        public static string Exe { get { return OpenVpnSetup.Exe; } }
        // what OpenVPN needs for this account (OpenVpnSetup.Check): program, version, service, adapter, and the right to use
        // SouthTray's config - Administrators, or "OpenVPN Administrators" in the token of this sign-in
        public static OpenVpnSetup.Readiness Ready()
        {
            string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
            bool admin = ResetSetup.AdminMember(), inToken = admin;
            if (!admin)
            {
                System.Security.Principal.SecurityIdentifier g = OpenVpnSetup.GroupSid();
                try { using (System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent()) inToken = g != null && id.Groups != null && id.Groups.Contains(g); } catch { }
            }
            return OpenVpnSetup.Check(sid, admin, inToken);
        }
        public static bool Installed { get { return Ready().Ready; } }
        public static string Version { get { return OpenVpnSetup.Version; } }

        // ---- credentials: protected for this Windows account (DPAPI), never in plain text on disk
        static readonly byte[] Entropy = Encoding.ASCII.GetBytes(OldNames.CredentialKey);
        public static string Protect(string s)
        {
            return Convert.ToBase64String(System.Security.Cryptography.ProtectedData.Protect(Encoding.UTF8.GetBytes(s), Entropy, System.Security.Cryptography.DataProtectionScope.CurrentUser));
        }
        public static string Unprotect(string b64)
        {
            try { return Encoding.UTF8.GetString(System.Security.Cryptography.ProtectedData.Unprotect(Convert.FromBase64String(b64), Entropy, System.Security.Cryptography.DataProtectionScope.CurrentUser)); }
            catch { return ""; }
        }

        // ---- NordVPN's server API
        // NordVPN's server API and config files: https, these hosts only (redirects included), at most 4 MB
        static readonly Func<Uri, bool> NordHosts = SafeHttp.HostEndsWith("api.nordvpn.com", "downloads.nordcdn.com");
        static string Http(string url) { return SafeHttp.Text(url, NordHosts, 4 * 1048576, 15000); }
        static Dictionary<string, int> countryIds;
        public static List<string> ApiCountries()
        {
            if (countryIds == null)
            {
                Dictionary<string, int> d = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                List<object> l = Json.Parse(Http("https://api.nordvpn.com/v1/servers/countries")) as List<object>;
                if (l != null) foreach (object o in l) { Dictionary<string, object> c = Json.Obj(o); string n = Json.Str(c, "name"); int id; if (n.Length > 0 && int.TryParse(Json.Str(c, "id"), out id)) d[n] = id; }
                countryIds = d;
            }
            List<string> names = new List<string>(countryIds.Keys); names.Sort(StringComparer.CurrentCultureIgnoreCase);
            return names;
        }
        public static List<OvpnServer> Recommend(Target t, int count, bool tcp)
        {
            string url = "https://api.nordvpn.com/v1/servers/recommendations?filters%5Bservers_technologies%5D%5Bidentifier%5D=openvpn_" + (tcp ? "tcp" : "udp") + "&limit=" + count;
            if (t.Kind == "group")
            {
                ApiCountries();
                int id;
                if (!countryIds.TryGetValue(t.Value, out id)) throw new Exception("NordVPN's server list has no country \"" + t.Value + "\".");
                url += "&filters%5Bcountry_id%5D=" + id;
            }
            List<OvpnServer> r = new List<OvpnServer>();
            List<object> l = Json.Parse(Http(url)) as List<object>;
            if (l != null)
                foreach (object o in l)
                {
                    Dictionary<string, object> s = Json.Obj(o);
                    OvpnServer v = new OvpnServer(); v.Name = Json.Str(s, "name"); v.Host = Json.Str(s, "hostname").ToLowerInvariant(); v.Ip = Json.Str(s, "station");
                    int load; if (int.TryParse(Json.Str(s, "load"), out load)) v.Load = load;
                    if (Regex.IsMatch(v.Host, "^[a-z0-9-]+\\.nordvpn\\.com$")) r.Add(v);
                }
            if (r.Count == 0) throw new Exception("NordVPN recommended no OpenVPN " + (tcp ? "TCP" : "UDP") + " server" + (t.Kind == "group" ? " in " + t.Value : "") + ".");
            return r;
        }

        static string Block(string text, string tag)
        {
            Match m = Regex.Match(text, "<" + tag + ">\\s*(.*?)\\s*</" + tag + ">", RegexOptions.Singleline);
            return m.Success ? m.Groups[1].Value.Replace("\r", "") : "";
        }
        // The CA block, taken apart and written anew: one to three certificates, each decoded (base64) and read as an X.509
        // certificate, nothing else in the block. Anything else: not NordVPN's config.
        static string CleanCertificates(string block)
        {
            MatchCollection ms = Regex.Matches(block, "-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+?)-----END CERTIFICATE-----");
            if (ms.Count < 1 || ms.Count > 3 || Regex.Replace(Regex.Replace(block, "-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\\s]+?-----END CERTIFICATE-----", ""), "\\s", "").Length > 0) return null;
            StringBuilder b = new StringBuilder();
            foreach (Match m in ms)
            {
                byte[] der = Convert.FromBase64String(Regex.Replace(m.Groups[1].Value, "\\s", ""));
                using (System.Security.Cryptography.X509Certificates.X509Certificate2 c = new System.Security.Cryptography.X509Certificates.X509Certificate2(der)) { }
                b.Append("-----BEGIN CERTIFICATE-----\n");
                string b64 = Convert.ToBase64String(der);
                for (int i = 0; i < b64.Length; i += 64) b.Append(b64.Substring(i, Math.Min(64, b64.Length - i))).Append('\n');
                b.Append("-----END CERTIFICATE-----\n");
            }
            return b.ToString().TrimEnd('\n');
        }
        // The tls-auth key: exactly 2048 bits as hex between its markers (comment lines before it are dropped), written anew
        static string CleanStaticKey(string block)
        {
            Match m = Regex.Match(block, "-----BEGIN OpenVPN Static key V1-----([0-9a-fA-F\\s]+)-----END OpenVPN Static key V1-----");
            if (!m.Success) return null;
            string rest = Regex.Replace(block.Remove(m.Index, m.Length), "(?m)^\\s*#.*$", "");
            if (Regex.Replace(rest, "\\s", "").Length > 0) return null;
            string hex = Regex.Replace(m.Groups[1].Value, "\\s", "").ToLowerInvariant();
            if (hex.Length != 512) return null;
            StringBuilder b = new StringBuilder("-----BEGIN OpenVPN Static key V1-----\n");
            for (int i = 0; i < hex.Length; i += 32) b.Append(hex.Substring(i, 32)).Append('\n');
            return b.Append("-----END OpenVPN Static key V1-----").ToString();
        }
        static bool ValidIp(string ip)
        {
            Match m = Regex.Match(ip ?? "", "^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
            if (!m.Success) return false;
            for (int i = 1; i <= 4; i++) if (int.Parse(m.Groups[i].Value) > 255) return false;
            return m.Groups[1].Value != "0" && int.Parse(m.Groups[1].Value) < 224;          // no 0.x, multicast or reserved
        }
        // a file written whole or not at all: a new file next to it, then swapped in
        static void WriteWhole(string file, string text)
        {
            string tmp = file + ".new";
            File.WriteAllText(tmp, text, new UTF8Encoding(false));
            if (!File.Exists(file)) { File.Move(tmp, file); return; }
            try { File.Replace(tmp, file, null, true); }
            catch (PlatformNotSupportedException) { File.Copy(tmp, file, true); File.Delete(tmp); }
        }

        // The IPv4 DNS servers of the network adapters that carry a default route (not a VPN adapter)
        static List<string> LocalDns()
        {
            List<string> r = new List<string>();
            try
            {
                foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (Regex.IsMatch(n.Description + " " + n.Name, "(?i)NordLynx|TAP-Windows|OpenVPN|Data Channel Offload")) continue;
                    IPInterfaceProperties p = n.GetIPProperties();
                    bool gw = false;
                    foreach (GatewayIPAddressInformation g in p.GatewayAddresses) if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) gw = true;
                    if (!gw) continue;
                    foreach (IPAddress a in p.DnsAddresses) if (a.AddressFamily == AddressFamily.InterNetwork && !r.Contains(a.ToString())) r.Add(a.ToString());
                }
            }
            catch { }
            return r;
        }

        // Writes the config for one server. From NordVPN's file only the server's addresses (each an IPv4 address with a
        // port 1..65535), its CA certificate and its tls-auth key are taken, each checked and written anew; every other
        // line is fixed here, so nothing from a download can add scripts or options. The server's display name stays out.
        public static string WriteConfig(OvpnServer s, Settings cfg)
        {
            bool tcp = cfg.OvpnTcp;
            if (!Regex.IsMatch(s.Host, "^[a-z0-9-]+\\.nordvpn\\.com$")) throw new Exception("not a NordVPN server name: " + s.Host);
            string ovpn = Http("https://downloads.nordcdn.com/configs/files/ovpn_" + (tcp ? "tcp" : "udp") + "/servers/" + s.Host + (tcp ? ".tcp.ovpn" : ".udp.ovpn"));
            string ca, ta;
            try { ca = CleanCertificates(Block(ovpn, "ca")); ta = CleanStaticKey(Block(ovpn, "tls-auth")); }
            catch { ca = null; ta = null; }
            if (ca == null || ta == null) throw new Exception("NordVPN's config for " + s.Host + " is not in the expected form.");
            List<string> remotes = new List<string>();
            foreach (Match m in Regex.Matches(ovpn, @"^[ \t]*remote[ \t]+(\d{1,3}(?:\.\d{1,3}){3})[ \t]+(\d{1,5})[ \t]*\r?$", RegexOptions.Multiline))
            {
                int port = int.Parse(m.Groups[2].Value);
                string r = m.Groups[1].Value + " " + port;
                if (ValidIp(m.Groups[1].Value) && port >= 1 && port <= 65535 && !remotes.Contains(r)) remotes.Add(r);
            }
            if (remotes.Count > 8) remotes.RemoveRange(8, remotes.Count - 8);
            if (remotes.Count == 0 && ValidIp(s.Ip)) remotes.Add(s.Ip + (tcp ? " 443" : " 1194"));
            if (remotes.Count == 0) throw new Exception("NordVPN's config for " + s.Host + " names no server address.");

            StringBuilder b = new StringBuilder();
            b.Append("# written by SouthTray for ").Append(s.Host).Append(" (").Append(tcp ? "TCP" : "UDP").Append(") - rewritten at every connection\n");
            b.Append("client\ndev tun\ndisable-dco\nproto ").Append(tcp ? "tcp-client" : "udp").Append('\n');
            foreach (string r in remotes) b.Append("remote ").Append(r).Append('\n');
            b.Append("remote-random\nnobind\nresolv-retry 20\nserver-poll-timeout 10\n");
            b.Append("tun-mtu 1500\nmssfix 1450\npersist-key\nping 10\nping-restart 60\nreneg-sec 0\n");
            // a clean exit logs out at the server, so the session does not count against the device limit (UDP only: over
            // TCP the server notices the end by itself, and openvpn refuses the option there)
            if (!tcp) b.Append("explicit-exit-notify 1\n");
            b.Append("verify-x509-name ").Append(s.Host).Append(" name\nremote-cert-tls server\nauth-user-pass\n");
            b.Append("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\ndata-ciphers-fallback AES-256-CBC\nauth SHA512\n");
            // 3 would write every management command, the username included, into openvpn.log; 4 only while debugging
            b.Append(File.Exists(Path.Combine(Dir, "debug")) ? "verb 4\n" : "verb 2\n");
            b.Append(BypassLines(cfg, remotes));
            b.Append("key-direction 1\n<ca>\n").Append(ca).Append("\n</ca>\n<tls-auth>\n").Append(ta).Append("\n</tls-auth>\n");
            Directory.CreateDirectory(Dir);
            string file = Path.Combine(Dir, ConfigName);
            WriteWhole(file, b.ToString());
            try { File.Delete(Path.Combine(Dir, OldNames.Config)); } catch { }
            return file;
        }

        // What goes into the tunnel and what does not. One block in the config, marked by "# bypass: <key>", so that it can be
        // replaced while openvpn runs (see RewriteBypass). Two ways (Settings.OnlyListed):
        //  - everything except the ticked networks: routes past the tunnel for them, and for entries with DNS domains the DNS
        //    servers of the network one is on for those names
        //  - only the ticked networks: the routes and the DNS that NordVPN's server sends are refused (OnlyLines)
        // The key: the networks and domains, sorted - the same routes give the same key, whatever the entries are called;
        // it starts with "only" for the second way.
        public static string BypassKey(Settings c)
        {
            if (c.OnlyListed)
            {
                List<string> only = new List<string>();
                foreach (BypassEntry e in Ticked(c)) foreach (string n in e.Networks) if (!only.Contains(n)) only.Add(n);
                only.Sort(StringComparer.Ordinal); only.Insert(0, "only"); only.Add("end");
                return string.Join(" ", only.ToArray());
            }
            List<string> nets = new List<string>(), domains = new List<string>();
            foreach (BypassEntry e in Ticked(c))
            {
                foreach (string n in e.Networks) if (!nets.Contains(n)) nets.Add(n);
                foreach (string d in e.Domains) if (!domains.Contains("dns:" + d)) domains.Add("dns:" + d);
            }
            nets.Sort(StringComparer.Ordinal); domains.Sort(StringComparer.Ordinal);
            nets.AddRange(domains); nets.Add("end");
            return string.Join(" ", nets.ToArray());
        }
        public static List<BypassEntry> Ticked(Settings c)
        {
            List<BypassEntry> r = new List<BypassEntry>();
            foreach (BypassEntry e in c.Bypass) if (e.Ticked(c.OnlyListed)) r.Add(e);
            return r;
        }

        // Custom networks: IPv4 addresses or networks (a.b.c.d or a.b.c.d/n), separated by commas, semicolons or blanks.
        // Returns them normalized (host bits cleared, without duplicates), or false and the first entry that is not valid.
        // /0 and /1 are refused: they would move (half of) all traffic - that is what the two ways to route are for.
        public static bool ParseNetworks(string text, out List<string> list, out string bad)
        {
            list = new List<string>(); bad = "";
            foreach (string raw in (text ?? "").Split(new char[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                Match m = Regex.Match(raw.Trim(), @"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$");
                int prefix = m.Success && m.Groups[5].Success ? int.Parse(m.Groups[5].Value) : 32;
                uint ip = 0; bool ok = m.Success && prefix >= 2 && prefix <= 32;
                for (int i = 1; ok && i <= 4; i++) { int o = int.Parse(m.Groups[i].Value); if (o > 255) ok = false; else ip = (ip << 8) | (uint)o; }
                if (!ok) { bad = raw; return false; }
                uint mask = prefix == 32 ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> prefix);
                string norm = Dotted(ip & mask) + "/" + prefix;
                if (!list.Contains(norm)) list.Add(norm);
            }
            return true;
        }
        static string Dotted(uint v) { return (v >> 24) + "." + ((v >> 16) & 255) + "." + ((v >> 8) & 255) + "." + (v & 255); }
        static string MaskOf(int prefix) { return Dotted(prefix == 32 ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> prefix)); }
        // NordVPN's DNS servers. They answer inside the tunnel, on TCP port 53 too: with "only the ticked networks" they have a
        // route into the tunnel, so that SouthTray can tell whether it passes traffic (everything else goes out directly then).
        public static readonly string[] TunnelTest = { "103.86.96.100", "103.86.99.100" };
        // Only the ticked networks go into the tunnel. NordVPN's server sends a default route and its DNS servers: both are
        // refused (pull-filter), the tunnel's own address and gateway are kept. Names are answered by the DNS servers of the
        // network one is on, outside the tunnel. Two things must never go into it, even when a ticked network contains them:
        // those DNS servers (no name would resolve), and the VPN server itself (the tunnel would run inside itself).
        static readonly string[] Refused = { "redirect-gateway", "redirect-private", "route ", "route-ipv6 ", "dhcp-option ", "dns ", "block-outside-dns", "block-ipv6" };
        static void OnlyLines(StringBuilder b, List<BypassEntry> ticked, List<string> remotes)
        {
            foreach (string f in Refused) b.Append("pull-filter ignore \"").Append(f).Append("\"\n");
            List<string> routed = new List<string>();
            foreach (BypassEntry e in ticked) foreach (string n in e.Networks) if (!routed.Contains(n)) routed.Add(n);
            List<string> direct = new List<string>();
            foreach (string ip in LocalDns()) if (!direct.Contains(ip)) direct.Add(ip);
            foreach (string r in remotes) { string ip = r.Split(' ')[0]; if (!direct.Contains(ip)) direct.Add(ip); }
            foreach (string ip in direct)
            {
                int own = OwnSubnet(ip);                       // on this PC's own subnet: that route wins over a wider one
                if (Array.IndexOf(TunnelTest, ip) < 0 && routed.Exists(delegate(string n) { return Inside(ip, n) && int.Parse(n.Split('/')[1]) >= own; }))
                {
                    routed.Remove(ip + "/32");
                    b.Append("route ").Append(ip).Append(" 255.255.255.255 net_gateway\n");
                }
            }
            foreach (string ip in TunnelTest) if (!routed.Contains(ip + "/32")) routed.Add(ip + "/32");
            foreach (string n in routed)
            {
                int slash = n.IndexOf('/');
                b.Append("route ").Append(n.Substring(0, slash)).Append(' ').Append(MaskOf(int.Parse(n.Substring(slash + 1)))).Append('\n');
            }
        }
        // the prefix length of the subnet of this PC (not of a tunnel) that contains the address, 0 when none does
        static int OwnSubnet(string ip)
        {
            int best = 0;
            try
            {
                foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (n.OperationalStatus != OperationalStatus.Up || Regex.IsMatch(n.Description + " " + n.Name, "(?i)NordLynx|TAP-Windows|OpenVPN|Data Channel Offload")) continue;
                    foreach (UnicastIPAddressInformation a in n.GetIPProperties().UnicastAddresses)
                        if (a.Address.AddressFamily == AddressFamily.InterNetwork && a.PrefixLength > best && Inside(ip, a.Address + "/" + a.PrefixLength)) best = a.PrefixLength;
                }
            }
            catch { }
            return best;
        }
        // a network of which NordVPN's servers know nothing: private addresses, carrier NAT and Meshnet, this PC, link-local
        public static bool IsPrivate(string network)
        {
            string ip = network.Split('/')[0];
            foreach (string p in new string[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8" })
                if (Inside(ip, p)) return true;
            return false;
        }
        static string BypassLines(Settings cfg, List<string> remotes)
        {
            StringBuilder b = new StringBuilder();
            b.Append("# bypass: ").Append(BypassKey(cfg)).Append('\n');
            List<BypassEntry> ticked = Ticked(cfg);
            if (cfg.OnlyListed) { OnlyLines(b, ticked, remotes); return b.ToString(); }
            List<string> routed = new List<string>();
            foreach (BypassEntry e in ticked)
                foreach (string n in e.Networks)
                {
                    if (routed.Contains(n)) continue;
                    routed.Add(n);
                    int slash = n.IndexOf('/');
                    b.Append("route ").Append(n.Substring(0, slash)).Append(' ').Append(MaskOf(int.Parse(n.Substring(slash + 1)))).Append(" net_gateway\n");
                }
            // An entry with DNS domains: its names (and reverse lookups of its whole-octet networks) are answered by the DNS
            // servers of the network one is on that lie in its networks (NRPT rules), all other names by NordVPN's DNS.
            // Entries with the same servers share one rule.
            List<string> local = null, servers = new List<string>(); List<List<string>> zones = new List<List<string>>();
            foreach (BypassEntry e in ticked)
            {
                if (e.Domains.Count == 0) continue;
                if (local == null) local = LocalDns();
                List<string> mine = local.FindAll(delegate(string ip) { return e.Networks.Exists(delegate(string n) { return Inside(ip, n); }); });
                if (mine.Count == 0) continue;
                string key = string.Join(" ", mine.ToArray());
                int at = servers.IndexOf(key);
                if (at < 0) { servers.Add(key); zones.Add(new List<string>()); at = servers.Count - 1; }
                List<string> z = new List<string>(e.Domains);
                foreach (string n in e.Networks) { string rev = ReverseZone(n); if (rev != null) z.Add(rev); }
                foreach (string d in z) if (!zones[at].Contains(d)) zones[at].Add(d);
            }
            if (servers.Count > 0)
            {
                b.Append("dns server 0 address 103.86.96.100 103.86.99.100\n");
                for (int i = 0; i < servers.Count && i < 100; i++)
                {
                    b.Append("dns server ").Append(i + 1).Append(" address ").Append(servers[i]).Append('\n');
                    b.Append("dns server ").Append(i + 1).Append(" resolve-domains ").Append(string.Join(" ", zones[i].ToArray())).Append('\n');
                }
            }
            return b.ToString();
        }
        // an IPv4 address lies in a.b.c.d/n
        static bool Inside(string ip, string network)
        {
            IPAddress a, n; int slash = network.IndexOf('/'), prefix;
            if (slash < 0 || !IPAddress.TryParse(ip, out a) || !IPAddress.TryParse(network.Substring(0, slash), out n) || !int.TryParse(network.Substring(slash + 1), out prefix)) return false;
            if (a.AddressFamily != AddressFamily.InterNetwork || n.AddressFamily != AddressFamily.InterNetwork) return false;
            uint mask = prefix >= 32 ? 0xFFFFFFFFu : prefix <= 0 ? 0u : ~(0xFFFFFFFFu >> prefix);
            return (ToUint(a) & mask) == (ToUint(n) & mask);
        }
        static uint ToUint(IPAddress a) { byte[] b = a.GetAddressBytes(); return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3]; }
        // the reverse zone of a /8, /16 or /24 network (10.0.0.0/8: 10.in-addr.arpa); null for other sizes
        static string ReverseZone(string network)
        {
            string[] p = network.Split('/');
            int prefix = int.Parse(p[1]);
            if (prefix != 8 && prefix != 16 && prefix != 24) return null;
            string[] o = p[0].Split('.');
            List<string> r = new List<string>();
            for (int i = prefix / 8 - 1; i >= 0; i--) r.Add(o[i]);
            return string.Join(".", r.ToArray()) + ".in-addr.arpa";
        }
        // the bypass the config of the running openvpn has ("" when unknown)
        public static string AppliedBypass()
        {
            try
            {
                foreach (string l in File.ReadAllLines(ConfigFile)) if (l.StartsWith("# bypass: ")) return l.Substring(10).Trim();
                // a config written before the marker existed: work it out from its route lines
                BypassEntry e = new BypassEntry(); e.On = true;
                foreach (Match m in Regex.Matches(File.ReadAllText(ConfigFile), @"(?m)^route (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+) net_gateway"))
                {
                    IPAddress mask; if (!IPAddress.TryParse(m.Groups[2].Value, out mask)) continue;
                    uint v = ToUint(mask); int prefix = 0; while (prefix < 32 && (v & (0x80000000u >> prefix)) != 0) prefix++;
                    e.Networks.Add(m.Groups[1].Value + "/" + prefix);
                }
                Settings s = new Settings(); s.Bypass.Add(e);
                return BypassKey(s);
            }
            catch { return ""; }
        }
        // the running openvpn (its config) sends only the listed networks into the tunnel
        public static bool AppliedOnly { get { return AppliedBypass().StartsWith("only ", StringComparison.Ordinal); } }
        // With only the listed networks in the tunnel: does it pass traffic? One of NordVPN's DNS servers answers, and the
        // route to it goes into the tunnel.
        public static bool TunnelPasses()
        {
            foreach (string ip in TunnelTest)
            {
                if (Nord.Route(ip) != 1) continue;
                try
                {
                    using (TcpClient c = new TcpClient())
                    {
                        IAsyncResult ar = c.BeginConnect(IPAddress.Parse(ip), 53, null, null);
                        if (ar.AsyncWaitHandle.WaitOne(4000) && c.Connected) { c.EndConnect(ar); return true; }
                    }
                }
                catch { }
            }
            return false;
        }
        // replaces the bypass block of the config; openvpn reads it again at its next restart (SIGHUP)
        public static void RewriteBypass(Settings cfg)
        {
            List<string> keep = new List<string>(), remotes = new List<string>();
            string verb = File.Exists(Path.Combine(Dir, "debug")) ? "verb 4" : "verb 2";      // see WriteConfig
            foreach (string l in File.ReadAllText(ConfigFile).Replace("\r", "").Split('\n'))
                if (l.StartsWith("verb ")) keep.Add(verb);
                else if (!l.StartsWith("route ") && !l.StartsWith("dns ") && !l.StartsWith("pull-filter ") && !l.StartsWith("# bypass: "))
                {
                    keep.Add(l);
                    if (l.StartsWith("remote ")) remotes.Add(l.Substring(7).Trim());
                }
            int at = keep.FindIndex(delegate(string l) { return l.StartsWith("key-direction"); });
            if (at < 0) throw new Exception("The OpenVPN config has an unexpected form.");
            keep.Insert(at, BypassLines(cfg, remotes).TrimEnd('\n'));
            WriteWhole(ConfigFile, string.Join("\n", keep.ToArray()));
        }

        // ---- the running openvpn.exe
        static readonly object gate = new object();
        static Mgmt mgmt;
        static int pid;
        static long pidStart;                  // its start time (UTC ticks): a process id alone can belong to another program later
        static bool stoppedOnPurpose;
        static DateTime startedAt = DateTime.MinValue;         // of the last start by this process
        // Stopped by SouthTray - by this process, or by another one ("--do"): Stop deletes session.dat, so a session file that
        // is still there for a dead openvpn means that it ended by itself.
        public static bool EndedOnPurpose { get { return stoppedOnPurpose || !File.Exists(SessionFile); } }

        // The openvpn SouthTray started: this process id, still running, the program OpenVPN's installation names (by its
        // full path), started at that time (startTicks 0: not known - a session file of an older version)
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int access, bool inherit, int id);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);
        // The right to ask a process for its path and times. The Interactive Service (OpenVPN 2.7.9 and 2.7.10) starts openvpn
        // with access rules that refuse PROCESS_QUERY_LIMITED_INFORMATION but grant PROCESS_QUERY_INFORMATION: both are tried.
        // (.NET's Process.StartTime asks only for the first. SouthTray 1.8 and 1.9 took every openvpn for a foreign one
        // because of that: "not connected" although it connected, and the process stayed behind.)
        static IntPtr OpenForQuery(int id)
        {
            IntPtr h = OpenProcess(0x1000, false, id);
            return h != IntPtr.Zero ? h : OpenProcess(0x400, false, id);
        }
        static string ImagePath(int id)
        {
            IntPtr h = OpenForQuery(id);
            if (h == IntPtr.Zero)
            {   // no right to ask: Windows' management service knows the path too
                try
                {
                    using (System.Management.ManagementObjectSearcher q = new System.Management.ManagementObjectSearcher("SELECT ExecutablePath FROM Win32_Process WHERE ProcessId = " + id))
                    using (System.Management.ManagementObjectCollection found = q.Get())
                        foreach (System.Management.ManagementBaseObject o in found) using (o) return o["ExecutablePath"] as string ?? "";
                }
                catch { }
                return "";
            }
            try { StringBuilder sb = new StringBuilder(1024); int n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString(0, n) : ""; }
            finally { CloseHandle(h); }
        }
        static long StartTicks(int id)
        {
            IntPtr h = OpenForQuery(id);
            if (h == IntPtr.Zero) return 0;
            try { long c, e, k, u; return GetProcessTimes(h, out c, out e, out k, out u) && c > 0 ? DateTime.FromFileTimeUtc(c).Ticks : 0; }
            finally { CloseHandle(h); }
        }
        static bool RunsAsOpenVpn(int id)
        {
            try { using (Process p = Process.GetProcessById(id)) return !p.HasExited && p.ProcessName.Equals("openvpn", StringComparison.OrdinalIgnoreCase); } catch { return false; }
        }
        // The openvpn in use, held by a handle from its start (or from attaching) until it has ended: while the handle is
        // open the process id cannot go to another program, and whether it runs and ending it need no further look at it.
        // (Its path was the only proof before: when that could not be read, a running openvpn counted as ended.)
        sealed class Held { public int Id; public Microsoft.Win32.SafeHandles.SafeWaitHandle Handle; }
        static volatile Held held;
        const int SyncTerminate = 0x100001;                    // SYNCHRONIZE | PROCESS_TERMINATE
        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "OpenProcess")] static extern Microsoft.Win32.SafeHandles.SafeWaitHandle OpenHandle(int access, bool inherit, int id);
        [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(Microsoft.Win32.SafeHandles.SafeWaitHandle handle, uint ms);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(Microsoft.Win32.SafeHandles.SafeWaitHandle process, uint code);
        static bool Hold(int id)
        {
            Held h = held;
            if (h != null && h.Id == id) return true;
            LetGo();
            Microsoft.Win32.SafeHandles.SafeWaitHandle handle = OpenHandle(SyncTerminate, false, id);
            if (handle.IsInvalid) { handle.Dispose(); return false; }
            h = new Held(); h.Id = id; h.Handle = handle; held = h;
            return true;
        }
        static void LetGo() { Held h = held; held = null; if (h != null) h.Handle.Dispose(); }
        // Waits for the process to end by itself, then ends it. true: it is gone.
        static bool End(int id, int graceMs)
        {
            using (Microsoft.Win32.SafeHandles.SafeWaitHandle h = OpenHandle(SyncTerminate, false, id))
            {
                if (h.IsInvalid) return !RunsAsOpenVpn(id);
                if (WaitForSingleObject(h, (uint)graceMs) == 0) return true;
                if (graceMs > 0) Log.Write("openvpn did not end by itself within " + graceMs / 1000 + " s - ended");
                TerminateProcess(h, 1);
                return WaitForSingleObject(h, 5000) == 0;
            }
        }
        static bool Ours(int id, long startTicks)
        {
            if (id <= 0) return false;
            try
            {
                Held h = held;
                if (h != null && h.Id == id) return WaitForSingleObject(h.Handle, 0) == 0x102;      // WAIT_TIMEOUT: still runs
                if (!RunsAsOpenVpn(id)) return false;
                string exe = Exe;
                if (exe.Length == 0 || !ResetPaths.SamePath(ImagePath(id), exe)) return false;
                return startTicks == 0 || Math.Abs(StartTicks(id) - startTicks) < TimeSpan.TicksPerSecond;
            }
            catch { return false; }
        }

        // openvpn processes of this sign-in that SouthTray started (its config name and options on their command line) but no
        // longer controls: their management password is lost. Each can hold a tunnel with the routes of the whole PC while
        // SouthTray says "not connected". Not among them: the openvpn of the current session, also that of session.dat.
        static List<int> FindLeftovers()
        {
            List<int> r = new List<int>();
            int known = pid, session;
            if (known <= 0)
                try
                {   // the record counts only while it fits the process: otherwise that process is a leftover as well
                    string[] l = File.ReadAllLines(SessionFile); long started = 0;
                    int.TryParse(l[0], out known); if (l.Length >= 4) long.TryParse(l[3], out started);
                    if (!Ours(known, started)) known = 0;
                }
                catch { known = 0; }
            using (Process me = Process.GetCurrentProcess()) session = me.SessionId;
            bool any = false;
            foreach (Process p in Process.GetProcessesByName("openvpn")) { if (p.Id != known && p.SessionId == session) any = true; p.Dispose(); }
            if (!any) return r;
            try
            {
                using (System.Management.ManagementObjectSearcher q = new System.Management.ManagementObjectSearcher("SELECT ProcessId, SessionId, CommandLine FROM Win32_Process WHERE Name = 'openvpn.exe'"))
                using (System.Management.ManagementObjectCollection found = q.Get())
                    foreach (System.Management.ManagementBaseObject o in found)
                        using (o)
                        {
                            int id = Convert.ToInt32(o["ProcessId"]); string cmd = o["CommandLine"] as string ?? "";
                            if (id != known && Convert.ToInt32(o["SessionId"]) == session && IsSouthTrayCommand(cmd) && Ours(id, 0)) r.Add(id);
                        }
            }
            catch (Exception ex) { Log.Write("openvpn processes not readable: " + ex.Message); }
            return r;
        }
        public static bool IsSouthTrayCommand(string commandLine)
        {
            return (commandLine.IndexOf("--config \"" + ConfigName + "\" ", StringComparison.OrdinalIgnoreCase) >= 0 || commandLine.IndexOf("--config \"" + OldNames.Config + "\" ", StringComparison.OrdinalIgnoreCase) >= 0) && commandLine.IndexOf(" --management-hold", StringComparison.OrdinalIgnoreCase) >= 0;
        }
        public static volatile int LeftoverCount;              // found at the last look
        public static int CountLeftovers() { lock (gate) { LeftoverCount = FindLeftovers().Count; return LeftoverCount; } }
        // ends them; the Interactive Service takes back the routes and DNS rules of each. Returns how many were ended.
        public static int EndLeftovers() { lock (gate) return EndLeftoversLocked(); }
        static int EndLeftoversLocked()
        {
            return EndThese(FindLeftovers());
        }
        // What the tray does every minute: a leftover that was there at the look before as well is ended. Not at once: the
        // openvpn that another SouthTray process ("--do") is starting right now gets its session.dat only after some seconds.
        static readonly Dictionary<int, DateTime> leftSince = new Dictionary<int, DateTime>();
        public static int SweepLeftovers(int olderThanSeconds)
        {
            lock (gate)
            {
                List<int> now = FindLeftovers(), due = new List<int>();
                foreach (int id in new List<int>(leftSince.Keys)) if (!now.Contains(id)) leftSince.Remove(id);
                foreach (int id in now)
                    if (!leftSince.ContainsKey(id)) leftSince[id] = DateTime.Now;
                    else if ((DateTime.Now - leftSince[id]).TotalSeconds >= olderThanSeconds) due.Add(id);
                int ended = due.Count > 0 ? EndThese(due) : 0;
                LeftoverCount = now.Count - ended;
                return ended;
            }
        }
        static int EndThese(List<int> ids)
        {
            int ended = 0, left = 0;
            foreach (int id in ids)
                if (End(id, 0)) ended++; else { left++; Log.Write("leftover openvpn " + id + " could not be ended"); }
            LeftoverCount = left;
            if (ended > 0) { Log.Write("openvpn: " + ended + " leftover process" + (ended == 1 ? "" : "es") + " of earlier attempts ended"); Thread.Sleep(1500); }
            return ended;
        }
        public static bool Running { get { return Ours(pid, pidStart); } }
        public static Mgmt Session { get { return mgmt; } }

        // the TAP adapter openvpn uses, when it is up, has an address, and carries the route to the internet (with only the
        // listed networks in the tunnel: the route to NordVPN's DNS server)
        static bool TunnelUp()
        {
            try
            {
                foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (n.Description.IndexOf("TAP-Windows Adapter", StringComparison.OrdinalIgnoreCase) < 0 || n.Description.IndexOf("NordVPN", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                    if (n.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (UnicastIPAddressInformation a in n.GetIPProperties().UnicastAddresses)
                        if (a.Address.AddressFamily == AddressFamily.InterNetwork && a.Address.GetAddressBytes()[0] != 169) return Nord.Route(AppliedOnly ? TunnelTest[0] : "1.1.1.1") == 1;
                }
            }
            catch { }
            return false;
        }
        // connected, and what openvpn reports ("" when it does not run), with one process lookup. Without the management
        // connection (another SouthTray process holds it) "connected" needs the adapter up with the internet route on it.
        public static void Status(out bool connected, out string text)
        {
            connected = false; text = "";
            if (!Running) return;
            Mgmt m = mgmt;
            if (m != null && m.IsOpen) { text = m.State; connected = text == "CONNECTED"; return; }
            connected = TunnelUp(); text = connected ? "CONNECTED" : "running";
        }
        public static bool Connected { get { bool c; string t; Status(out c, out t); return c; } }
        public static string StateText { get { bool c; string t; Status(out c, out t); return t; } }

        // Finds an openvpn.exe started earlier (by this or another SouthTray process) and opens its management interface.
        public static void Attach(Settings cfg)
        {
            lock (gate)
            {
                try
                {
                    if (!File.Exists(SessionFile)) { if (mgmt != null) { mgmt.Close(); mgmt = null; } pid = 0; pidStart = 0; LetGo(); return; }
                    // session.dat: process id, management port, management password (DPAPI), start time (UTC ticks), program
                    string[] l = File.ReadAllLines(SessionFile);
                    int p, port; long started = 0;
                    if (l.Length < 3 || !int.TryParse(l[0], out p) || !int.TryParse(l[1], out port) || port < 1 || port > 65535) return;
                    if (l.Length >= 4) long.TryParse(l[3], out started);
                    if (l.Length >= 5 && !ResetPaths.SamePath(l[4], Exe)) { Log.Write("OpenVPN session of another openvpn.exe (" + l[4] + ") - not attached"); return; }
                    if (!Ours(p, started)) { if (mgmt != null) { mgmt.Close(); mgmt = null; } pid = 0; pidStart = 0; LetGo(); return; }
                    if (p == pid && mgmt != null && mgmt.IsOpen) return;
                    if (p != pid) stoppedOnPurpose = false;            // another openvpn than the one stopped last
                    pid = p; pidStart = started != 0 ? started : StartTicks(p);
                    if (!Hold(p)) Log.Write("openvpn " + p + ": no handle - recognised by its path and start time");
                    if (mgmt != null) mgmt.Close();
                    string[] cred = Credentials(cfg);
                    mgmt = new Mgmt(port, Unprotect(l[2]), cred[0], cred[1], p);
                    mgmt.Open(1500);
                }
                catch (Exception ex) { Log.Write("OpenVPN session not readable: " + ex.Message); }
            }
        }
        public static string[] Credentials(Settings cfg)
        {
            string s = cfg.OvpnCred.Length > 0 ? Unprotect(cfg.OvpnCred) : "";
            int nl = s.IndexOf('\n');
            return nl > 0 ? new string[] { s.Substring(0, nl), s.Substring(nl + 1) } : new string[] { "", "" };
        }

        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);

        // Starts openvpn.exe through the Interactive Service; returns its process id
        static int StartViaService(string workdir, string options, string stdin)
        {
            using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", "openvpn\\service", PipeDirection.InOut, PipeOptions.None))
            {
                try { pipe.Connect(5000); }
                catch (TimeoutException) { throw new Exception("OpenVPN's Interactive Service does not answer (is the service \"" + ServiceName + "\" running?)."); }
                pipe.ReadMode = PipeTransmissionMode.Message;
                // only talk to the real service: another program could have created a pipe of that name (CVE-2024-4877)
                uint server;
                int svc = ServiceApi.ServicePid(ServiceName);
                if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out server) || svc <= 0 || server != (uint)svc)
                    throw new Exception("The OpenVPN service pipe does not belong to OpenVPN's Interactive Service - not used.");
                byte[] msg = Encoding.Unicode.GetBytes(workdir + "\0" + options + "\0" + stdin + "\0");
                pipe.Write(msg, 0, msg.Length); pipe.Flush();
                Array.Clear(msg, 0, msg.Length);
                MemoryStream ms = new MemoryStream(); byte[] buf = new byte[4096];
                do { int n = pipe.Read(buf, 0, buf.Length); if (n <= 0) break; ms.Write(buf, 0, n); } while (!pipe.IsMessageComplete);
                string[] reply = Encoding.Unicode.GetString(ms.ToArray()).Split('\n');
                uint err = 1; int id = 0;
                try { err = Convert.ToUInt32(reply[0].Trim().Substring(2), 16); } catch { }
                if (err == 0 && reply.Length >= 2) { try { id = Convert.ToInt32(reply[1].Trim().Substring(2), 16); } catch { } }
                if (err != 0 || id <= 0)
                {
                    string text = string.Join(" ", reply, 1, reply.Length - 1).Trim();
                    throw new Exception("OpenVPN's service refused to start openvpn (0x" + err.ToString("x8") + "): " + (text.Length > 0 ? text : "no reason given"));
                }
                return id;
            }
        }

        static string RandomPassword()
        {
            byte[] b = new byte[18];
            using (System.Security.Cryptography.RNGCryptoServiceProvider r = new System.Security.Cryptography.RNGCryptoServiceProvider()) r.GetBytes(b);
            return Convert.ToBase64String(b).Replace('+', 'x').Replace('/', 'y').Replace("=", "");
        }
        static int FreePort()
        {
            TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port; l.Stop(); return port;
        }

        public static void Start(string config, string user, string pass)
        {
            lock (gate)
            {
                // never a second one next to one that would not end: its record would be overwritten, and nothing would know it
                if (!StopLocked()) throw new Exception("The openvpn of the connection before (process " + pid + ") could not be ended, so no new one was started.");
                int port = FreePort(); string pw = RandomPassword();
                string options = "--config \"" + Path.GetFileName(config) + "\" --log \"" + Path.GetFileName(LogFile) + "\" --management 127.0.0.1 " + port + " stdin --management-hold --management-query-passwords";
                startedAt = DateTime.Now;
                try
                {
                    int id = StartViaService(Path.GetDirectoryName(config), options, pw + "\n");
                    // the service (checked in StartViaService) says which process it started: held from here on
                    pid = id; stoppedOnPurpose = false;
                    bool holding = Hold(id);
                    pidStart = StartTicks(id);
                    string seen = ImagePath(id);
                    if (RunsAsOpenVpn(id) && (seen.Length > 0 ? !ResetPaths.SamePath(seen, Exe) : !holding))
                        throw new Exception("openvpn (process " + id + ") could not be confirmed as " + Exe + (seen.Length > 0 ? ", it is " + seen : ", Windows tells nothing about it"));
                    // the management connection is used only after its other end proves to be this openvpn (see Mgmt.Open)
                    mgmt = new Mgmt(port, pw, user, pass, id);
                    if (!mgmt.Open(8000)) Log.Write("OpenVPN management interface not reachable yet");
                    // written only now, so that another SouthTray process (the tray, while "--do" runs) attaches only after this one
                    File.WriteAllLines(SessionFile, new string[] { id.ToString(), port.ToString(), Protect(pw), pidStart.ToString(), Exe });
                }
                catch (Exception ex)
                {   // whatever went wrong after the start: nothing stays behind
                    Log.Write("openvpn start failed: " + ex.Message);
                    if (pid > 0 && !End(pid, 0)) Log.Write("openvpn " + pid + " could not be ended");
                    if (mgmt != null) { mgmt.Close(); mgmt = null; }
                    LetGo(); pid = 0; pidStart = 0; stoppedOnPurpose = true;
                    try { File.Delete(SessionFile); } catch { }
                    EndLeftoversLocked();                       // also one the service started without SouthTray learning its id
                    throw;
                }
            }
        }

        // true: no openvpn of SouthTray runs any more
        public static bool Stop() { lock (gate) return StopLocked(); }
        // Ends SouthTray's openvpn - only a process that is that openvpn (Ours: program and start time); a process id that
        // now belongs to another program is never ended. session.dat goes only once the process is gone; if it could not
        // be ended, the record stays, so that the next try still knows it.
        static bool StopLocked()
        {
            stoppedOnPurpose = true;
            int id = pid; long started = pidStart;
            if (id <= 0 && File.Exists(SessionFile))
            {
                try { string[] l = File.ReadAllLines(SessionFile); int.TryParse(l[0], out id); if (l.Length >= 4) long.TryParse(l[3], out started); } catch { }
            }
            if (Ours(id, started))
            {
                bool asked = mgmt != null && mgmt.IsOpen;
                if (asked) mgmt.Send("signal SIGTERM");
                // it can hang while closing the TAP adapter; ended, Windows closes the adapter and the service removes routes and DNS
                if (!End(id, asked ? 5000 : 0))
                {
                    pid = id; pidStart = started;                // still known, so that the next try ends it
                    Log.Write("openvpn " + id + " could not be ended - its session record stays");
                    return false;
                }
            }
            if (mgmt != null) { mgmt.Close(); mgmt = null; }
            LetGo(); pid = 0; pidStart = 0;
            try { File.Delete(SessionFile); } catch { }
            EndLeftoversLocked();
            return true;
        }

        public static string LogTail(int lines)
        {
            try
            {
                // a log from before the last start says nothing about it (another openvpn held the file)
                if (startedAt != DateTime.MinValue && File.GetLastWriteTime(LogFile) < startedAt.AddSeconds(-2)) return "";
                string[] l = Nord.ReadTail(LogFile, 6000).Replace("\r", "").Split('\n');
                List<string> r = new List<string>();
                foreach (string s in l) if (Regex.IsMatch(s, "(?i)error|fail|refused|exiting|fatal|unrecognized|cannot|timeout|denied")) r.Add(s.Length > 30 && char.IsDigit(s[0]) ? s.Substring(Math.Min(25, s.Length)).Trim() : s.Trim());
                if (r.Count > lines) r.RemoveRange(0, r.Count - lines);
                return string.Join(" / ", r.ToArray());
            }
            catch { return ""; }
        }
    }

    // Which process holds the other end of a local TCP connection (Windows' TCP table, with owning process ids)
    static class TcpOwner
    {
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);
        static int Port(int raw) { return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF); }
        // the process that accepted the connection from "client" to 127.0.0.1:port; 0 when not found
        public static int ServerOf(IPEndPoint client, int port)
        {
            for (int attempt = 0; attempt < 5; attempt++)
            {
                int size = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0);          // AF_INET, TCP_TABLE_OWNER_PID_ALL
                IntPtr buf = Marshal.AllocHGlobal(size + 4096);
                try
                {
                    size += 4096;
                    if (GetExtendedTcpTable(buf, ref size, false, 2, 5, 0) == 0)
                    {
                        int n = Marshal.ReadInt32(buf);
                        uint loop = BitConverter.ToUInt32(IPAddress.Loopback.GetAddressBytes(), 0), me = BitConverter.ToUInt32(client.Address.GetAddressBytes(), 0);
                        for (int i = 0; i < n; i++)
                        {
                            IntPtr row = IntPtr.Add(buf, 4 + i * 24);       // MIB_TCPROW_OWNER_PID: state, local addr, local port, remote addr, remote port, pid
                            if ((uint)Marshal.ReadInt32(row, 4) == loop && Port(Marshal.ReadInt32(row, 8)) == port &&
                                (uint)Marshal.ReadInt32(row, 12) == me && Port(Marshal.ReadInt32(row, 16)) == client.Port) return Marshal.ReadInt32(row, 20);
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
                Thread.Sleep(50);
            }
            return 0;
        }
    }

    // OpenVPN's management interface: state, credentials, stop. One connection; a reader thread handles what openvpn sends.
    // Commands go out strictly one at a time: each only after openvpn answered the one before (SUCCESS / ERROR / END), and
    // only after it accepted the management password. openvpn 2.7.9 misreads two commands that arrive in one packet (seen:
    // "username" and "password" sent together arrived as "username" twice, so openvpn waited for the password for ever).
    sealed class Mgmt
    {
        public volatile string State = "", Detail = "", LocalIp = "", RemoteIp = "", Fatal = "";
        public volatile bool AuthFailed;
        public DateTime StateTime = DateTime.MinValue;
        public DateTime ConnectedAt = DateTime.MinValue;       // last time the state became CONNECTED
        readonly int port, owner; readonly string password, user, pass;
        TcpClient tcp; NetworkStream ns; volatile bool open, closing, ready;
        readonly object wlock = new object();
        readonly Queue<string> queue = new Queue<string>();
        readonly AutoResetEvent queued = new AutoResetEvent(false), answered = new AutoResetEvent(false);
        readonly ManualResetEvent authenticated = new ManualResetEvent(false);

        // owner: the process id of the openvpn SouthTray started; the connection is used only if its other end belongs to it
        public Mgmt(int port, string password, string user, string pass, int owner) { this.port = port; this.password = password; this.user = user; this.pass = pass; this.owner = owner; }
        public bool IsOpen { get { return open && ready; } }

        // connects and waits until openvpn has accepted the management password
        public bool Open(int timeoutMs)
        {
            DateTime end = DateTime.Now.AddMilliseconds(timeoutMs);
            while (true)
            {
                try
                {
                    TcpClient c = new TcpClient();
                    IAsyncResult ar = c.BeginConnect(IPAddress.Loopback, port, null, null);
                    if (ar.AsyncWaitHandle.WaitOne(1000) && c.Connected)
                    {
                        c.EndConnect(ar);
                        // the port may have been taken by another program between SouthTray choosing it and openvpn listening:
                        // nothing - not the management password, not the credentials - goes out unless openvpn holds the other end
                        int other = TcpOwner.ServerOf((IPEndPoint)c.Client.LocalEndPoint, port);
                        if (other != owner)
                        {
                            c.Close();
                            Log.Write("OpenVPN management port " + port + " belongs to " + (other > 0 ? "process " + other : "no process that can be identified") + ", not to openvpn " + owner + " - nothing sent");
                            return false;
                        }
                        tcp = c; ns = c.GetStream(); open = true;
                        Thread t = new Thread(Read); t.IsBackground = true; t.Name = "OpenVPN management"; t.Start();
                        Thread w = new Thread(Write); w.IsBackground = true; w.Name = "OpenVPN management commands"; w.Start();
                        int left = (int)Math.Max(1000, (end - DateTime.Now).TotalMilliseconds);
                        return authenticated.WaitOne(left) && open;
                    }
                    c.Close();
                }
                catch { }
                if (DateTime.Now >= end) return false;
                Thread.Sleep(300);
            }
        }

        // queues a command; it is sent when openvpn has answered the ones before
        public void Send(string line)
        {
            lock (queue) queue.Enqueue(line);
            queued.Set();
        }
        // the dialogue with openvpn, while the file openvpn\debug exists (usernames and passwords are not written)
        static readonly bool debug = File.Exists(Path.Combine(OpenVpn.Dir, "debug"));
        static void Debug(string what)
        {
            if (!debug) return;
            if (what.StartsWith("> username") || what.StartsWith("> password")) what = what.Substring(0, what.IndexOf('"') > 0 ? what.IndexOf('"') : what.Length) + "[...]";
            if (what.Length > 160) what = what.Substring(0, 160);
            Log.Write("mgmt " + what);
        }
        void Raw(string line)
        {
            if (line != password) Debug("> " + line); else Debug("> [management password]");
            lock (wlock)
            {
                if (!open) return;
                byte[] b = Encoding.UTF8.GetBytes(line + "\n");
                ns.Write(b, 0, b.Length);
            }
        }
        void Write()
        {
            try
            {
                authenticated.WaitOne();
                while (!closing && open)
                {
                    string next = null;
                    lock (queue) if (queue.Count > 0) next = queue.Dequeue();
                    if (next == null) { queued.WaitOne(1000); continue; }
                    answered.Reset();
                    Raw(next);
                    answered.WaitOne(3000);                         // no answer within 3 s (openvpn ending, for example): go on
                }
            }
            catch { }
        }
        static string Q(string s) { return "\"" + (s ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"") + "\""; }

        void Read()
        {
            StringBuilder sb = new StringBuilder(); byte[] buf = new byte[4096];
            Decoder utf8 = new UTF8Encoding(false).GetDecoder();          // keeps a character that is split between two reads
            char[] chars = new char[Encoding.UTF8.GetMaxCharCount(buf.Length)];
            try
            {
                while (!closing)
                {
                    int n = ns.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    sb.Append(chars, 0, utf8.GetChars(buf, 0, n, chars, 0));
                    string s = sb.ToString(); int nl;
                    while ((nl = s.IndexOf('\n')) >= 0) { Handle(s.Substring(0, nl).TrimEnd('\r')); s = s.Substring(nl + 1); }
                    if (s.StartsWith("ENTER PASSWORD:")) { Raw(password); s = s.Substring(15); }      // the only line sent outside the queue
                    sb.Length = 0; sb.Append(s);
                }
            }
            catch (Exception ex) { Debug("read ended: " + ex.Message); }
            Debug("connection closed" + (closing ? " (by SouthTray)" : " (by openvpn)"));
            open = false;
            authenticated.Set(); queued.Set(); answered.Set();      // let waiting threads go
        }

        void SetState(string csv)
        {
            string[] f = csv.Split(',');
            if (f.Length < 2) return;
            if (f[1] == "CONNECTED" && State != "CONNECTED") ConnectedAt = DateTime.Now;
            State = f[1]; Detail = f.Length > 2 ? f[2] : ""; LocalIp = f.Length > 3 ? f[3] : ""; RemoteIp = f.Length > 4 ? f[4] : "";
            StateTime = DateTime.Now;
        }

        void Handle(string line)
        {
            if (!line.StartsWith(">BYTECOUNT") && !line.StartsWith(">LOG")) Debug("< " + line);
            if (line.StartsWith("SUCCESS: password is correct")) { ready = true; Send("state on"); Send("state"); Send("hold release"); authenticated.Set(); return; }
            if (line.StartsWith("ERROR: bad password")) { Log.Write("OpenVPN management: password not accepted"); Close(); return; }
            // the end of an answer: the next command may go out
            if (line.StartsWith("SUCCESS:") || line.StartsWith("ERROR:") || line == "END") answered.Set();
            if (line.StartsWith(">STATE:")) { SetState(line.Substring(7)); return; }
            if (line.StartsWith(">HOLD:")) { Send("hold release"); return; }
            if (line.StartsWith(">PASSWORD:Need 'Auth'")) { Send("username \"Auth\" " + Q(user)); Send("password \"Auth\" " + Q(pass)); return; }
            if (line.StartsWith(">PASSWORD:Verification Failed")) { AuthFailed = true; return; }
            if (line.StartsWith(">FATAL:")) { Fatal = line.Substring(7); return; }
            // the answer to "state": "<time>,<STATE>,..." without a prefix
            if (Regex.IsMatch(line, "^\\d+,[A-Z_]+,")) SetState(line);
        }

        public void Close()
        {
            closing = true; open = false;
            try { if (tcp != null) tcp.Close(); } catch { }
            authenticated.Set(); queued.Set(); answered.Set();
        }

        // waits (up to the time) until the queued commands have gone out; used before ending openvpn
        public void Flush(int timeoutMs)
        {
            DateTime end = DateTime.Now.AddMilliseconds(timeoutMs);
            while (DateTime.Now < end) { lock (queue) if (queue.Count == 0) return; Thread.Sleep(50); }
        }
    }

    // ------------------------------------------------------------------ the operations (used by the tray and by "--do")
    sealed class Ops
    {
        public Settings Cfg;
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
            return t;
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
            if (!Cfg.CloseNordApp) return;
            if (AnalysisForm.IsOpen) { Log.Write("NordVPN app left running: the analysis window is open"); return; }
            bool win; DateTime st;
            if (!Nord.AppRunning(out win, out st) || win) return;
            List<Nord.AppEvent> ev = Nord.AppStates(appStarted.AddSeconds(-2));
            // only on positive evidence: a state the app reported, and a settled one. Nothing reported (log changed,
            // rotated, not readable): leave it running.
            if (ev.Count == 0) { Log.Write("NordVPN app left running: it reported no state that can be read"); return; }
            if (!Nord.IsSettled(ev[ev.Count - 1].State)) { Log.Write("NordVPN app left running: it reports " + ev[ev.Count - 1].State); return; }
            if ((DateTime.Now - ev[ev.Count - 1].When).TotalSeconds < 4) Thread.Sleep(4000);
            bool? mesh = Nord.MeshSetting();
            if (mesh != null && mesh.Value != Nord.GetState().Mesh && (DateTime.Now - st).TotalSeconds < 120) { Log.Write("NordVPN app left running: Meshnet is still being set up"); return; }
            if (!Nord.ProbeTwice()) { Log.Write("NordVPN app left running: no traffic passes at the moment"); return; }
            ev = Nord.AppStates(appStarted.AddSeconds(-2));                        // once more, right before the app is ended
            if (ev.Count == 0 || !Nord.IsSettled(ev[ev.Count - 1].State)) { Log.Write("NordVPN app left running: it reports " + (ev.Count == 0 ? "no state" : ev[ev.Count - 1].State)); return; }
            if (!Nord.AppRunning(out win, out st) || win) return;                  // opened meanwhile
            Nord.EndApp();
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
            return st.Ovpn ? " The VPN is connected (OpenVPN)." : st.Vpn ? " The VPN is connected again." : " You are not connected to the VPN now.";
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
                WaitFor(delegate { return Nord.ResetFinished(asked, id); }, 130);
                back = WaitFor(delegate { return !Nord.GetState().Vpn; }, 20);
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
            bool unchanged = problem == NoReaction && Nord.GetState().Vpn && Nord.Probe();   // already connected there: NordVPN had nothing to do
            if (unchanged) problem = "";
            if (problem.Length == 0 && !Nord.GetState().Vpn) problem = "the app reports Connected, but Windows shows no tunnel";
            if (problem.Length == 0 && !Nord.ProbeTwice()) problem = "connected, but no traffic passes";
            if (problem.Length > 0)
            {
                Log.Write("connect [" + args + "] failed: " + problem);
                Cancel(appStarted, "Not connected to " + t.Label + ": " + problem + ".");
            }
            Cfg.Last = t; Cfg.Save();
            Result = unchanged ? "Connected (NordVPN made no change)." : "Connected to " + t.Label + " after " + Math.Round(sw.Elapsed.TotalSeconds) + " s";
            // NordVPN quietly picks any server when it does not know the name it was given: say so
            if (t.Kind == "group" && Cfg.Lookup)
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
                if (ev.Count == 0) { if ((DateTime.Now - sent).TotalSeconds >= 8 && !Nord.GetState().Vpn) { problem = ""; break; } continue; }
                Nord.AppEvent last = ev[ev.Count - 1];
                problem = "the NordVPN app reports " + last.State;
                if (last.State == "Disconnected" && (DateTime.Now - last.When).TotalSeconds >= 3 && !Nord.GetState().Vpn) { problem = ""; break; }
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
            if (!Nord.GetState().Vpn) { Result = "Not connected."; return; }
            Stopwatch sw = Stopwatch.StartNew();
            DateTime appStarted = EnsureApp();
            Progress("Disconnecting ...");
            DateTime sent = DateTime.Now;
            Nord.Send("-d");
            string problem = WaitSettled(sent, "Disconnected", false, 40);
            if (problem.Length == 0 && Nord.GetState().Vpn) problem = "the app reports Disconnected, but the tunnel is still there";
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
        public void ConnectAny(Target t)
        {
            bool wasNord = Nord.GetState().Vpn, wasOvpn = OpenVpn.Running;
            Target back = Cfg.Last;
            try
            {
                if (Cfg.OpenVpnMode) ConnectOpenVpn(t);
                else
                {
                    if (OpenVpn.Running) StopOpenVpn();
                    Connect(t);
                }
            }
            catch (Exception ex)
            {   // a change of client failed after the other one was disconnected: connect with that one again
                bool otherWasOn = Cfg.OpenVpnMode ? wasNord && !wasOvpn : wasOvpn;
                if (!otherWasOn || Nord.GetState().Any || OpenVpn.Running) throw;
                string again;
                try
                {
                    Progress("Connecting again as before ...");
                    if (Cfg.OpenVpnMode) Connect(back); else ConnectOpenVpn(back);
                    again = " Connected again " + (Cfg.OpenVpnMode ? "with the NordVPN app" : "with OpenVPN") + ", as before.";
                }
                catch (Exception rex) { again = " The connection from before could NOT be restored: " + rex.Message; }
                Log.Write("client change failed: " + ex.Message + again);
                throw new Exception(ex.Message + again);
            }
            Cfg.WantVpn = true; Cfg.Save();
        }
        public void DisconnectAny()
        {
            Cfg.WantVpn = false; Cfg.Save();
            List<string> done = new List<string>();
            if (OpenVpn.Running) { DisconnectOpenVpn(); done.Add(Result); }
            if (Nord.GetState().Vpn) { Disconnect(); done.Add(Result); }
            Result = done.Count > 0 ? string.Join(" ", done.ToArray()) : "Not connected.";
        }
        // waits until traffic passes (after a restart the network may take a while)
        public bool WaitForNetwork(int seconds) { return WaitFor(delegate { return Nord.Probe(); }, seconds); }

        // ---- OpenVPN
        public void ConnectOpenVpn(Target t)
        {
            OpenVpnSetup.Readiness ready = OpenVpn.Ready();
            if (!ready.Ready) throw new Exception(ready.Exe ? "OpenVPN cannot be used yet - missing: " + ready.Missing + "." : "OpenVPN is not installed: click \"Install OpenVPN\" in the window.");
            string[] cred = OpenVpn.Credentials(Cfg);
            if (cred[0].Length == 0 || cred[1].Length == 0) throw new Exception("The NordVPN service credentials for OpenVPN are missing: \"Service credentials\" in the window.");
            Stopwatch sw = Stopwatch.StartNew();
            if (Nord.GetState().Vpn) { Progress("Disconnecting NordVPN's own tunnel first ..."); Disconnect(); }
            if (OpenVpn.Running) { Progress("Stopping the current OpenVPN connection ..."); OpenVpn.Stop(); }
            Progress("Asking NordVPN for an OpenVPN server" + (t.Kind == "group" ? " in " + t.Value : "") + " ...");
            List<OvpnServer> servers = OpenVpn.Recommend(t, 3, Cfg.OvpnTcp);
            string problem = "";
            foreach (OvpnServer s in servers)
            {
                Progress("Connecting to " + s.Name + " with OpenVPN ...");
                OpenVpn.Start(OpenVpn.WriteConfig(s, Cfg), cred[0], cred[1]);
                try
                {
                    problem = WaitOpenVpn(30);
                    if (problem.Length == 0) problem = OpenVpnTraffic("connected");
                }
                catch { OpenVpn.Stop(); throw; }
                if (problem.Length == 0)
                {
                    Cfg.Last = t; Cfg.Save();
                    Result = "Connected to " + s.Name + " with OpenVPN after " + Math.Round(sw.Elapsed.TotalSeconds) + " s." + BypassText(Cfg);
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
                Mgmt m = OpenVpn.Session;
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
            Mgmt last = OpenVpn.Session;
            return "no connection within " + seconds + " s" + (last != null && last.State.Length > 0 ? " (last state " + last.State + ")" : "");
        }
        // Right after openvpn connected: "" when traffic passes, otherwise what does not. With only the listed networks in the
        // tunnel the usual check goes out directly and says nothing about the tunnel: that is checked as well then.
        static string OpenVpnTraffic(string connected)
        {
            Thread.Sleep(1500);
            if (!Nord.ProbeTwice()) return connected + ", but no traffic passes";
            if (!OpenVpn.AppliedOnly || OpenVpn.TunnelPasses()) return "";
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
            List<string> b = OpenVpn.Ticked(c).ConvertAll(delegate(BypassEntry e) { return e.Name; });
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
            List<BypassEntry> ticked = OpenVpn.Ticked(c);
            if (ticked.Count == 0) return "No network is ticked: nothing goes through the tunnel.";
            List<string> priv = new List<string>();
            foreach (BypassEntry e in ticked) if (e.Networks.Exists(OpenVpn.IsPrivate)) priv.Add(e.Name);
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
        // The bypass options changed while openvpn runs: rewrite them in its config and let openvpn restart in place (SIGHUP
        // re-reads the config; the Interactive Service removes the old routes and DNS rules and sets the new ones). The same
        // server, a few seconds without tunnel - traffic goes out directly meanwhile. Falls back to a full reconnect.
        public void ApplyOpenVpnBypass()
        {
            if (!OpenVpn.Running) { Result = "Saved: applies at the next OpenVPN connection."; return; }
            if (OpenVpn.AppliedBypass() == OpenVpn.BypassKey(Cfg)) { Result = "Already in effect." + BypassText(Cfg); return; }
            Stopwatch sw = Stopwatch.StartNew();
            for (int round = 0; round < 3; round++)                 // the options may change again while this runs
            {
                string want = OpenVpn.BypassKey(Cfg);
                if (OpenVpn.AppliedBypass() == want) break;
                Progress("Changing what goes through the tunnel ...");
                OpenVpn.RewriteBypass(Cfg);
                Mgmt m = OpenVpn.Session;
                string problem = "";
                if (m == null || !m.IsOpen) problem = "no connection to openvpn's management interface";
                else
                {
                    DateTime sent = DateTime.Now;
                    m.Send("signal SIGHUP");
                    // openvpn reports RECONNECTING at once - unless it hangs while closing the TAP adapter (seen in about
                    // half of the restarts; the routes are already removed then). Then: end it, start it with the new config.
                    DateTime first = sent.AddSeconds(6);
                    while (DateTime.Now < first && OpenVpn.Running && m.StateTime <= sent) Thread.Sleep(200);
                    if (OpenVpn.Running && m.StateTime <= sent)
                    {
                        Log.Write("openvpn hangs in its restart (closing the TAP adapter) - starting it again with the new config");
                        string[] cred = OpenVpn.Credentials(Cfg);
                        OpenVpn.Start(OpenVpn.CurrentConfig, cred[0], cred[1]);
                        problem = WaitOpenVpn(30);
                        if (problem.Length == 0) problem = OpenVpnTraffic("connected again");
                    }
                    else
                    {
                        m = OpenVpn.Session;
                        DateTime end = sent.AddSeconds(30);
                        while (DateTime.Now < end && OpenVpn.Running && m.ConnectedAt <= sent) Thread.Sleep(300);
                        if (!OpenVpn.Running) problem = "openvpn ended: " + OpenVpn.LogTail(2);
                        else if (m.ConnectedAt <= sent) problem = "not connected again within 30 s (state " + m.State + ")";
                        else problem = OpenVpnTraffic("connected again");
                    }
                }
                if (problem.Length > 0)
                {
                    Log.Write("openvpn bypass change in place failed: " + problem + " - connecting anew");
                    try { File.Copy(OpenVpn.LogFile, Path.Combine(OpenVpn.Dir, "openvpn-failed-restart.log"), true); } catch { }
                    ConnectOpenVpn(Cfg.Last);                       // writes a new config with the current options
                    Result = "Applied by connecting anew. " + Result;
                    return;
                }
                Log.Write("openvpn bypass now: " + want + " (tunnel restarted, same server)");
            }
            Result = "Applied while connected (the tunnel was restarted in " + Math.Round(sw.Elapsed.TotalSeconds) + " s)." + (BypassText(Cfg).Length > 0 ? BypassText(Cfg) : " Everything goes through the tunnel.");
        }

        // the OpenVPN tunnel passes no traffic: end openvpn (that removes its routes), then connect once more
        public void RecoverOpenVpn(string why)
        {
            Progress("Reconnecting OpenVPN ...");
            OpenVpn.Stop();
            Thread.Sleep(2000);
            Log.Write("openvpn recovery (" + why + "): openvpn ended; traffic " + (Nord.ProbeTwice() ? "passes" : "does NOT pass") + " without it");
            ConnectOpenVpn(Cfg.Last);
            Result = why + " " + Result;
        }
#if TESTHOOKS
        // For testing only ("--do ovpn-authtest"): the whole start with credentials that must be refused. Changes no route.
        public void OpenVpnAuthTest()
        {
            string keep = Cfg.OvpnCred;
            Cfg.OvpnCred = OpenVpn.Protect("southtray-test-user\nwrong-password");
            try { ConnectOpenVpn(new Target()); Result = "UNEXPECTED: connected"; }
            catch (Exception ex) { Result = ex.Message; }
            finally { Cfg.OvpnCred = keep; }
            Log.Write("openvpn auth test: " + Result);
        }
#endif

        // ---- NordVPN's extras (see NordExtras in Shared.cs): the task "SouthTray extras" keeps the unticked ones off and
        // gives the ticked ones back. Changing NordVPN's settings restarts its service, which disconnects its VPN and
        // switches Meshnet off: the task does that only while NordVPN's tunnel is down. disconnectFirst: disconnect here
        // first and connect again afterwards; without it, a connected VPN stays and only the services are dealt with.
        // Meshnet is brought back.
        public void ApplyExtras(bool disconnectFirst)
        {
            if (!ExtrasTask.TakesWishes || ResetSetup.HelperLevel() < AppInfo.HelperLevel) throw new Exception("SouthTray's task for NordVPN's extras is not set up, or its helper is older than this SouthTray: tick or untick an extra to set it up.");
            Extra off = Cfg.KeepOff;
            string unreadable;
            List<string> on = NordExtras.SwitchesOn(off, out unreadable);
            if (unreadable.Length > 0 && (off & (Extra.ThreatProtection | Extra.DarkWebMonitor)) != 0) Log.Write("NordVPN's settings cannot be read: " + unreadable);
            on.AddRange(NordExtras.SwitchedOffBySouthTray(Extra.All & ~off));       // switched on again: needs the service restart too
            string protocol = NordExtras.ProtocolPending(Cfg.NordProtocol) ? Cfg.NordProtocol : null;
            if (protocol != null) on.Add("protocol");             // also needs the service restart
            Target back = Cfg.Last;
            bool reconnect = false;
            if (on.Count > 0 && Nord.GetState().Vpn)
            {
                if (disconnectFirst) { Disconnect(); reconnect = true; }
                else on.Clear();                                    // the task leaves the settings alone while the tunnel is up
            }
            if (on.Count > 0) { Cfg.ExtrasTried = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture); Cfg.Save(); }
            Progress(on.Count > 0 ? "Changing NordVPN's settings (its service restarts, about a minute) ..." : "NordVPN's extras ...");
            DateTime asked = DateTime.Now;
            string id = RequestId.New();
            if (!ExtrasTask.Run(NordExtras.Wishes(off, protocol, id)))
            {
                string problem = "The task \"" + ResetPaths.ExtrasTaskPath + "\" could not be started.";
                if (reconnect) { try { Connect(back); problem += " " + Result; } catch (Exception rex) { problem += " The VPN could NOT be connected again: " + rex.Message; } }
                throw new Exception(problem);
            }
            string line = "";
            bool finished = WaitFor(delegate { string l; bool r = Nord.ExtrasFinished(asked, id, out l); line = l; return r; }, 150);
            if (on.Count > 0)
            {
                WaitForNetwork(60);
                if (Nord.MeshSetting() == true && !Nord.GetState().Mesh) { try { Meshnet(null); } catch (Exception ex) { Log.Write("Meshnet not restored after the extras: " + ex.Message); } }
            }
            // "extras finished (id <id>, ok|deferred|partial|failed): <what was done>"
            Match outcome = Regex.Match(line, "^extras finished \\(id [0-9a-f]{8}, (\\w+)\\): (.*)$");
            string how = outcome.Success ? outcome.Groups[1].Value : "", what = outcome.Success ? outcome.Groups[2].Value.Trim() : "";
            string done = !finished ? "The extras task did not report back within 150 s (see " + ExtrasTask.Log + ")." :
                          how == "failed" ? "NordVPN's extras were NOT changed: " + what + "." :
                          how == "partial" ? "NordVPN's extras, partly done: " + what + "." : "NordVPN's extras: " + what + ".";
            Log.Write(done);
            if (reconnect) { try { Connect(back); done += " " + Result; } catch (Exception rex) { done += " The VPN could NOT be connected again: " + rex.Message; } }
            Result = done;
            if (how == "failed" || !finished) throw new Exception(done);
        }

        // Installs the newest NordVPN (SouthTray-admin.exe --update-nordvpn: from NordVPN's feed, hash and signature
        // checked). NordVPN's own VPN is disconnected first and connected again afterwards; the installer may switch
        // the extras back on, so they are switched off again.
        public void UpdateNordVpn()
        {
            bool wasVpn = Nord.GetState().Vpn;
            Target back = Cfg.Last;
            if (wasVpn) { Progress("Disconnecting before the update ..."); Disconnect(); }
            string before = NordFeed.Installed;
            Progress("Updating NordVPN (download and installation, a few minutes) ...");
            string problem = ResetSetup.Request("--update-nordvpn", 25 * 60000);
            string after = NordFeed.Installed;
            Log.Write("NordVPN update: " + before + " -> " + after + (problem.Length > 0 ? " (" + problem + ")" : ""));
            WaitForNetwork(120);
            if (Cfg.KeepOff != Extra.None && ExtrasTask.TakesWishes && ResetSetup.HelperLevel() >= AppInfo.HelperLevel) { try { ApplyExtras(false); } catch (Exception ex) { Log.Write("extras after the update: " + ex.Message); } }
            if (Nord.MeshSetting() == true && !Nord.GetState().Mesh) { try { Meshnet(null); } catch (Exception ex) { Log.Write("Meshnet not restored after the update: " + ex.Message); } }
            string done = after != before ? "NordVPN was updated from " + before + " to " + after + "." : "NordVPN was NOT updated" + (problem.Length > 0 ? ": " + problem : "") + ".";
            if (wasVpn) { Connect(back); done += " " + Result; }
            Result = done;
            if (after == before) throw new Exception(done);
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
            bool reconnect = on != null && Nord.GetState().Vpn;
            Target back = Cfg.Last;
            bool win; DateTime st;
            // what would stop the switch is checked before anything is disconnected
            if (on != null && Nord.AppRunning(out win, out st) && win) throw new Exception("The NordVPN window is open. Close it first, or use its own Meshnet switch.");
            if (reconnect) Disconnect();
            try { MeshnetSwitch(on, setting.Value, want, sw, reconnect, back); }
            catch (Exception ex)
            {   // the VPN was on before: bring it back, and say whether that worked
                if (!reconnect || Nord.GetState().Vpn) throw;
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
                before = Nord.AppStates(st.AddSeconds(-2));                         // once more, right before the app is ended
                if (before.Count == 0 || !Nord.IsSettled(before[before.Count - 1].State)) throw new Exception("NordVPN is busy (" + (before.Count == 0 ? "no state" : before[before.Count - 1].State) + "). Try again in a moment.");
                if (!Nord.AppRunning(out win, out st) || win) throw new Exception("The NordVPN window was opened. Close it first, or use its own Meshnet switch.");
                Nord.EndApp(); Thread.Sleep(800); running = Nord.AppRunning(out win, out st);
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
                string stamp = when.ToString("yyyy-MM-dd HH:mm");
                lock (peersGate)        // the window, an action and the tray's app check may all get here
                {
                    if (string.CompareOrdinal(stamp, Cfg.PeersTime) <= 0) return false;
                    foreach (Peer p in peers) foreach (Peer old in Cfg.Peers) if (p.Ip.Length > 0 && old.Ip == p.Ip) p.Name = old.Name;
                    Cfg.Peers = peers; Cfg.PeersTime = stamp;
                }
                Cfg.Save();
                return true;
            }
            catch (Exception ex) { Log.Write("Meshnet device list not readable: " + ex.Message); return false; }
        }
    }

    static class Autostart
    {
        const string Key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run", Name = "SouthTray";
        public static bool Enabled
        {
            // only an entry for this very exe counts: a portable copy may have been moved, or another copy may have made it
            get
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(Key))
                {
                    string v = k == null ? null : k.GetValue(Name) as string;
                    return v != null && string.Equals(v.Trim().Trim('"'), Application.ExecutablePath, StringComparison.OrdinalIgnoreCase);
                }
            }
            set
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(Key))
                {
                    if (value) k.SetValue(Name, "\"" + Application.ExecutablePath + "\"");
                    else k.DeleteValue(Name, false);
                }
            }
        }
    }

    // ------------------------------------------------------------------ tray icon
    sealed class Tray : ApplicationContext
    {
        public readonly Ops Ops = new Ops();
        public Settings Cfg;
        public NetState State = new NetState();
        public Insights Where;
        public bool Busy;
        public string BusyText = "", Message = "";
        public string ResetMessage = "";       // the Message of an action with a reset: shown with the VPN state of the moment
        public bool? MeshSetting;
        public Dictionary<string, string> PeerStates = new Dictionary<string, string>();

        readonly NotifyIcon icon = new NotifyIcon();
        readonly Control ui = new Control();
        readonly System.Windows.Forms.Timer poll = new System.Windows.Forms.Timer();
        readonly System.Windows.Forms.Timer click = new System.Windows.Forms.Timer();
        readonly System.Windows.Forms.Timer startup = new System.Windows.Forms.Timer();
        readonly Dictionary<string, Icon> icons = new Dictionary<string, Icon>();
        PanelForm panel;
        DateTime whereTime = DateTime.MinValue, panelHidden = DateTime.MinValue, lastProbe = DateTime.MinValue, lastRecovery = DateTime.MinValue;
        bool lookupRunning, probing, checking, polling;
        int fails;
        string leftRunningWhy = "";
        public int Pipes;                      // pipe connections of the NordVPN service, counted when the window opens
        int ticks;
        public bool Unhealthy;                 // the tunnel is up, but traffic does not pass
        public bool ResetReady;                // the scheduled task that restarts the NordVPN service exists
        public bool ResetChecked;              // ... and that has been checked once
        public string ResetOutdated = "";      // why the task should be set up again ("" when it is current), see ResetSetup.Check
        public string ResetProblem = "";       // a task of that name that is not SouthTray's, or one that cannot be read
        bool ovpnWasRunning;
        DateTime ovpnDownSince = DateTime.MinValue;

        [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr handle);

        public Tray()
        {
            Cfg = Settings.Load(); Ops.Cfg = Cfg;
            IntPtr h = ui.Handle;                                   // creates the window that carries calls back to this thread
            Ops.Progress = delegate(string text) { Post(delegate { BusyText = text; RefreshVisuals(); }); };
            icon.MouseClick += OnClick;
            icon.MouseDoubleClick += delegate(object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left) { click.Stop(); Toggle(); } };
            click.Tick += delegate { click.Stop(); ShowPanel(); };
            poll.Interval = 5000; poll.Tick += delegate { Tick(); }; poll.Start();
            NetworkChange.NetworkAddressChanged += delegate { Post(delegate { if (!Busy) UpdateState(false); }); };
            MeshSetting = Nord.MeshSetting();
            UpdateState(true);
            icon.Visible = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool ready; string outdated, problem;
                ResetSetup.Check(out ready, out outdated, out problem);
                Post(delegate { ResetReady = ready; ResetOutdated = outdated; ResetProblem = problem; ResetChecked = true; RefreshVisuals(); });
                Log.Write("started " + AppInfo.Version + " (close the NordVPN app automatically: " + (Cfg.CloseNordApp ? "yes" : "no") + "; reset task: " +
                          (ready ? "ready" + (outdated.Length > 0 ? ", but " + outdated : "") : problem.Length > 0 ? problem : "MISSING - \"Set up reset\" in the window") +
                          "; helper: " + ResetSetup.HelperText() + "; extras task: " + (ExtrasTask.TakesWishes ? "ready" : ExtrasTask.Exists ? "not usable (not SouthTray's, or older)" : "not set up") +
                          "; extras kept off: " + (Cfg.KeepOff == Extra.None ? "none (SouthTray leaves NordVPN's extras alone)" : NordExtras.Names(Cfg.KeepOff)) + (Paths.Portable ? "; portable, settings in " + Paths.Home : "") + ")");
            });
            // At sign-in: bring back what was there before the restart.
            //  - Meshnet only comes up when the NordVPN app has run once: do that here if the app is not started by Windows.
            //  - the VPN, if it was connected by choice (want_vpn), with the client and location used last
            startup.Interval = 12000;
            startup.Tick += delegate
            {
                startup.Stop();
                if (Busy) return;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try { OpenVpn.Attach(Cfg); } catch { }
                    Post(Restore);
                });
            };
            startup.Start();
            // NordVPN's extras and updates: a minute after the start, then every 10 minutes (updates: once a day)
            maint.Interval = 60000;
            maint.Tick += delegate { maint.Interval = 10 * 60000; Maintain(); };
            maint.Start();
        }

        // ---- NordVPN's extras and updates
        public List<string> ExtrasOn = new List<string>();     // switches on in NordVPN's settings, of the extras that are to stay off
        public bool ExtrasTaskReady;                            // the task exists and takes SouthTray's wishes
        public bool HelperNeeded;                               // something to keep off or give back, but no task or an older helper
        public string ExtrasProblem = "";                       // NordVPN's settings cannot be read (unknown layout ...)
        public string UpdateVersion = "";                       // a newer NordVPN, if there is one (only looked for while its updater is off)
        public string UpdateProblem = "";                       // the update check failed three times in a row
        readonly System.Windows.Forms.Timer maint = new System.Windows.Forms.Timer();
        DateTime nextUpdateCheck = DateTime.MinValue;           // once a day; after a failed check sooner: 30 min, 1 h, 2 h ... up to a day
        int updateFails;
        bool maintaining;

        // SouthTray changes NordVPN's settings by itself at most once a day: if NordVPN switches them on again, it does
        // not restart NordVPN's service over and over
        public bool ExtrasSettingsAllowed()
        {
            DateTime t;
            return !DateTime.TryParseExact(Cfg.ExtrasTried, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out t) || (DateTime.Now - t).TotalHours >= 24;
        }

        public void Maintain() { Maintain(false, false); }
        // a tick box in the window changed: act on it now
        public void ExtrasChanged() { Maintain(true, true); }
        void Maintain(bool skipUpdate, bool now)
        {
            if (maintaining) return;
            maintaining = true;
            Extra off = Cfg.KeepOff;
            string protocol = Cfg.NordProtocol;
            bool checkUpdate = !skipUpdate && (off & Extra.Updater) != 0 && DateTime.Now >= nextUpdateCheck;
            ThreadPool.QueueUserWorkItem(delegate
            {
                List<string> on = new List<string>(); bool services = false, giveBack = false, task = false; string update = null, updateProblem = "", installed = "", settingsProblem = "";
                try
                {
                    string state;
                    // a service of an extra that is to stay off still runs or may start; or one that may run again is still
                    // disabled by SouthTray
                    services = ((off & Extra.ThreatProtection) != 0 && NordExtras.ServiceOn(NordExtras.TpService, out state)) ||
                               ((off & Extra.Updater) != 0 && NordExtras.ServiceOn(NordExtras.Updater, out state));
                    Dictionary<string, int> mine = NordExtras.State();
                    giveBack = ((off & Extra.ThreatProtection) == 0 && mine.ContainsKey(NordExtras.TpService)) || ((off & Extra.Updater) == 0 && mine.ContainsKey(NordExtras.Updater)) ||
                               ((off & Extra.Analytics) == 0 && mine.ContainsKey(NordExtras.ConsentKey));
                    // analytics: a registry value, no restart needed - so it counts like a service
                    if ((off & Extra.Analytics) != 0 && NordExtras.Consent != NordExtras.EssentialOnly) services = true;
                    on = NordExtras.SwitchesOn(off, out settingsProblem);
                    if ((off & (Extra.ThreatProtection | Extra.DarkWebMonitor)) == 0) settingsProblem = "";
                    // switches SouthTray switched off, of extras that may run again now: they are switched on again
                    foreach (string k in NordExtras.SwitchedOffBySouthTray(Extra.All & ~off)) on.Add("on again: " + k);
                    if (NordExtras.ProtocolPending(protocol)) on.Add("protocol");
                    // only a helper of this version: it changes NordVPN's settings at known keys only, in one transaction
                    task = ExtrasTask.TakesWishes && ResetSetup.HelperLevel() >= AppInfo.HelperLevel;
                }
                catch (Exception ex) { Log.Write("check of NordVPN's extras failed: " + ex.Message); }
                if (checkUpdate)
                {
                    try { NordFeed.Release r = NordFeed.Newer(out installed); update = r == null ? "" : r.Version; }
                    catch (Exception ex) { updateProblem = ex.Message; }
                }
                Post(delegate
                {
                    maintaining = false;
                    ExtrasOn = on; ExtrasTaskReady = task; ExtrasProblem = settingsProblem;
                    HelperNeeded = !task && (Cfg.KeepOff != Extra.None || giveBack || on.Count > 0);
                    if ((Cfg.KeepOff & Extra.Updater) == 0) { UpdateVersion = ""; UpdateProblem = ""; }          // NordVPN's updater does it
                    if (checkUpdate)
                    {
                        if (updateProblem.Length > 0)
                        {
                            updateFails++;
                            nextUpdateCheck = DateTime.Now.AddMinutes(Math.Min(24 * 60, 30 * Math.Pow(2, Math.Min(updateFails - 1, 6))));
                            if (updateFails >= 3) UpdateProblem = updateProblem;
                            Log.Write("NordVPN update check failed (" + updateFails + " in a row, next try at " + nextUpdateCheck.ToString("HH:mm") + "): " + updateProblem);
                        }
                        else
                        {
                            updateFails = 0; UpdateProblem = ""; nextUpdateCheck = DateTime.Now.AddHours(24);
                            UpdateVersion = update;
                            if (update.Length > 0 && Cfg.UpdateNotified != update)
                            {
                                Cfg.UpdateNotified = update; Cfg.Save();
                                Log.Write("NordVPN " + update + " is available (installed: " + installed + ")");
                                icon.ShowBalloonTip(10000, "SouthTray", "NordVPN " + update + " is available (installed: " + installed + "). Click the shield, then \"Update NordVPN\".", ToolTipIcon.Info);
                            }
                        }
                    }
                    // the services at once; the settings only while NordVPN's VPN is off. By itself at most every 10 minutes,
                    // so that a step that keeps failing does not run over and over; at once after a change in the window.
                    // (task: only with a helper that understands these wishes, see ResetSetup.HelperKnows)
                    if (task && !Busy && (now || (DateTime.Now - lastExtrasRun).TotalMinutes >= 10))
                    {
                        bool settings = on.Count > 0 && !State.Vpn && (now || ExtrasSettingsAllowed());
                        if (services || giveBack || settings) RunExtras(false);
                    }
                    RefreshVisuals();
                });
            });
        }

        // the protocol drop-down saves the choice; while connected, ApplyChoices (from the window) connects anew with it.
        // OpenVPN: 0 UDP, 1 TCP. NordVPN app (NordExtras.Protocols): through the extras task, which changes NordVPN's settings.
        public void ProtocolChosen(int index)
        {
            if (Busy) return;
            if (Cfg.OpenVpnMode)
            {
                bool tcp = index == 1;
                if (tcp == Cfg.OvpnTcp) return;
                Cfg.OvpnTcp = tcp; Cfg.Save(); Log.Write("OpenVPN protocol: " + (tcp ? "TCP" : "UDP"));
                if (!OpenVpn.Running) { Message = "Saved: OpenVPN connects with " + (tcp ? "TCP" : "UDP") + " from now on."; RefreshVisuals(); }
                return;
            }
            string p = NordExtras.Protocols[Math.Max(0, Math.Min(index, NordExtras.Protocols.Length - 1))];
            if (p == Cfg.NordProtocol) return;
            Cfg.NordProtocol = p; Cfg.Save(); Log.Write("NordVPN protocol: " + NordExtras.ProtocolName(p));
            Message = "";
            RefreshVisuals();
            if (NordExtras.ProtocolPending(p) && !HelperCan(true))
                UpdateHelper("NordVPN's protocol (" + NordExtras.ProtocolName(p) + ") is changed in NordVPN's settings by SouthTray's helper and its task \"" + ResetPaths.ExtrasTaskName + "\", which " + (ExtrasTask.Exists ? "are older than this SouthTray." : "are not set up yet."));
            else ExtrasChanged();
        }

        // the analysis window (Analysis.cs): one at a time; it measures as long as it is open
        AnalysisForm analysis;
        public void ShowAnalysis()
        {
            if (analysis == null || analysis.IsDisposed) { analysis = new AnalysisForm(Paths.Home, Cfg, delegate { return Busy ? BusyText : ""; }); analysis.Show(); }
            else { if (analysis.WindowState == FormWindowState.Minimized) analysis.WindowState = FormWindowState.Normal; analysis.Activate(); }
        }

        // disconnectFirst: also when NordVPN's VPN is connected ("Apply now")
        DateTime lastExtrasRun = DateTime.MinValue;
        public void RunExtras(bool disconnectFirst)
        {
            if (Busy) return;
            lastExtrasRun = DateTime.Now;
            bool settings = ExtrasOn.Count > 0 && (disconnectFirst || !State.Vpn);
            Run("NordVPN's extras ...", delegate { Ops.ApplyExtras(disconnectFirst); }, settings);
        }

        public void UpdateNordVpnAsk()
        {
            bool owned = panel != null && panel.Visible;
            if (owned) panel.DialogOpen = true;
            DialogResult answer;
            try
            {
                answer = MessageBox.Show(owned ? (IWin32Window)panel : null, "NordVPN " + UpdateVersion + " is available (installed: " + NordFeed.Installed + ").\n\n" +
                    "SouthTray downloads it from NordVPN's update server, checks that it is NordVPN's signed installer and installs it. " +
                    (State.Vpn ? "The VPN is disconnected for the update and connected again afterwards. " : "") +
                    "Windows asks for administrator rights once. A few minutes.\n\nUpdate now?", "SouthTray", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            }
            finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
            if (answer != DialogResult.OK) return;
            Run("Updating NordVPN ...", delegate { Ops.UpdateNordVpn(); Post(delegate { UpdateVersion = ""; nextUpdateCheck = DateTime.MinValue; }); }, true);
        }

        void Restore()
        {
            // At sign-in (see the constructor), once openvpn has been looked for
            if (Busy) return;
            bool mesh = Cfg.CloseNordApp && MeshSetting == true && !State.Mesh && !Nord.AppRunning() && Nord.Installed;
            bool vpn = Cfg.WantVpn && !State.Any && !OpenVpn.Running;
            if (!mesh && !vpn) return;
            Target last = Cfg.Last;
            Action<string, Action> run = Run; if (vpn) run = RunConnecting;
            run(vpn ? "Restoring the VPN connection ..." : "Restoring Meshnet ...", delegate
            {
                if (!Ops.WaitForNetwork(180)) throw new Exception("No network after the start: the " + (vpn ? "VPN" : "Meshnet") + " was not restored. Connect by hand.");
                List<string> done = new List<string>();
                // NordVPN's own connect starts the app, which brings Meshnet back too; for OpenVPN, Meshnet goes first
                if (mesh && (!vpn || Cfg.OpenVpnMode)) { try { Ops.Meshnet(null); done.Add(Ops.Result); } catch (Exception ex) { done.Add("Meshnet not restored: " + ex.Message); } }
                if (vpn && !Nord.GetState().Vpn && !OpenVpn.Connected)
                {
                    Ops.ConnectAny(last);
                    done.Add("Restored after the start: " + Ops.Result);
                }
                Ops.Result = string.Join(" ", done.ToArray());
            });
        }

        void Post(MethodInvoker action) { try { if (ui.IsHandleCreated) ui.BeginInvoke(action); } catch { } }

        // the message of the last action; after a reset with the VPN state as it is now, not as it was then
        public string MessageNow() { return Message.Length > 0 && Message == ResetMessage ? Message + Ops.VpnNow(State) : Message; }

        // ---- icon: a shield in the colour of the state, with a dot when Meshnet is on
        Icon MakeIcon(Color fill, bool mesh) { return MakeIcon(fill, mesh, Math.Max(16, SystemInformation.SmallIconSize.Width)); }
        Icon MakeIcon(Color fill, bool mesh, int n)
        {
            using (Bitmap bmp = new Bitmap(n, n, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
            {
                using (Graphics g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias; g.Clear(Color.Transparent);
                    float s = n;
                    using (GraphicsPath p = new GraphicsPath())
                    {
                        p.AddLine(0.14f * s, 0.10f * s, 0.86f * s, 0.10f * s);
                        p.AddLine(0.86f * s, 0.10f * s, 0.86f * s, 0.50f * s);
                        p.AddBezier(0.86f * s, 0.50f * s, 0.84f * s, 0.74f * s, 0.66f * s, 0.88f * s, 0.50f * s, 0.96f * s);
                        p.AddBezier(0.50f * s, 0.96f * s, 0.34f * s, 0.88f * s, 0.16f * s, 0.74f * s, 0.14f * s, 0.50f * s);
                        p.CloseFigure();
                        using (SolidBrush b = new SolidBrush(fill)) g.FillPath(b, p);
                        using (Pen pen = new Pen(Color.FromArgb(150, 0, 0, 0), Math.Max(1f, s / 16f))) g.DrawPath(pen, p);
                    }
                    if (mesh)
                    {
                        float d = 0.44f * s, x = s - d - 0.02f * s, y = s - d - 0.02f * s;
                        using (SolidBrush w = new SolidBrush(Color.White)) g.FillEllipse(w, x - 1, y - 1, d + 2, d + 2);
                        using (SolidBrush b = new SolidBrush(Color.FromArgb(0, 120, 215))) g.FillEllipse(b, x, y, d, d);
                    }
                }
                IntPtr h = bmp.GetHicon();
                try { using (Icon tmp = Icon.FromHandle(h)) return (Icon)tmp.Clone(); }
                finally { DestroyIcon(h); }
            }
        }
        public static Color StateColor(bool busy, bool vpn, bool unhealthy)
        {
            if (busy) return Color.FromArgb(240, 165, 0);           // amber: working
            if (vpn && unhealthy) return Color.FromArgb(205, 45, 45);                   // red: tunnel up, but no traffic
            return vpn ? Color.FromArgb(34, 160, 70) : Color.FromArgb(140, 140, 140);   // green: connected, grey: not connected
        }

        public void RefreshVisuals()
        {
            bool bad = State.Any && Unhealthy, past = State.RoutedPast && !bad;
            string key = (Busy ? "b" : bad ? "x" : past ? "p" : State.Any ? "c" : "d") + (State.Mesh ? "m" : "");
            Icon ic;
            if (!icons.TryGetValue(key, out ic)) { ic = MakeIcon(StateColor(Busy || past, State.Any, Unhealthy), State.Mesh); icons[key] = ic; }
            icon.Icon = ic;
            string tip = Busy ? BusyText : bad ? "VPN: no traffic passes" + (State.Only ? " through the tunnel" : "") : past ? "VPN tunnel up, but traffic is routed past it" : "VPN " + (State.Only ? "connected (OpenVPN, listed networks only)" : State.Ovpn ? "connected (OpenVPN)" : State.Vpn ? "connected" : "not connected") + WhereText(" - ") + (State.Mesh ? " - Meshnet on" : "");
            icon.Text = tip.Length > 63 ? tip.Substring(0, 60) + "..." : tip;
            if (panel != null && panel.Visible) panel.RefreshView();
            UpdateNotices();
        }

        // ---- notifications (Notice). While the window is open it says the same itself: they wait until it is closed.
        //   progress   while connecting (yellow), then "Connected ..." for two seconds (green)
        //   alert      the connection broke or could not be set up (red): stays until the user clicks it. When the connection
        //              is back, a line says so; the notification stays
        Notice progress, alert;
        string connecting = "";                                 // the action that connects, while it runs
        string alertText = ""; bool alertOpen;                  // alertOpen: what it reports is not over yet
        bool PanelOpen { get { return panel != null && !panel.IsDisposed && panel.Visible && panel.Opacity > 0; } }
        void UpdateNotices()
        {
#if TESTHOOKS
            if (LookingOnly) return;
#endif
            if (alertOpen && !Busy && State.Any && !Unhealthy && !State.RoutedPast) { alertOpen = false; if (alertText.Length > 0) alertText += "\nConnected again at " + DateTime.Now.ToString("HH:mm") + "."; }
            if (PanelOpen)
            {
                if (progress != null) progress.Vanish();
                if (alert != null) alert.Vanish();
                return;
            }
            if (alertText.Length > 0)
            {
                if (alert == null) { alert = new Notice(); alert.Clicked = delegate { alertText = ""; alert.Vanish(); UpdateNotices(); }; }
                alert.Set(alertText, NoticeKind.Problem, 0, 0);
            }
            if (connecting.Length > 0 && Busy) ShowProgress(connecting, NoticeKind.Wait, 0);
            else if (progress != null && progress.Visible) { if (progress.Kind == NoticeKind.Wait) progress.Vanish(); else progress.Place(alert != null ? alert.Taken : 0); }
        }
        void ShowProgress(string text, NoticeKind kind, int ms)
        {
            if (progress == null) { progress = new Notice(); progress.Clicked = delegate { if (!PanelOpen) { panelHidden = DateTime.MinValue; ShowPanel(); } }; }
            progress.Set(text, kind, ms, alert != null ? alert.Taken : 0);
        }
        void Alert(string title, string text)
        {
            if (text.Length > 260) text = text.Substring(0, 257) + "...";
            alertText = DateTime.Now.ToString("HH:mm") + "  " + title + (text.Length > 0 ? "\n" + text : ""); alertOpen = true;
            Log.Write("notification: " + title + " " + text);
            UpdateNotices();
        }
        void Broken(string text) { Alert("VPN connection interrupted", text); }
        // the short text for "connected" from the result of the action
        public static string ConnectedText(string what, string result)
        {
            Match m = Regex.Match(result ?? "", "Connected to (.+?)(?: with OpenVPN)? after \\d");
            if (m.Success) return "Connected to " + m.Groups[1].Value;
            m = Regex.Match(result ?? "", "Connected, but in [^:]+");
            return m.Success ? m.Value : what.StartsWith("Changing", StringComparison.Ordinal) ? "VPN connected, routes changed" : "VPN connected";
        }
        // an action that connects has ended
        void ConnectingDone(string what, string error, bool seen)
        {
            connecting = "";
            if (error != null || !State.Any)
            {
                bool nothingMeant = error == null && !Cfg.WantVpn;                  // e.g. only saved, nothing to connect
                if (!nothingMeant && (!seen || alertText.Length > 0)) Alert("VPN not connected", error ?? Message);
            }
            else if (!PanelOpen) ShowProgress(ConnectedText(what, Message), NoticeKind.Done, Notice.DoneMs);
            UpdateNotices();
        }

        // The connection was up and is not any more, without an action of SouthTray: told at once while openvpn itself says
        // that it reconnects, otherwise when the next look still finds no connection.
        DateTime lostAt = DateTime.MinValue; bool lostOvpn; int pastLooks;
        void WatchForBreak(NetState before, NetState now)
        {
            if (now.Any) { lostAt = DateTime.MinValue; return; }
            if (!before.Any) return;
            if (now.OvpnState.Length > 0) Broken("OpenVPN lost its connection and sets it up again. Until then traffic goes out directly.");
            else { lostAt = DateTime.Now; lostOvpn = before.Ovpn; }
        }
        void ConfirmBreak()
        {
            if (lostAt != DateTime.MinValue && (DateTime.Now - lostAt).TotalSeconds > 3)
            {
                lostAt = DateTime.MinValue;
                if (!(lostOvpn && OpenVpn.EndedOnPurpose)) Broken("The VPN is not connected any more: traffic goes out directly.");      // "--do ovpn-disconnect" meant it
            }
            pastLooks = State.RoutedPast && !Unhealthy ? pastLooks + 1 : 0;
            if (pastLooks == 2) Broken("The tunnel is up, but Windows routes traffic past it.");
        }

        public string WhereText(string prefix)
        {
            Insights w = Where;
            if (w == null || w.Protected != State.Any) return "";
            string place = w.City.Length > 0 && w.Country.Length > 0 ? w.City + ", " + w.Country : w.Country + w.City;
            return prefix + place;
        }

#if TESTHOOKS
        static NetState TestState = null;                       // a made-up state, set by a test
#endif
        static NetState ReadState()
        {
#if TESTHOOKS
            if (TestState != null) return TestState;
#endif
            NetState st = Nord.GetState();
            OpenVpn.Status(out st.Ovpn, out st.OvpnState);
            st.Only = st.Ovpn && !st.Vpn && OpenVpn.AppliedOnly;
            if (st.Any) st.Route = st.Only ? Nord.Route(OpenVpn.TunnelTest[0]) : Nord.Route();
            return st;
        }
        bool actionEnded;                                       // the state after an action: what it did was meant
        void UpdateState(bool force) { UpdateState(ReadState(), force); }
        void UpdateState(NetState st, bool force)
        {
            bool changed = !st.Same(State); NetState before = State;
            State = st;
            if (!Busy && !actionEnded) WatchForBreak(before, st);
            if (changed || force) { RefreshVisuals(); Lookup(changed ? 2500 : 0); }
        }

        // asks NordVPN's own address service where this PC appears to be; at most once per change or minute
        public void Lookup(int delayMs)
        {
            if (!Cfg.Lookup || lookupRunning) return;
            lookupRunning = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                Insights i = null;
                try { if (delayMs > 0) Thread.Sleep(delayMs); i = Nord.GetInsights(); } catch { }
                Post(delegate { lookupRunning = false; if (i != null) { Where = i; whereTime = DateTime.Now; } RefreshVisuals(); });
            });
        }

        // Every 5 s. What may take a while - finding openvpn's management interface (up to 2.5 s when it does not answer),
        // reading the adapters - runs on a worker thread; the rest continues on the window thread with the result.
        DateTime leftoversSeen = DateTime.MinValue; int leftoversShown;      // openvpn processes left behind, looked for every minute
        void Tick()
        {
            if (Busy || polling) return;
            polling = true;
            ThreadPool.QueueUserWorkItem(delegate
            {
                NetState st = null; int leftovers = OpenVpn.LeftoverCount, swept = 0;
                try
                {
                    OpenVpn.Attach(Cfg);                            // an openvpn started earlier, or by "--do"
                    if ((DateTime.Now - leftoversSeen).TotalSeconds > 60) { leftoversSeen = DateTime.Now; swept = OpenVpn.SweepLeftovers(45); leftovers = OpenVpn.LeftoverCount; }
                    st = ReadState();
                }
                catch (Exception ex) { Log.Write("state not readable: " + ex.Message); }
                if (swept > 0) Post(delegate
                {
                    icon.ShowBalloonTip(8000, "SouthTray", "Ended " + swept + " openvpn process" + (swept == 1 ? "" : "es") + " left behind without SouthTray's control." + (OpenVpn.Running || State.Any ? "" : " The VPN is not connected: traffic goes out directly."), ToolTipIcon.Warning);
                });
                Post(delegate { polling = false; if (leftovers != leftoversShown) { leftoversShown = leftovers; RefreshVisuals(); } if (st != null && !Busy) Tick(st); });
            });
        }
        void Tick(NetState st)
        {
            bool ovpnRunning = OpenVpn.Running;
            UpdateState(st, false); ConfirmBreak();
            // openvpn ended by itself while it was wanted: connect again (at most every ten minutes, see Recover)
            if (ovpnWasRunning && !ovpnRunning && !OpenVpn.EndedOnPurpose && Cfg.WantVpn && Cfg.OpenVpnMode)
            {
                ovpnWasRunning = false;
                Log.Write("openvpn ended by itself: " + OpenVpn.LogTail(2));
                Recover("OpenVPN ended by itself.");
                return;
            }
            ovpnWasRunning = ovpnRunning;
            // openvpn runs but has not been connected for a minute: it may hang in a reconnect (closing the TAP adapter).
            // Traffic passes directly then, so the traffic check does not notice; restart it.
            if (ovpnRunning && !st.Ovpn && Cfg.WantVpn && Cfg.OpenVpnMode)
            {
                if (ovpnDownSince == DateTime.MinValue) ovpnDownSince = DateTime.Now;
                else if ((DateTime.Now - ovpnDownSince).TotalSeconds > 60)
                {
                    ovpnDownSince = DateTime.MinValue;
                    Log.Write("openvpn has not been connected for a minute (state " + st.OvpnState + ")");
                    Recover("OpenVPN has not been connected for a minute.");
                    return;
                }
            }
            else ovpnDownSince = DateTime.MinValue;
            Watch();
            if (!Cfg.CloseNordApp || checking || ++ticks % 3 != 0) return;      // looking for the app every 15 s is enough
            if (AnalysisForm.IsOpen) return;                                    // the app is being measured: left alone
            bool win; DateTime started;
            if (!Nord.AppRunning(out win, out started) || win) return;
            // No open window: the app only sits in the tray. It is ended - but only in a settled state, see the rule at the top.
            if ((DateTime.Now - started).TotalSeconds < 45) return;
            checking = true;
            ThreadPool.QueueUserWorkItem(delegate { CheckApp(started); });
        }

        // Ends the NordVPN app that runs without a window, if it is safe. Runs on a worker thread, and only while no action
        // controls the app (Nord.TakeAppControl): an action started meanwhile waits until this check is done.
        void CheckApp(DateTime started)
        {
            bool owned = false;
            try
            {
                owned = Nord.TakeAppControl(0);
                if (!owned) return;                                             // an action works on the app: not now
                bool win; DateTime st;
                if (!Nord.AppRunning(out win, out st) || win || st != started) return;     // gone, opened, or started anew meanwhile
                double age = (DateTime.Now - st).TotalSeconds;
                string why = "";
                bool? mesh = Nord.MeshSetting(); NetState now = Nord.GetState();
                List<Nord.AppEvent> ev = Nord.AppStates(st.AddSeconds(-2));
                Nord.AppEvent last = ev.Count > 0 ? ev[ev.Count - 1] : null;
                if (mesh != null && mesh.Value != now.Mesh && age < 120) why = "Meshnet is still being set up";
                else if (last != null && !Nord.IsSettled(last.State)) why = "it reports " + last.State;
                else if (last != null && (DateTime.Now - last.When).TotalSeconds < 10) why = "its state changed a moment ago";
                else if (last == null) why = "it reported no state that can be read";
                else if (!Nord.ProbeTwice()) why = "no traffic passes";
                if (why.Length == 0)
                {   // the probes take up to half a minute: look at the app once more, right before it is ended
                    List<Nord.AppEvent> again = Nord.AppStates(st.AddSeconds(-2));
                    Nord.AppEvent now2 = again.Count > 0 ? again[again.Count - 1] : null;
                    bool win2; DateTime st2;
                    if (!Nord.AppRunning(out win2, out st2) || win2 || st2 != st) why = "it was opened or started anew meanwhile";
                    else if (again.Count != ev.Count || (now2 != null && !Nord.IsSettled(now2.State))) why = "its state changed during the check";
                }
                if (why.Length > 0) { if (why != leftRunningWhy) { leftRunningWhy = why; Log.Write("NordVPN app left running: " + why); } return; }
                leftRunningWhy = "";
                Ops.RefreshPeers();
                Nord.EndApp();
                Log.Write("NordVPN app ended: it was running without a window for " + Math.Round(age) + " s");
                Thread.Sleep(4000);
                if (!Nord.ProbeTwice()) { Log.Write("no traffic after the NordVPN app was ended"); Post(delegate { Recover("Traffic stopped after the NordVPN app was closed."); }); }
            }
            catch (Exception ex) { Log.Write("check of the NordVPN app failed: " + ex.Message); }
            finally
            {
                if (owned) Nord.ReleaseAppControl();
                Post(delegate { checking = false; });
            }
        }

        // While the tunnel is up, nobody else looks after it once the NordVPN app is gone: check that traffic passes.
        // Every 30 s, every 10 s after a failed check.
        void Watch()
        {
            if (!State.Any) { fails = 0; if (Unhealthy) { Unhealthy = false; RefreshVisuals(); } return; }
            if (probing || (DateTime.Now - lastProbe).TotalSeconds < (fails > 0 ? 10 : 30)) return;
            probing = true; bool only = State.Only;
            ThreadPool.QueueUserWorkItem(delegate
            {
                // with only the listed networks in the tunnel the usual check would go out directly
                bool ok = only ? OpenVpn.TunnelPasses() : Nord.Probe();
                bool local = ok || Nord.LocalNetworkUp();
                bool app = Nord.AppRunning();
                Post(delegate
                {
                    probing = false; lastProbe = DateTime.Now;
                    if (ok)
                    {
                        if (fails > 0) Log.Write("traffic passes again");
                        fails = 0;
                        if (Unhealthy) { Unhealthy = false; RefreshVisuals(); }
                        return;
                    }
                    fails++;
                    if (fails == 1) Log.Write("no traffic through the VPN" + (local ? "" : " (the local network does not answer either)"));
                    if (fails >= 2 && !Unhealthy) { Unhealthy = true; RefreshVisuals(); Broken("The tunnel is up, but nothing gets through it" + (local ? "." : " - the local network does not answer either.")); }
                    // The tunnel is to blame when the local network answers. With the NordVPN app running, leave it to the app
                    // for two minutes; when even the local network is silent, wait five minutes: the cable may just be out.
                    int limit = local ? (app ? 12 : 3) : 30;
                    if (fails >= limit) Recover("The VPN connection stopped passing traffic.");
                });
            });
        }

        // Restarts the NordVPN service and sets the connection up again, once. At most every ten minutes by itself.
        DateTime refusedAfter = DateTime.MinValue;
        void Recover(string why)
        {
            if (Busy) return;
            if ((DateTime.Now - lastRecovery).TotalMinutes < 10)
            {   // said once for each recovery, not at every look
                if (refusedAfter != lastRecovery) { refusedAfter = lastRecovery; Broken(why + " SouthTray tried to repair it less than 10 minutes ago and does not try again now: connect in its window."); }
                return;
            }
            lastRecovery = DateTime.Now; fails = 0;
            Target last = Cfg.Last;
            if (State.Ovpn || OpenVpn.Running || (Cfg.OpenVpnMode && !State.Vpn))
            {   // OpenVPN: ending openvpn removes its routes; no service restart needed
                Broken(why + " SouthTray connects again.");
                RunConnecting("Reconnecting OpenVPN ...", delegate { Ops.RecoverOpenVpn(why); });
                return;
            }
            Broken(why + " SouthTray resets it and connects again.");
            RunConnecting("Reconnecting NordVPN ...", delegate
            {
                if (!Ops.RecoverNetwork(why)) return;
                string reset = Ops.Result;
                // the app that Connect starts also brings Meshnet back, if its setting is on
                try { Ops.Connect(last); Ops.Result = why + " The connection was reset and set up again (" + last.Label + ")."; Ops.ResetDone = false; }
                catch (Exception ex) { Ops.Result = reset + " Connecting again failed: " + ex.Message; }
            });
        }
        public void ManualReset()
        {
            if (OpenVpn.Running && !State.Vpn)
            {   // the OpenVPN client: ending openvpn removes its routes; NordVPN's service (and Meshnet) are left alone
                RunConnecting("Reconnecting OpenVPN ...", delegate { Ops.RecoverOpenVpn("Reset requested."); });
                return;
            }
            Run("Resetting the NordVPN connection ...", delegate
            {
                bool back = Ops.RecoverNetwork("Reset requested.");
                string reset = Ops.Result;
                if (back) { try { if (Nord.MeshSetting() == true) Ops.Meshnet(null); } catch (Exception ex) { Log.Write("Meshnet not restored: " + ex.Message); } }
                Ops.Result = reset;
            }, false);
        }

        // Sets up (or brings up to date) the task "Reset NordVPN connection"; asks for administrator rights once.
        // whether the installed helper and its task can do what is asked: the extras (Analytics included), and with
        // protocol also NordVPN's protocol
        // (since 1.8 every request needs a helper of this SouthTray's level: ids, results, NordVPN's settings at known keys)
        public bool HelperCan(bool protocol)
        {
            try { return ExtrasTask.TakesWishes && ResetSetup.HelperLevel() >= AppInfo.HelperLevel; }
            catch { return false; }
        }

        // An extras or protocol choice needs a newer helper than the installed one: ask for administrator rights now,
        // for that change, instead of a standing "update" button. Without the update the choice stays saved and is
        // applied once a helper can do it.
        public void UpdateHelper(string why)
        {
            if (Busy) return;
            bool owned = panel != null && panel.Visible;
            if (owned) panel.DialogOpen = true;
            DialogResult answer;
            // the reset task too, if it is SouthTray's: then it runs the same helper and takes request ids
            bool withReset = ResetSetup.CheckedOurs;
            try
            {
                answer = MessageBox.Show(owned ? (IWin32Window)panel : null, why + "\n\nWindows asks for administrator rights once. SouthTray then:\n" +
                    "  - puts its helper in " + ResetPaths.AdminExe + "\n" +
                    "  - sets up the scheduled task \"" + ResetPaths.ExtrasTaskPath + "\" for your account. SouthTray starts it (it has no trigger) to keep " +
                    "the unticked NordVPN extras off and to give back what it changed; it changes NordVPN's settings only while the VPN is off.\n" +
                    (withReset ? "  - brings the task \"" + ResetPaths.TaskPath + "\" up to date.\n" : "") + "\nSet it up now?",
                    "SouthTray", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            }
            finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
            if (answer != DialogResult.OK) { Message = "Saved, but not applied: the task for NordVPN's extras was not set up."; Log.Write("extras task set-up declined"); RefreshVisuals(); return; }
            Run("Setting up SouthTray's helper ...", delegate
            {
                string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
                string problem = ResetSetup.Request(withReset ? "--setup-reset " + sid + " --with-extras" : "--setup-extras " + sid);
                bool ready; string outdated, conflict;
                ResetSetup.Check(out ready, out outdated, out conflict);
                Post(delegate { ResetReady = ready; ResetOutdated = outdated; ResetProblem = conflict; });
                if (problem.Length > 0) throw new Exception("The task for NordVPN's extras was not set up: " + problem);
                Log.Write("helper set up: " + ResetPaths.AdminExe + ", task " + ResetPaths.ExtrasTaskPath + (withReset ? " and " + ResetPaths.TaskPath : ""));
                Ops.Result = "SouthTray's helper and its task for NordVPN's extras are set up.";
            });          // afterwards Run calls Maintain, which applies the waiting choices; the window's switch follows
        }

        public void SetupReset()
        {
            bool update = ResetReady && ResetOutdated.Length > 0;
            bool owned = panel != null && panel.Visible;
            if (owned) panel.DialogOpen = true;
            DialogResult answer;
            try
            {
                if (ResetProblem.Length > 0)
                {   // a task of that name that SouthTray did not set up, or one it cannot read: never replaced
                    MessageBox.Show(owned ? (IWin32Window)panel : null, ResetProblem + ".\n\nSouthTray leaves such a task alone. Remove or rename it in Task Scheduler (\"" + ResetPaths.TaskFolder + "\"), then press \"Set up reset\" again.",
                        "SouthTray", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                answer = MessageBox.Show(owned ? (IWin32Window)panel : null, (update
                    ? "The reset task should be set up again: " + ResetOutdated + ".\n\n"
                    : "SouthTray needs a scheduled task that restarts NordVPN's service when the VPN is stuck and nothing gets through. " +
                      "Without it, only a restart of the PC helps in that case.\n\n") +
                    "Windows asks for administrator rights once. SouthTray then:\n" +
                    "  - puts its small helper in " + ResetPaths.AdminExe + "\n" +
                    "  - sets up the scheduled task \"" + ResetPaths.TaskPath + "\" for your account (it needs administrator rights itself). " +
                    "It has no trigger: SouthTray starts it when nothing gets through the VPN, or when you press \"Reset connection\".\n" +
                    (Cfg.KeepOff != Extra.None
                        ? "With the same prompt it sets up the task \"" + ResetPaths.ExtrasTaskPath + "\", which keeps these NordVPN extras off: " + NordExtras.Names(Cfg.KeepOff) + " (unticked in the window).\n\n"
                        : "Nothing about NordVPN's extras changes.\n\n") + (update ? "Update it now?" : "Set it up now?"),
                    "SouthTray", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            }
            finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
            if (answer != DialogResult.OK) return;
            // SouthTray's extras task, if there is one, runs the same helper: kept in step; and set up now if an extra is kept off
            bool withExtras = ExtrasTask.Ours || Cfg.KeepOff != Extra.None;
            Run(update ? "Updating the reset task ..." : "Setting up the reset task ...", delegate
            {
                string problem = ResetSetup.Request("--setup-reset " + System.Security.Principal.WindowsIdentity.GetCurrent().User.Value + (withExtras ? " --with-extras" : ""));
                bool ready; string outdated, conflict;
                ResetSetup.Check(out ready, out outdated, out conflict);
                Post(delegate { ResetReady = ready; ResetOutdated = outdated; ResetProblem = conflict; });
                if (problem.Length > 0) throw new Exception("The reset task was not set up: " + problem);
                if (!ready) throw new Exception("The reset task was not set up (it cannot be found afterwards).");
                Log.Write("reset task set up: " + ResetPaths.TaskPath + " -> " + ResetPaths.AdminExe);
                Ops.Result = "The reset task is set up. \"Reset connection\" now restarts NordVPN's service.";
            });
        }

        // ---- running an operation in the background
        public void Run(string what, Action work) { Run(what, work, false); }
        // an action that sets up a VPN connection: shown in a notification while the window is not open
        void RunConnecting(string what, Action work) { if (Busy) return; connecting = what; Run(what, work, false); }
        public void Run(string what, Action work, bool alwaysNotify)
        {
            if (Busy) return;
            Busy = true; BusyText = what; Message = ""; RefreshVisuals();
            ThreadPool.QueueUserWorkItem(delegate
            {
                string error = null;
                bool owned = false;
                try
                {
                    Ops.Result = ""; Ops.ResetDone = false;
                    // one action at a time on the NordVPN app: wait for the tray's app check or a "--do" process to finish
                    owned = Nord.TakeAppControl(0);
                    if (!owned) { Ops.Progress("Waiting for another SouthTray action to finish ..."); owned = Nord.TakeAppControl(10 * 60000); }
                    if (!owned) throw new Exception("Another SouthTray action has been running for 10 minutes. Try again later.");
                    Ops.Progress(what);
                    work();
                }
                catch (Exception ex) { error = ex.Message; Log.Write(what + " FAILED: " + ex.Message); }
                finally { if (owned) Nord.ReleaseAppControl(); }
                bool? mesh = Nord.MeshSetting();
                NetState st = ReadState();
                Post(delegate
                {
                    Busy = false; BusyText = ""; Message = error ?? Ops.Result;
                    ResetMessage = Ops.ResetDone ? Message : "";
                    MeshSetting = mesh;
                    lastProbe = DateTime.MinValue;                      // check the traffic right away
                    if (panel != null && panel.Visible) panel.ReadEnvironment();
                    bool connects = connecting.Length > 0, seen = PanelOpen;
                    actionEnded = true; try { UpdateState(st, true); } finally { actionEnded = false; lostAt = DateTime.MinValue; }
                    if (connects) ConnectingDone(what, error, seen);
                    else if ((error != null || alwaysNotify) && Message.Length > 0 && (panel == null || !panel.Visible)) icon.ShowBalloonTip(8000, "SouthTray", MessageNow(), ToolTipIcon.Warning);
                    if (bypassPending) ApplyBypass();
                    else Maintain(true, false);                                // e.g. the VPN was disconnected: the extras can go now
                });
            });
        }
        public void Toggle()
        {
            if (State.Any || OpenVpn.Running) Run("Disconnecting ...", delegate { Ops.DisconnectAny(); });
            else ConnectTo(Cfg.Last);
        }
        // What the window shows was changed - client, protocol or location - while a VPN is connected: connect anew so that
        // the connection matches it. Nothing happens when it already does, or when no VPN is connected (the next
        // connection uses the choice). The NordVPN app's protocol needs NordVPN's settings changed, which its service
        // takes only while its tunnel is down: disconnect, change them (the extras task), connect.
        public void ApplyChoices(Target t)
        {
            if (Busy) return;
            bool ovpnUp = OpenVpn.Running, nordUp = State.Vpn;
            if (!ovpnUp && !nordUp) return;
            bool ovpnMode = Cfg.OpenVpnMode;
            bool wrongClient = ovpnMode ? !ovpnUp : ovpnUp;
            bool otherPlace = t.ToString() != Cfg.Last.ToString();
            bool? tcpNow = OpenVpn.ConfigTcp;
            bool ovpnProtocol = ovpnMode && ovpnUp && tcpNow.HasValue && tcpNow.Value != Cfg.OvpnTcp;
            bool nordProtocol = !ovpnMode && NordExtras.ProtocolPending(Cfg.NordProtocol);
            bool canSetProtocol = nordProtocol && HelperCan(true);
            if (!wrongClient && !otherPlace && !ovpnProtocol && !(nordProtocol && canSetProtocol)) return;
            Log.Write("switching the connection: " + (wrongClient ? "client " + Cfg.Client + " " : "") + (otherPlace ? "location " + t.Label + " " : "") +
                      (ovpnProtocol ? "OpenVPN " + (Cfg.OvpnTcp ? "TCP " : "UDP ") : "") + (nordProtocol ? "protocol " + NordExtras.ProtocolName(Cfg.NordProtocol) + (canSetProtocol ? "" : " (not yet: the helper is older than the protocol choice)") : ""));
            if (ovpnMode || !nordProtocol || !canSetProtocol) { ConnectTo(t); return; }
            RunConnecting("Switching to " + t.Label + " with " + NordExtras.ProtocolName(Cfg.NordProtocol) + " ...", delegate
            {
                if (OpenVpn.Running) Ops.StopOpenVpn();
                if (Nord.GetState().Vpn) { Ops.Progress("Disconnecting ..."); Ops.Disconnect(); }
                string extras;
                try { Ops.ApplyExtras(false); extras = Ops.Result; }          // the tunnel is down now: the task changes the protocol
                catch (Exception ex) { extras = "The protocol was NOT changed: " + ex.Message; Log.Write("protocol switch: " + ex.Message); }
                Ops.Connect(t);                             // connected again in any case
                Cfg.WantVpn = true; Cfg.Save();
                Ops.Result = Ops.Result + " " + extras;
            });
        }

        public void ConnectTo(Target t)
        {
            if (Busy) return;
            if (Cfg.OpenVpnMode)
            {   // what OpenVPN needs first: the program, and the service credentials
                if (OpenVpn.Credentials(Cfg)[0].Length == 0 && !EditCredentials()) return;
                if (!OpenVpn.Installed) { InstallOpenVpn(t); return; }
            }
            RunConnecting("Connecting to " + t.Label + (Cfg.OpenVpnMode ? " with OpenVPN" : "") + " ...", delegate { Ops.ConnectAny(t); });
        }

        // asks for the NordVPN service credentials; true when some were saved
        public bool EditCredentials()
        {
            using (CredentialsForm f = new CredentialsForm(OpenVpn.Credentials(Cfg)[0]))
            {
                bool owned = panel != null && panel.Visible;
                if (owned) panel.DialogOpen = true;
                DialogResult r;
                try { r = f.ShowDialog(owned ? (IWin32Window)panel : null); }
                finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
                if (r == DialogResult.Abort)
                {
                    Cfg.OvpnCred = ""; Cfg.Save();
                    Log.Write("OpenVPN service credentials forgotten");
                    Message = "The saved service credentials are deleted."; RefreshVisuals();
                    return false;
                }
                if (r != DialogResult.OK) return false;
                Cfg.OvpnCred = OpenVpn.Protect(f.User + "\n" + f.Password);
                Cfg.Save();
                Log.Write("OpenVPN service credentials saved (user " + (f.User.Length > 4 ? f.User.Substring(0, 4) + "..." : "...") + ")");
                return true;
            }
        }

        // installs OpenVPN (one administrator prompt), then connects to "then" if given
        public void InstallOpenVpn(Target then)
        {
            OpenVpnSetup.Readiness r = OpenVpn.Ready();
            if (r.Ready) { Message = "OpenVPN " + r.Version + " is installed and ready."; RefreshVisuals(); return; }
            if (r.Installed && r.NeedsSignIn) { Message = "OpenVPN is installed, and your account is in \"" + OpenVpnSetup.AdminGroup + "\": sign out of Windows and in again, then connect."; RefreshVisuals(); return; }
            bool owned = panel != null && panel.Visible;
            if (owned) panel.DialogOpen = true;
            DialogResult answer;
            try
            {
                answer = MessageBox.Show(owned ? (IWin32Window)panel : null, (r.Exe
                    ? "OpenVPN " + r.Version + " is installed, but SouthTray cannot use it yet - missing: " + r.Missing + ". SouthTray can repair it through winget now.\n\n"
                    : "OpenVPN is not installed. SouthTray can install the OpenVPN community client (openvpn.net; the version winget offers, 2.6 or newer) through winget now.\n\n") +
                    "Installed are the program, its services and the TAP-Windows6 driver - not its own DCO driver (NordVPN uses that driver and keeps its version) and not OpenVPN GUI." +
                    (ResetSetup.AdminMember() ? "" : " Your account is put into \"" + OpenVpnSetup.AdminGroup + "\" (that counts after signing out and in again).") +
                    "\n\nWindows asks for administrator rights once. " + (r.Exe ? "Repair now?" : "Install now?"), "SouthTray", MessageBoxButtons.OKCancel, MessageBoxIcon.Information);
            }
            finally { if (owned) { panel.DialogOpen = false; panel.Touch(); } }
            if (answer != DialogResult.OK) return;
            Run(r.Exe ? "Repairing OpenVPN (a minute or two) ..." : "Installing OpenVPN (a minute or two) ...", delegate
            {
                string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
                int code;
                string problem = ResetSetup.Request("--install-openvpn " + sid + " " + (ResetSetup.AdminMember() ? "1" : "0"), 16 * 60000, out code);
                OpenVpnSetup.Readiness after = OpenVpn.Ready();
                if (!after.Installed) throw new Exception("OpenVPN is not usable" + (after.Exe ? " - missing: " + after.Missing : "") + (problem.Length > 0 ? " (" + problem + ")" : "") + ". The log is " + ResetPaths.SetupLog + ".");
                Log.Write("OpenVPN installed: " + OpenVpn.Exe + " " + after.Version + (after.Ready ? "" : "; still needed: " + after.Missing));
                if (!after.Ready)
                {
                    Ops.Result = "OpenVPN " + after.Version + " is installed. " + (after.NeedsSignIn || code == 7 ? "Sign out of Windows and in again (your account was put into \"" + OpenVpnSetup.AdminGroup + "\"), then connect." : "Still missing: " + after.Missing + ".");
                    return;
                }
                Ops.Result = "OpenVPN " + after.Version + " is installed.";
                if (then != null && OpenVpn.Credentials(Cfg)[0].Length > 0) Ops.ConnectAny(then);
            });
        }
        // the bypass options changed: apply them now if openvpn runs (after the current action, if one runs)
        bool bypassPending;
        public void ApplyBypass()
        {
            if (!OpenVpn.Running) return;
            if (Busy) { bypassPending = true; return; }
            bypassPending = false;
            RunConnecting("Changing what goes through the tunnel ...", delegate { Ops.ApplyOpenVpnBypass(); });
        }

        public void EndLeftovers() { Run("Ending leftover openvpn processes ...", delegate { Ops.EndLeftovers(); }); }

        public void SetMeshnet(bool on) { Run(on ? "Switching Meshnet on ..." : "Switching Meshnet off ...", delegate { Ops.Meshnet(on); }); }

        // While Meshnet is on: asks Windows for the name of every device and pings it
        public void PingPeers()
        {
            List<Peer> peers = new List<Peer>(Cfg.Peers);
            NetState st = State;
            if (!st.Mesh) { PeerStates = new Dictionary<string, string>(); return; }
            ThreadPool.QueueUserWorkItem(delegate
            {
                Dictionary<string, string> r = new Dictionary<string, string>(), names = new Dictionary<string, string>();
                string self = "";
                try { self = Nord.DeviceName(st.MeshIp); } catch { }
                foreach (Peer p in peers)
                {
                    if (p.Ip.Length == 0) continue;
                    try { string n = Nord.DeviceName(p.Ip); if (n.Length > 0) names[p.Ip] = n; } catch { }
                    try { using (Ping ping = new Ping()) { PingReply reply = ping.Send(p.Ip, 900); r[p.Ip] = reply != null && reply.Status == IPStatus.Success ? "online  " + reply.RoundtripTime + " ms" : "no answer"; } }
                    catch { r[p.Ip] = "no answer"; }
                }
                Post(delegate
                {
                    bool changed = false;
                    foreach (Peer p in Cfg.Peers) { string n; if (names.TryGetValue(p.Ip, out n) && p.Name != n) { p.Name = n; changed = true; } }
                    if (self.Length > 0 && Cfg.Self != self) { Cfg.Self = self; changed = true; }
                    if (changed) Cfg.Save();
                    PeerStates = r;
                    if (panel != null && panel.Visible) panel.RefreshView();
                });
            });
        }

        // ---- clicks
        void OnClick(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Right) { click.Stop(); ShowPanel(); }
            else if (e.Button == MouseButtons.Left && (DateTime.Now - panelHidden).TotalMilliseconds < 500) click.Stop();      // pressing the icon closed the window (it lost the focus): that was the click
            else if (e.Button == MouseButtons.Left) { click.Stop(); click.Interval = SystemInformation.DoubleClickTime + 20; click.Start(); }   // wait: it may become a double click
        }
        public void PanelWasHidden() { panelHidden = DateTime.Now; UpdateNotices(); }
        // SouthTray was started a second time (a shortcut, the Start menu): show the window. Called from another thread.
        public void OpenWindow() { Post(delegate { if (panel != null && panel.Visible) panel.Activate(); else { panelHidden = DateTime.MinValue; ShowPanel(); } }); }
        // Opens the window at once with what is known; what takes time (the Meshnet setting, the device list from the app's
        // log, the service's pipes) is gathered on a worker thread and shown when it is there.
        void ShowPanel()
        {
            if (panel != null && panel.Visible && panel.DialogOpen) { panel.BringBack(); return; }       // a question of it waits behind other windows
            if (panel != null && panel.Visible) { panel.Hide(); return; }
            if ((DateTime.Now - panelHidden).TotalMilliseconds < 300) return;      // the click that closed it must not open it again
            if (panel == null || panel.IsDisposed) panel = new PanelForm(this);
            panel.ShowNearTray(); UpdateNotices();
            ThreadPool.QueueUserWorkItem(delegate
            {
                bool? mesh = Nord.MeshSetting();
                int pipes = Nord.ServicePipes();
                Ops.RefreshPeers();
                Post(delegate
                {
                    MeshSetting = mesh; Pipes = pipes;
                    if (panel != null && panel.Visible) panel.RefreshView();
                    PingPeers();
                });
            });
            if ((DateTime.Now - whereTime).TotalSeconds > 60) Lookup(0);
        }

#if TESTHOOKS
        // for "--render": the panel as a picture, without showing it
        // A test only looks: the timers that restore Meshnet or the VPN, keep extras off or recover the connection are
        // stopped (with a made-up state for a picture, they would act on this PC).
        void LookOnly() { startup.Stop(); maint.Stop(); poll.Stop(); LookingOnly = true; }
        bool LookingOnly;
        public void RenderPanel(string file)
        {
            LookOnly();
            MeshSetting = Nord.MeshSetting(); Ops.RefreshPeers();
            try { Where = Nord.GetInsights(); } catch { }
            panel = new PanelForm(this);
            panel.Opacity = 0; panel.ShowNearTray(); Application.DoEvents();
            panel.FillLocations(Ops.Countries()); PingPeers();
            for (DateTime end = DateTime.Now.AddSeconds(6); DateTime.Now < end; Thread.Sleep(50)) Application.DoEvents();   // let the device check finish
            panel.RefreshView(); Application.DoEvents();
            using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(file, System.Drawing.Imaging.ImageFormat.Png); }
            // the other client, a long message and an action: the window must keep its size (only in memory, nothing saved)
            string client = Cfg.Client, msg = Message, upd = UpdateVersion; List<BypassEntry> bypass = Cfg.Bypass;
            // the first entry ticked in the saved choice (a copy, never saved): unticked and grey with the NordVPN app, ticked with OpenVPN
            Cfg.Bypass = bypass.ConvertAll(delegate(BypassEntry e) { return e.Copy(); });
            if (Cfg.Bypass.Count > 0) Cfg.Bypass[0].On = true;
            File.AppendAllText(file + ".sizes.txt", "as is: " + panel.Size + Environment.NewLine);
            string[][] variants = {
                new string[] { client == "openvpn" ? "nordvpn" : "openvpn", "", "" },
                new string[] { "openvpn", "Could not connect: the OpenVPN client did not report a connection within 30 seconds, see openvpn.log next to settings.txt for what it said. A second sentence that makes this longer.", "" },
                new string[] { "nordvpn", "Saved.", "9.99.0" },
                new string[] { "openvpn", "Could not connect: the OpenVPN client did not report a connection within 30 seconds, see openvpn.log next to settings.txt.", "9.99.0" } };
            for (int v = 0; v < variants.Length; v++)
            {
                Cfg.Client = variants[v][0]; Message = variants[v][1]; UpdateVersion = variants[v][2];
                panel.RefreshView(); Application.DoEvents();
                File.AppendAllText(file + ".sizes.txt", "variant " + (v + 1) + " (" + Cfg.Client + (Message.Length > 0 ? ", message" : "") + (UpdateVersion.Length > 0 ? ", action" : "") + "): " + panel.Size + Environment.NewLine);
                string f = Path.Combine(Path.GetDirectoryName(file), Path.GetFileNameWithoutExtension(file) + "-" + (v + 1) + ".png");
                using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(f, System.Drawing.Imaging.ImageFormat.Png); }
            }
            // not connected: the badge shows what connects next, in grey
            NetState now = State; bool tcpWas = Cfg.OvpnTcp;
            State = new NetState(); Cfg.Client = "openvpn"; Cfg.OvpnTcp = true; Message = ""; UpdateVersion = "";
            panel.RefreshView(); Application.DoEvents();
            File.AppendAllText(file + ".sizes.txt", "not connected (openvpn, tcp): " + panel.Size + Environment.NewLine);
            using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(Path.Combine(Path.GetDirectoryName(file), Path.GetFileNameWithoutExtension(file) + "-off.png"), System.Drawing.Imaging.ImageFormat.Png); }
            // only the ticked networks through the tunnel: connected, and with openvpn processes left behind
            bool onlyWas = Cfg.OnlyListed, pollWas = polling; int leftWas = OpenVpn.LeftoverCount;
            polling = true;                                  // no status update in between
            Cfg.OnlyListed = true; if (Cfg.Bypass.Count > 0) Cfg.Bypass[Cfg.Bypass.Count - 1].OnlyOn = true;
            for (int v = 0; v < 2; v++)
            {
                State = new NetState(); if (v == 0) { State.Ovpn = State.Only = true; State.OvpnState = "CONNECTED"; State.Route = 1; }
                OpenVpn.LeftoverCount = v == 0 ? 0 : 22; Message = v == 0 ? Ops.OnlyNote(Cfg) : "";
                panel.RefreshView(); Application.DoEvents();
                File.AppendAllText(file + ".sizes.txt", "only listed " + (v + 1) + ": " + panel.Size + Environment.NewLine);
                using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(Path.Combine(Path.GetDirectoryName(file), Path.GetFileNameWithoutExtension(file) + "-only" + (v + 1) + ".png"), System.Drawing.Imaging.ImageFormat.Png); }
            }
            Cfg.OnlyListed = onlyWas; OpenVpn.LeftoverCount = leftWas; Message = ""; polling = pollWas;
            State = now; Cfg.OvpnTcp = tcpWas;
            // a laptop screen: 1366 x 768 with a 40 px taskbar - the window scrolls; then a high screen again
            panel.FitTest(new Rectangle(0, 0, 1366, 728)); Application.DoEvents();
            File.AppendAllText(file + ".sizes.txt", "screen 1366x728: " + panel.Size + " at " + panel.Location + Environment.NewLine);
            using (Bitmap bmp = new Bitmap(panel.Width, panel.Height)) { panel.DrawToBitmap(bmp, new Rectangle(0, 0, panel.Width, panel.Height)); bmp.Save(Path.Combine(Path.GetDirectoryName(file), Path.GetFileNameWithoutExtension(file) + "-small.png"), System.Drawing.Imaging.ImageFormat.Png); }
            panel.FitTest(new Rectangle(0, 0, 2560, 1400)); Application.DoEvents();
            File.AppendAllText(file + ".sizes.txt", "screen 2560x1400: " + panel.Size + " at " + panel.Location + Environment.NewLine);
            Cfg.Client = client; Message = msg; UpdateVersion = upd; Cfg.Bypass = bypass;
            for (int i = 0; i < 2; i++)
            {
                bool mesh = i == 1;
                foreach (string k in new string[] { "connected", "off", "busy", "no-traffic" })
                    using (Icon ic = MakeIcon(StateColor(k == "busy", k == "connected" || k == "no-traffic", k == "no-traffic"), mesh, 64))
                    using (Bitmap b = ic.ToBitmap()) b.Save(Path.Combine(Path.GetDirectoryName(file), "icon-" + k + (mesh ? "-meshnet" : "") + ".png"), System.Drawing.Imaging.ImageFormat.Png);
            }
            panel.Close(); icon.Visible = false;
        }

        // for "--idle-test": opens the window, ignores other windows taking the focus, and logs when it closes by itself
        public void IdleTest()
        {
            LookOnly();
            PanelForm.IgnoreDeactivate = true;
            panel = new PanelForm(this);
            panel.ShowNearTray();
            Stopwatch sw = Stopwatch.StartNew();
            Rectangle where = panel.Bounds;
            while (panel.Visible && sw.Elapsed.TotalSeconds < 30) { Application.DoEvents(); Thread.Sleep(20); }
            Log.Write("idle test: window " + (panel.Visible ? "still open after 30 s" : "closed after " + sw.Elapsed.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture) + " s") +
                      "; window at " + where + ", mouse now at " + Cursor.Position);
            panel.Close(); icon.Visible = false;
        }
#endif

        // "Exit": a connection with OpenVPN needs SouthTray (openvpn asks it for the credentials at every new connection)
        public void Quit()
        {
            if (OpenVpn.Running && !Busy)
            {
                if (panel != null) panel.DialogOpen = true;
                DialogResult a;
                try
                {
                    a = MessageBox.Show(panel != null && panel.Visible ? panel : null, "OpenVPN is still running. Disconnect it before SouthTray exits?\n\nYes: disconnect, then exit.\nNo: exit; openvpn keeps running, and SouthTray takes it over when it starts again. If the connection breaks meanwhile, it is not set up again.",
                                        "SouthTray", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
                }
                finally { if (panel != null) panel.DialogOpen = false; }
                if (a == DialogResult.Cancel) return;
                if (a == DialogResult.Yes) actionEnded = true;             // meant: no notification about it
                if (a == DialogResult.Yes && !OpenVpn.Stop()) { actionEnded = false; Message = "openvpn could not be ended, so SouthTray stays."; RefreshVisuals(); return; }
            }
            if (progress != null) progress.Vanish();
            if (alert != null) alert.Vanish();
            icon.Visible = false; Log.Write("exit"); ExitThread();
        }
        protected override void Dispose(bool disposing) { if (disposing) { icon.Visible = false; icon.Dispose(); } base.Dispose(disposing); }
    }

    // ------------------------------------------------------------------ notifications at the bottom right
    // They look like those of CopyFixPaste (its FlashNotificationWindow): a rounded box in a muted, slightly see-through
    // colour with a short semibold text, 20 px from the corner of the work area. They never take the focus. Yellow while
    // connecting, green for two seconds once connected, red for a connection that broke - that one stays until clicked.
    enum NoticeKind { Wait, Done, Problem }
    sealed class Notice : Form
    {
        public const int DoneMs = 2000;                        // how long CopyFixPaste shows a success
        const float Edge = 20, MinW = 200, MaxW = 380, PadX = 12, PadY = 10, Radius = 8, TextPx = 12, Gap = 8, CrossBox = 18;
        string text = ""; NoticeKind kind; Rectangle area; bool placed;
        readonly System.Windows.Forms.Timer close = new System.Windows.Forms.Timer();
        public Action Clicked;

        public Notice()
        {
            FormBorderStyle = FormBorderStyle.None; ShowInTaskbar = false; StartPosition = FormStartPosition.Manual; AutoScaleMode = AutoScaleMode.None;
            Text = "SouthTray"; Cursor = Cursors.Hand;
            close.Tick += delegate { close.Stop(); Vanish(); };
            MouseClick += delegate { if (Clicked != null) Clicked(); };
        }
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override CreateParams CreateParams
        {
            get { CreateParams p = base.CreateParams; p.ExStyle |= 0x80000 | 0x8000000 | 0x80 | 0x8; return p; }      // layered, never active, no Alt+Tab, topmost
        }
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x21) { m.Result = (IntPtr)3; return; }             // WM_MOUSEACTIVATE: a click does not activate it
            base.WndProc(ref m);
        }
        protected override void Dispose(bool disposing) { if (disposing) close.Dispose(); base.Dispose(disposing); }

        public NoticeKind Kind { get { return kind; } }
        public string ShownText { get { return Visible ? text : ""; } }
        // shows the text (or changes it); ms: closes by itself after that time, 0: stays
        public void Set(string newText, NoticeKind newKind, int ms, int above)
        {
            if (Visible && newText == text && newKind == kind && ms == 0) { Place(above); return; }
            text = newText; kind = newKind;
            if (!placed) { placed = true; area = AreaInUse(); }
            close.Stop();
            Draw(above);
            if (!Visible) Show();
            if (ms > 0) { close.Interval = ms; close.Start(); }
        }
        public void Vanish() { close.Stop(); placed = false; if (Visible) Hide(); }
        public void Place(int above) { if (!IsHandleCreated) return; Point p = Where(above); if (p != Location) Location = p; }
        // free space to keep at the bottom for a notification below this one
        public int Taken { get { return Visible ? Height + (int)Math.Round(Gap * Scale_) : 0; } }

        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
        // the screen the user works on: that of the window in front
        static Rectangle AreaInUse()
        {
            IntPtr w = GetForegroundWindow();
            return (w != IntPtr.Zero ? Screen.FromHandle(w) : Screen.PrimaryScreen).WorkingArea;
        }
        static float scale;
        static float Scale_ { get { if (scale == 0) using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) scale = g.DpiX / 96f; return scale; } }
        Point Where(int above) { int e = (int)Math.Round(Edge * Scale_); return new Point(area.Right - Width - e, Math.Max(area.Top, area.Bottom - Height - e - above)); }

        // CopyFixPaste's colours (success, on the clipboard only, error)
        public static void Palette(NoticeKind k, out Color back, out Color fore)
        {
            back = k == NoticeKind.Done ? Color.FromArgb(0xEE, 0x2E, 0x6B, 0x3A) : k == NoticeKind.Wait ? Color.FromArgb(0xF2, 0xDD, 0xC2, 0x6E) : Color.FromArgb(0xEE, 0xB0, 0x4A, 0x45);
            fore = k == NoticeKind.Wait ? Color.FromArgb(0x3D, 0x32, 0x12) : Color.White;
        }
        public static Bitmap Picture(string text, NoticeKind kind, float f)
        {
            Color back, fore; Palette(kind, out back, out fore);
            float cross = kind == NoticeKind.Problem ? CrossBox * f : 0;     // room for the "x" of the one that has to be closed
            using (Font font = new Font("Segoe UI Semibold", TextPx * f, FontStyle.Regular, GraphicsUnit.Pixel))
            using (StringFormat sf = new StringFormat(StringFormat.GenericTypographic))
            {
                SizeF t;
                using (Bitmap one = new Bitmap(1, 1)) using (Graphics g = Graphics.FromImage(one)) { g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit; t = g.MeasureString(text, font, new SizeF((MaxW - 2 * PadX) * f - cross, 4000), sf); }
                int w = (int)Math.Ceiling(Math.Max(MinW * f, t.Width + 2 * PadX * f + cross + 1)), h = (int)Math.Ceiling(t.Height + 2 * PadY * f);
                Bitmap b = new Bitmap(w, h, System.Drawing.Imaging.PixelFormat.Format32bppPArgb);
                using (Graphics g = Graphics.FromImage(b))
                using (GraphicsPath p = new GraphicsPath())
                using (SolidBrush bb = new SolidBrush(back)) using (SolidBrush fb = new SolidBrush(fore))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias; g.PixelOffsetMode = PixelOffsetMode.HighQuality; g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                    float d = 2 * Radius * f;
                    p.AddArc(0, 0, d, d, 180, 90); p.AddArc(w - d, 0, d, d, 270, 90); p.AddArc(w - d, h - d, d, d, 0, 90); p.AddArc(0, h - d, d, d, 90, 90); p.CloseFigure();
                    g.FillPath(bb, p);
                    g.DrawString(text, font, fb, new RectangleF((float)Math.Floor((w - cross - t.Width) / 2), PadY * f, t.Width + 1, t.Height + 1), sf);
                    if (cross > 0)
                        using (Pen pen = new Pen(fore, 1.5f * f))
                        {
                            float x = w - (PadX + 8) * f, y = (PadY + 4) * f, z = 8 * f;
                            g.DrawLine(pen, x, y, x + z, y + z); g.DrawLine(pen, x + z, y, x, y + z);
                        }
                }
                return b;
            }
        }

        [StructLayout(LayoutKind.Sequential)] struct PT { public int X, Y; }
        [StructLayout(LayoutKind.Sequential, Pack = 1)] struct BLEND { public byte Op, Flags, Alpha, Format; }
        [DllImport("user32.dll", SetLastError = true)] static extern bool UpdateLayeredWindow(IntPtr h, IntPtr dst, ref PT pos, ref PT size, IntPtr src, ref PT from, int key, ref BLEND blend, int flags);
        [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
        [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr dc);
        [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr dc, IntPtr o);
        [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr o);
        void Draw(int above)
        {
            using (Bitmap b = Picture(text, kind, Scale_))
            {
                Size = b.Size; Location = Where(above);
                IntPtr dc = CreateCompatibleDC(IntPtr.Zero), bits = b.GetHbitmap(Color.FromArgb(0)), old = SelectObject(dc, bits);
                try
                {
                    PT pos, size, from; pos.X = Left; pos.Y = Top; size.X = b.Width; size.Y = b.Height; from.X = from.Y = 0;
                    BLEND bl; bl.Op = 0; bl.Flags = 0; bl.Alpha = 255; bl.Format = 1;
                    UpdateLayeredWindow(Handle, IntPtr.Zero, ref pos, ref size, dc, ref from, 0, ref bl, 2);
                }
                finally { SelectObject(dc, old); DeleteObject(bits); DeleteDC(dc); }
            }
        }
    }

    // ------------------------------------------------------------------ the window behind the icon
    sealed class Choice
    {
        public string Text; public Target Target;
        public Choice(string text, Target target) { Text = text; Target = target; }
        public override string ToString() { return Text; }
    }

    sealed class PanelForm : Form
    {
        readonly Tray tray;
        readonly Panel dot = new Panel();
        readonly Label lblVia = new Label();     // under the state: the client and protocol in use (or next in use)
        readonly Label lblState = new Label(), lblDetail = new Label(), lblSelf = new Label(), lblPeers = new Label(), lblStatus = new Label();
        readonly Button btnToggle = new Button(), btnConnect = new Button();
        readonly ComboBox cbWhere = new ComboBox();
        readonly CheckBox chkMesh = new CheckBox(), chkClose = new CheckBox(), chkAuto = new CheckBox();
        readonly CheckBox chkThreat = new CheckBox(), chkDarkWeb = new CheckBox(), chkUpdater = new CheckBox(), chkAnalytics = new CheckBox();     // NordVPN's extras: ticked = may run
        readonly Button btnAnalysis = new Button();
        string action = "";                    // what the button in the box under the status line does, see RefreshView
        readonly ListView lvPeers = new ListView();
        readonly Button btnOpenApp = new Button(), btnExit = new Button(), btnRefresh = new Button(), btnReset = new Button(), btnAction = new Button();
        // under the status line: what needs doing, with its button ("Action needed" in amber when only the user can do it)
        readonly Panel actionBox = new Panel();
        readonly Label lblAction = new Label();
        readonly ComboBox cbProtocol = new ComboBox();
        bool protocolFilled, protocolForOvpn;
        // read when the window opens and after each action, not at every refresh (registry, OpenVPN's service, DPAPI)
        bool envOvpnInstalled, envOvpnExe, envCred, envAutostart;
        string envOvpnVersion = "", envOvpnMissing = "";
        ToolTip resetTips, actionTips;

        // NordVPN's settings keys, as the features are called in its app
        public static string ExtrasNames(List<string> keys)
        {
            List<string> r = new List<string>();
            foreach (string key in keys)
            {
                bool again = key.StartsWith("on again: ", StringComparison.Ordinal);
                string k = again ? key.Substring(10) : key;
                string n = again ? null : k == "protocol" ? "the protocol" : k == "CyberSec" ? "CyberSec" : k.IndexOf("DarkWeb", StringComparison.Ordinal) >= 0 || k.IndexOf("Monitor", StringComparison.Ordinal) >= 0 ? (k.IndexOf("Pro", StringComparison.Ordinal) >= 0 ? "Dark Web Monitor Pro" : "Dark Web Monitor") : "Threat Protection";
                if (n == null) n = (k.IndexOf("DarkWeb", StringComparison.Ordinal) >= 0 ? "Dark Web Monitor" : "Threat Protection") + " on again";
                if (!r.Contains(n)) r.Add(n);
            }
            return string.Join(", ", r.ToArray());
        }
        CountryList countries;
        bool filling, countriesRequested;
        // client choice and the OpenVPN options
        readonly RadioButton rbNord = new RadioButton(), rbOvpn = new RadioButton();
        // the networks that can bypass the tunnel: one tick box per entry of bypass-networks.txt, made in BuildBypassBoxes
        readonly TableLayoutPanel bypassBoxes = new TableLayoutPanel();
        readonly List<CheckBox> bypassChecks = new List<CheckBox>();
        readonly Label lblNoBypass = new Label();
        // which traffic the tunnel carries: everything except the ticked networks, or only those
        readonly RadioButton rbExcept = new RadioButton(), rbOnly = new RadioButton();
        readonly ToolTip bypassTips = new ToolTip();
        string bypassBuiltFor;                 // the names and the way to route the tick boxes were made for
        readonly TextBox tbName = new TextBox(), tbNets = new TextBox();
        readonly Button btnAdd = new Button(), btnRemove = new Button();
        readonly Button btnCred = new Button(), btnInstall = new Button();
        readonly Label lblOvpn = new Label(), lblBypass = new Label();
        readonly TableLayoutPanel ovpnBox = new TableLayoutPanel();
        readonly System.Windows.Forms.Timer bypassDelay = new System.Windows.Forms.Timer();     // see the bypass check boxes
        readonly System.Windows.Forms.Timer switchDelay = new System.Windows.Forms.Timer();     // see SwitchSoon
        void SwitchSoon() { if (filling) return; switchDelay.Stop(); switchDelay.Start(); }
        // closes by itself after 10 s without use (no click, no key, the mouse not over it)
        readonly System.Windows.Forms.Timer idle = new System.Windows.Forms.Timer();
        DateTime lastUse = DateTime.Now;
        public bool DialogOpen;
#if TESTHOOKS
        public static bool IgnoreDeactivate;   // only for "--idle-test"
#else
        const bool IgnoreDeactivate = false;
#endif

        const string Dot = "\u00B7";
        static Label Rule() { Label l = new Label(); l.AutoSize = false; l.Height = 1; l.Dock = DockStyle.Fill; l.BackColor = SystemColors.ControlDark; l.Margin = new Padding(0, 8, 0, 8); return l; }

        public PanelForm(Tray owner)
        {
            tray = owner;
            Text = "SouthTray " + AppInfo.Version; Font = new Font("Segoe UI", 9f);
            AutoScaleDimensions = new SizeF(7f, 15f); AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedToolWindow; ShowInTaskbar = false; TopMost = true; StartPosition = FormStartPosition.Manual;
            AutoSize = true; AutoSizeMode = AutoSizeMode.GrowAndShrink; Padding = new Padding(12, 10, 12, 10); KeyPreview = true;
            int line = Font.Height;     // one line of text in pixels (16 at 100 %, 20 at 125 %): the fixed heights below count in lines

            TableLayoutPanel root = new TableLayoutPanel();
            root.AutoSize = true; root.AutoSizeMode = AutoSizeMode.GrowAndShrink; root.ColumnCount = 1;
            root.Location = new Point(Padding.Left, Padding.Top); root.Margin = Padding.Empty;     // not docked: the window can scroll it
            content = root;
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 372f));

            // state
            TableLayoutPanel head = new TableLayoutPanel();
            head.AutoSize = true; head.ColumnCount = 3; head.Dock = DockStyle.Fill; head.Margin = Padding.Empty;
            head.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 26f)); head.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); head.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            dot.Size = new Size(16, 16); dot.Margin = new Padding(2, 6, 0, 0);
            dot.Paint += delegate(object s, PaintEventArgs e) { e.Graphics.SmoothingMode = SmoothingMode.AntiAlias; using (SolidBrush b = new SolidBrush(Tray.StateColor(tray.Busy, tray.State.Any, tray.Unhealthy))) e.Graphics.FillEllipse(b, 1, 1, dot.Width - 3, dot.Height - 3); };
            lblState.AutoSize = true; lblState.Font = new Font("Segoe UI Semibold", 11.5f); lblState.Margin = new Padding(0, 0, 0, 0);
            // fixed sizes for everything whose text changes, so that the window keeps its size and nothing moves (two lines here)
            lblDetail.AutoSize = false; lblDetail.Size = new Size(240, 2 * line + 2); lblDetail.AutoEllipsis = true; lblDetail.ForeColor = SystemColors.GrayText; lblDetail.Margin = new Padding(2, 0, 0, 0);
            FlowLayoutPanel texts = new FlowLayoutPanel(); texts.FlowDirection = FlowDirection.TopDown; texts.AutoSize = true; texts.WrapContents = false; texts.Margin = Padding.Empty;
            lblVia.AutoSize = true; lblVia.Padding = new Padding(5, 1, 5, 1); lblVia.Margin = new Padding(2, 1, 0, 3); lblVia.Font = new Font(Font, FontStyle.Bold);
            texts.Controls.Add(lblState); texts.Controls.Add(lblVia); texts.Controls.Add(lblDetail);
            btnToggle.AutoSize = true; btnToggle.MinimumSize = new Size(96, 30); btnToggle.Anchor = AnchorStyles.Right | AnchorStyles.Top; btnToggle.Margin = new Padding(0, 2, 0, 0);
            btnToggle.Click += delegate { tray.Toggle(); };
            head.Controls.Add(dot, 0, 0); head.Controls.Add(texts, 1, 0); head.Controls.Add(btnToggle, 2, 0);
            root.Controls.Add(head);
            root.Controls.Add(Rule());

            // client
            FlowLayoutPanel client = new FlowLayoutPanel(); client.AutoSize = true; client.WrapContents = false; client.Margin = new Padding(0, 0, 0, 6); client.Dock = DockStyle.Fill;
            Label lc = new Label(); lc.Text = "Connect with"; lc.AutoSize = true; lc.Margin = new Padding(0, 5, 10, 0);
            rbNord.Text = "NordVPN app"; rbNord.AutoSize = true; rbNord.Margin = new Padding(0, 2, 12, 0);
            rbOvpn.Text = "OpenVPN"; rbOvpn.AutoSize = true; rbOvpn.Margin = new Padding(0, 2, 0, 0);
            EventHandler clientChanged = delegate
            {
                if (filling) return;
                string c = rbOvpn.Checked ? "openvpn" : "nordvpn";
                if (c == tray.Cfg.Client) return;
                tray.Cfg.Client = c; tray.Cfg.Save(); Log.Write("client: " + c);
                RefreshView(); SwitchSoon();
            };
            rbNord.CheckedChanged += clientChanged; rbOvpn.CheckedChanged += clientChanged;
            client.Controls.Add(lc); client.Controls.Add(rbNord); client.Controls.Add(rbOvpn);
            root.Controls.Add(client);

            // the protocol: of the NordVPN app (NordLynx, OpenVPN UDP or TCP, or NordVPN's own choice), or of OpenVPN (UDP, TCP)
            TableLayoutPanel proto = new TableLayoutPanel(); proto.AutoSize = true; proto.ColumnCount = 2; proto.Dock = DockStyle.Fill; proto.Margin = new Padding(0, 0, 0, 6);
            proto.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); proto.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            Label lp = new Label(); lp.Text = "Protocol"; lp.AutoSize = true; lp.Anchor = AnchorStyles.Left; lp.Margin = new Padding(0, 0, 10, 0);
            cbProtocol.DropDownStyle = ComboBoxStyle.DropDownList; cbProtocol.Dock = DockStyle.Fill; cbProtocol.Margin = new Padding(0, 2, 0, 0);
            cbProtocol.SelectedIndexChanged += delegate { if (!filling) { tray.ProtocolChosen(cbProtocol.SelectedIndex); SwitchSoon(); } };
            proto.Controls.Add(lp, 0, 0); proto.Controls.Add(cbProtocol, 1, 0);
            root.Controls.Add(proto);

            // where
            TableLayoutPanel where = new TableLayoutPanel();
            where.AutoSize = true; where.ColumnCount = 3; where.Dock = DockStyle.Fill; where.Margin = Padding.Empty;
            where.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); where.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); where.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            Label l1 = new Label(); l1.Text = "Location"; l1.AutoSize = true; l1.Anchor = AnchorStyles.Left; l1.Margin = new Padding(0, 0, 10, 0);
            cbWhere.DropDownStyle = ComboBoxStyle.DropDownList; cbWhere.Dock = DockStyle.Fill; cbWhere.MaxDropDownItems = 18; cbWhere.Margin = new Padding(0, 4, 8, 0);
            btnConnect.Text = "Connect"; btnConnect.AutoSize = true; btnConnect.MinimumSize = new Size(96, 30); btnConnect.Anchor = AnchorStyles.Right; btnConnect.Margin = Padding.Empty;
            btnConnect.Click += delegate { switchDelay.Stop(); Choice c = cbWhere.SelectedItem as Choice; if (c != null) tray.ConnectTo(c.Target); };
            cbWhere.SelectionChangeCommitted += delegate
            {
                Choice c = cbWhere.SelectedItem as Choice;
                if (c != null && !tray.State.Any && !OpenVpn.Running && c.Target.ToString() != tray.Cfg.Last.ToString())
                {   // not connected: keep it for the next connection (Connect, the double-click on the icon, sign-in)
                    tray.Cfg.Last = c.Target; tray.Cfg.Save(); Log.Write("location for the next connection: " + c.Target.Label);
                }
                SwitchSoon();
            };
            where.Controls.Add(l1, 0, 0); where.Controls.Add(cbWhere, 1, 0); where.Controls.Add(btnConnect, 2, 0);
            root.Controls.Add(where);

            // OpenVPN: what bypasses the tunnel, credentials, installation
            ovpnBox.AutoSize = true; ovpnBox.ColumnCount = 1; ovpnBox.Dock = DockStyle.Fill; ovpnBox.Margin = new Padding(0, 8, 0, 0);
            // always shown; with the NordVPN app unticked and grey (it sends everything through the tunnel) - the saved choice
            // stays and comes back with OpenVPN
            lblBypass.Text = "Through the tunnel (only with OpenVPN):"; lblBypass.AutoSize = true; lblBypass.Margin = new Padding(0, 0, 0, 2);
            rbExcept.Text = "Everything, except the networks ticked here:"; rbOnly.Text = "Only the networks ticked here:";
            foreach (RadioButton rb in new RadioButton[] { rbExcept, rbOnly }) { rb.AutoSize = true; rb.Margin = new Padding(8, 0, 0, 1); }
            // one handler: changing the choice fires for both buttons
            rbOnly.CheckedChanged += delegate
            {
                if (filling || rbOnly.Checked == tray.Cfg.OnlyListed) return;
                tray.Cfg.OnlyListed = rbOnly.Checked; tray.Cfg.Save();
                Log.Write("OpenVPN routing: " + (tray.Cfg.OnlyListed ? "only the ticked networks" : "everything except the ticked networks") + " through the tunnel");
                tray.Message = Ops.OnlyNote(tray.Cfg);
                BypassListChanged(true);
            };
            Label lb = lblBypass;
            bypassBoxes.AutoSize = true; bypassBoxes.ColumnCount = 1; bypassBoxes.Dock = DockStyle.Fill; bypassBoxes.Margin = Padding.Empty;
            bypassTips.AutoPopDelay = 20000;
            lblNoBypass.AutoSize = true; lblNoBypass.ForeColor = SystemColors.GrayText; lblNoBypass.Margin = new Padding(24, 0, 0, 2);
            lblNoBypass.Text = "None yet: add one below (name, then networks).";
            BuildBypassBoxes();
            FlowLayoutPanel credRow = new FlowLayoutPanel(); credRow.AutoSize = true; credRow.WrapContents = false; credRow.Margin = new Padding(0, 4, 0, 0);
            lblOvpn.AutoSize = true; lblOvpn.ForeColor = SystemColors.GrayText; lblOvpn.Margin = new Padding(0, 0, 8, 0);
            btnCred.Text = "Service credentials"; btnCred.AutoSize = true; btnCred.Margin = new Padding(0, 0, 12, 0);
            btnCred.Click += delegate { DialogOpen = true; try { tray.EditCredentials(); } finally { DialogOpen = false; lastUse = DateTime.Now; } ReadEnvironment(); RefreshView(); };
            btnInstall.Text = "Install OpenVPN"; btnInstall.AutoSize = true; btnInstall.Margin = Padding.Empty;
            btnInstall.Click += delegate { DialogOpen = true; try { tray.InstallOpenVpn(null); } finally { DialogOpen = false; lastUse = DateTime.Now; } };
            credRow.Controls.Add(lblOvpn); credRow.Controls.Add(btnCred); credRow.Controls.Add(btnInstall);
            // a new entry: its name and its networks (and DNS domains); Add puts it into the list, ticked
            TableLayoutPanel addRow = new TableLayoutPanel(); addRow.AutoSize = true; addRow.ColumnCount = 4; addRow.Dock = DockStyle.Fill; addRow.Margin = new Padding(8, 2, 0, 0);
            addRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 92f)); addRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            addRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); addRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tbName.Dock = DockStyle.Fill; tbName.Margin = new Padding(0, 2, 4, 0); tbName.MaxLength = BypassList.MaxName;
            tbNets.Dock = DockStyle.Fill; tbNets.Margin = new Padding(0, 2, 6, 0);
            btnAdd.Text = "Add"; btnAdd.AutoSize = true; btnAdd.MinimumSize = new Size(48, 26); btnAdd.Margin = new Padding(0, 0, 4, 0);
            btnRemove.Text = "Remove ..."; btnRemove.AutoSize = true; btnRemove.MinimumSize = new Size(48, 26); btnRemove.Margin = Padding.Empty;
            btnAdd.Click += delegate { AddBypass(); };
            btnRemove.Click += delegate { RemoveBypass(); };
            KeyEventHandler enter = delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; AddBypass(); } };
            tbName.KeyDown += enter; tbNets.KeyDown += enter;
            // grey hints inside the empty fields (EM_SETCUEBANNER)
            tbName.HandleCreated += delegate { SendMessage(tbName.Handle, 0x1501, (IntPtr)1, "Name"); };
            tbNets.HandleCreated += delegate { SendMessage(tbNets.Handle, 0x1501, (IntPtr)1, "a.b.c.d/n, ..."); };
            addRow.Controls.Add(tbName, 0, 0); addRow.Controls.Add(tbNets, 1, 0); addRow.Controls.Add(btnAdd, 2, 0); addRow.Controls.Add(btnRemove, 3, 0);
            ovpnBox.Controls.Add(lb); ovpnBox.Controls.Add(rbExcept); ovpnBox.Controls.Add(rbOnly); ovpnBox.Controls.Add(bypassBoxes); ovpnBox.Controls.Add(addRow); ovpnBox.Controls.Add(credRow);
            root.Controls.Add(ovpnBox);
            root.Controls.Add(Rule());
            ToolTip otips = new ToolTip(); otips.AutoPopDelay = 20000;
            const string addTip = "A new entry for the list above: its name, and its addresses or networks -\n" +
                                  "IPv4 as a.b.c.d or a.b.c.d/n, separated by commas, for example\n" +
                                  "Office | 198.51.100.7, 203.0.113.0/24\n" +
                                  "Domain names among them (campus.example.org) are answered by the DNS servers of the network\n" +
                                  "you are on, if those lie in the entry's networks (only with \"Everything, except\").\n" +
                                  "Add (or Enter) puts it into the list, ticked; the same name again changes that entry.\n" +
                                  "The list is the file bypass-networks.txt next to settings.txt.";
            otips.SetToolTip(tbName, addTip); otips.SetToolTip(tbNets, addTip); otips.SetToolTip(btnAdd, addTip);
            otips.SetToolTip(rbExcept, "All traffic goes through the tunnel; only the ticked networks go out directly.\nWhile connected, a change restarts the tunnel (a few seconds).");
            otips.SetToolTip(rbOnly, "Only traffic to the ticked networks goes through the tunnel; everything else goes out directly,\nwith your own address, as without VPN. Names are looked up by the DNS servers of the network you are on.\nThe entries are IPv4: a site that also has an IPv6 address may be reached directly over IPv6.\nThis choice has its own ticks. While connected, a change restarts the tunnel (a few seconds).");
            otips.SetToolTip(btnRemove, "Lists the entries to choose which ones to remove; also opens bypass-networks.txt for editing.");
            otips.SetToolTip(rbOvpn, "Connects with the OpenVPN community client and NordVPN's service credentials, without the NordVPN app.\nLets you choose which networks go through the tunnel. Meshnet still works through the NordVPN app.");
            otips.SetToolTip(rbNord, "Connects through the NordVPN app, started in the background for each command.\nEverything goes through the tunnel: the choice of networks below applies only to OpenVPN.");
            otips.SetToolTip(btnCred, "The username and password for manual setups from your Nord account (not your e-mail address and password).");

            // Meshnet
            TableLayoutPanel mesh = new TableLayoutPanel(); mesh.AutoSize = true; mesh.ColumnCount = 3; mesh.Dock = DockStyle.Fill; mesh.Margin = Padding.Empty;
            mesh.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); mesh.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); mesh.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            chkMesh.Text = "Meshnet"; chkMesh.AutoSize = true; chkMesh.AutoCheck = false; chkMesh.Font = new Font(Font, FontStyle.Bold); chkMesh.Margin = new Padding(0, 0, 10, 0);
            chkMesh.Click += delegate { tray.SetMeshnet(!chkMesh.Checked); };
            lblSelf.AutoSize = false; lblSelf.Height = line + 6; lblSelf.Dock = DockStyle.Fill; lblSelf.AutoEllipsis = true; lblSelf.TextAlign = ContentAlignment.MiddleLeft; lblSelf.ForeColor = SystemColors.GrayText; lblSelf.Margin = new Padding(0, 3, 0, 0);
            btnRefresh.Text = "Check again"; btnRefresh.AutoSize = true; btnRefresh.Margin = new Padding(6, 3, 0, 0); btnRefresh.Anchor = AnchorStyles.Right;
            btnRefresh.Click += delegate { tray.Ops.RefreshPeers(); tray.PeerStates = new Dictionary<string, string>(); RefreshView(); tray.PingPeers(); };
            mesh.Controls.Add(chkMesh, 0, 0); mesh.Controls.Add(lblSelf, 1, 0); mesh.Controls.Add(btnRefresh, 2, 0);
            root.Controls.Add(mesh);
            lvPeers.View = View.Details; lvPeers.FullRowSelect = true; lvPeers.HeaderStyle = ColumnHeaderStyle.Nonclickable; lvPeers.Dock = DockStyle.Fill; lvPeers.Height = 132;
            lvPeers.Margin = new Padding(0, 6, 0, 2); lvPeers.BorderStyle = BorderStyle.FixedSingle; lvPeers.ShowItemToolTips = true;
            lvPeers.Columns.Add("Device", 140); lvPeers.Columns.Add("Address", 110); lvPeers.Columns.Add("State", 100);
            lvPeers.Resize += delegate { FitColumns(); };
            root.Controls.Add(lvPeers);
            lblPeers.AutoSize = false; lblPeers.Size = new Size(372, line + 2); lblPeers.AutoEllipsis = true; lblPeers.ForeColor = SystemColors.GrayText; lblPeers.Margin = Padding.Empty;
            root.Controls.Add(lblPeers);
            root.Controls.Add(Rule());

            // options
            chkClose.Text = "Close the NordVPN app automatically"; chkClose.AutoSize = true; chkClose.Margin = new Padding(0, 0, 0, 2);
            ToolTip tips = new ToolTip(); tips.AutoPopDelay = 20000;
            tips.SetToolTip(chkClose, "The NordVPN app is ended whenever it runs without an open window:\nafter each command sent from here, and when it sits in the tray.\nThe VPN and Meshnet stay as they are. While its window is open it is left alone.");
            tips.SetToolTip(btnConnect, "NordVPN picks the server in that location. While connected, choosing another location,\nclient or protocol switches the connection by itself; Reconnect connects anew.\nA double-click on the icon connects to the location used last, or disconnects.");
            tips.SetToolTip(chkMesh, "Changes the Meshnet setting of the NordVPN app and lets the app apply it.\nTakes about 20 seconds.");
            chkClose.CheckedChanged += delegate { if (!filling) { tray.Cfg.CloseNordApp = chkClose.Checked; tray.Cfg.Save(); Log.Write("close the NordVPN app automatically: " + (chkClose.Checked ? "yes" : "no")); } };
            chkAuto.Text = "Start with Windows"; chkAuto.AutoSize = true; chkAuto.Margin = new Padding(0, 0, 0, 2);
            chkAuto.CheckedChanged += delegate
            {
                if (filling) return;
                try { Autostart.Enabled = chkAuto.Checked; } catch (Exception ex) { tray.Message = ex.Message; }
                try { envAutostart = Autostart.Enabled; } catch { }
                RefreshView();
            };
            // NordVPN's extras: ticked = SouthTray leaves it as NordVPN has it (and gives back what it changed); unticked = SouthTray
            // keeps it off (disables its service, ends its processes, switches it off in NordVPN's settings). All ticked by
            // default: SouthTray changes nothing in NordVPN until one is unticked; the first untick sets up the task for it.
            // header: the explanation, and on the right the analysis of NordVPN's load
            TableLayoutPanel extrasHead = new TableLayoutPanel(); extrasHead.AutoSize = true; extrasHead.ColumnCount = 2; extrasHead.Dock = DockStyle.Fill; extrasHead.Margin = new Padding(0, 4, 0, 1);
            extrasHead.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); extrasHead.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            Label le = new Label(); le.Text = "NordVPN extras (unticked: kept off)"; le.AutoSize = true; le.Margin = Padding.Empty; le.Anchor = AnchorStyles.Left;
            btnAnalysis.Anchor = AnchorStyles.Right;
            extrasHead.Controls.Add(le, 0, 0); extrasHead.Controls.Add(btnAnalysis, 1, 0);
            FlowLayoutPanel extras = new FlowLayoutPanel(); extras.AutoSize = true; extras.FlowDirection = FlowDirection.TopDown; extras.WrapContents = false; extras.Margin = new Padding(14, 0, 0, 2);
            chkThreat.Text = "Threat Protection (with CyberSec)"; chkDarkWeb.Text = "Dark Web Monitor"; chkUpdater.Text = "NordVPN's updater"; chkAnalytics.Text = "Analytics (telemetry beyond the essential)";
            foreach (CheckBox c in new CheckBox[] { chkThreat, chkDarkWeb, chkUpdater, chkAnalytics })
            {
                c.AutoSize = true; c.Margin = new Padding(0, 0, 0, 1);
                c.CheckedChanged += delegate
                {
                    if (filling) return;
                    tray.Cfg.AllowThreat = chkThreat.Checked; tray.Cfg.AllowDarkWeb = chkDarkWeb.Checked; tray.Cfg.AllowUpdater = chkUpdater.Checked; tray.Cfg.AllowAnalytics = chkAnalytics.Checked; tray.Cfg.Save();
                    Log.Write("NordVPN extras kept off by SouthTray: " + (tray.Cfg.KeepOff == Extra.None ? "none" : NordExtras.Names(tray.Cfg.KeepOff)));
                    // the helper is needed for an extra to keep off, or for one ticked again that SouthTray had changed
                    bool needed = tray.Cfg.KeepOff != Extra.None || NordExtras.State().Count > 0;
                    if (needed && !tray.HelperCan(false))
                        tray.UpdateHelper("SouthTray keeps the unticked NordVPN extras off with its helper, which runs with administrator rights through a scheduled task " +
                                          (ExtrasTask.Exists ? "that is older than this SouthTray." : "that is not set up yet."));
                    else tray.ExtrasChanged();
                };
                extras.Controls.Add(c);
            }
            tips.SetToolTip(chkThreat, "Ticked (the default): SouthTray leaves NordVPN's Threat Protection as it is (web and file protection,\nscanners, ad and tracker blocking; also CyberSec). Switch its parts on or off in the NordVPN app.\nUnticked: SouthTray disables its service, ends its processes and switches it off in NordVPN's settings.\nTicked again: what SouthTray changed comes back.");
            tips.SetToolTip(chkDarkWeb, "Ticked (the default): SouthTray leaves NordVPN's Dark Web Monitor as it is.\nUnticked: SouthTray switches it off in NordVPN's settings. It has no process of its own.\nTicked again: switched on again, if SouthTray had switched it off.");
            tips.SetToolTip(chkAnalytics, "Ticked (the default): NordVPN's data consent stays as chosen in the NordVPN app.\nUnticked: SouthTray sets it to \"essential only\" - what the most restrictive choice in the app stores -\nso that NordVPN's telemetry sends only the events it calls essential. Applies at NordVPN's next start.\nTicked again: the value from before comes back.");
            tips.SetToolTip(chkUpdater, "Ticked (the default): NordVPN's updater service runs and updates NordVPN by itself, also while SouthTray is closed.\nUnticked: SouthTray disables it and looks for NordVPN updates itself while it runs (\"Update NordVPN\") -\nwith SouthTray closed, NordVPN then gets no updates.");
            tips.SetToolTip(le, "Unticked extras are kept off by SouthTray (the first untick sets up its task: one administrator prompt).\nChanging NordVPN's settings restarts its service, so that happens only while the VPN is off (or with \"Apply now\").");
            root.Controls.Add(chkClose); root.Controls.Add(chkAuto); root.Controls.Add(extrasHead); root.Controls.Add(extras);
            // the status line, and under it the box with what needs doing and its button. One area of fixed height: the
            // window keeps its size whether either is shown, the button always sits at the same place; text that does
            // not fit ends in "..." and is shown whole as the tool tip.
            // room for two lines of status and three of action, with the button
            int buttonRow = Math.Max(26, line + 8) + 4, actionHeight = 3 * line + 2 + buttonRow + 12;
            Panel statusBox = new Panel(); statusBox.Size = new Size(372, 2 * line + 2 + 6 + actionHeight); statusBox.Margin = new Padding(0, 6, 0, 6);
            lblStatus.AutoSize = false; lblStatus.Dock = DockStyle.Fill; lblStatus.AutoEllipsis = true; lblStatus.Padding = new Padding(0, 0, 0, 6);
            lblAction.AutoSize = false; lblAction.Dock = DockStyle.Fill; lblAction.AutoEllipsis = true;
            Panel actionButtons = new Panel(); actionButtons.Dock = DockStyle.Bottom; actionButtons.Height = buttonRow;
            btnAction.Location = new Point(0, 4);
            actionButtons.Controls.Add(btnAction);
            actionBox.Dock = DockStyle.Bottom; actionBox.Height = actionHeight; actionBox.Padding = new Padding(8, 6, 8, 6); actionBox.Visible = false;
            actionBox.Controls.Add(lblAction); actionBox.Controls.Add(actionButtons);       // added last = docked first: the button row at the bottom
            btnAction.Click += delegate
            {
                if (action == "setup" || action == "tasks" || action == "conflict") tray.SetupReset();
                else if (action == "helper") tray.UpdateHelper("SouthTray keeps the unticked NordVPN extras off with its helper, which runs with administrator rights through a scheduled task " + (ExtrasTask.Exists ? "that is older than this SouthTray." : "that is not set up yet."));
                else if (action == "resetnow" || action == "pipes") tray.ManualReset();
                else if (action == "extras") tray.RunExtras(true);
                else if (action == "leftover") tray.EndLeftovers();
                else if (action == "update") tray.UpdateNordVpnAsk();
            };
            actionTips = tips;
            statusBox.Controls.Add(lblStatus); statusBox.Controls.Add(actionBox);
            root.Controls.Add(statusBox);
            TableLayoutPanel foot = new TableLayoutPanel(); foot.AutoSize = true; foot.ColumnCount = 3; foot.Dock = DockStyle.Fill; foot.Margin = Padding.Empty;
            foot.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); foot.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f)); foot.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            FlowLayoutPanel middle = new FlowLayoutPanel(); middle.AutoSize = true; middle.WrapContents = false; middle.Margin = Padding.Empty; middle.Anchor = AnchorStyles.Left;
            btnOpenApp.Text = "Open NordVPN"; btnOpenApp.AutoSize = true; btnOpenApp.Margin = Padding.Empty; tips.SetToolTip(btnOpenApp, "Opens the NordVPN app with its window (its logo included).\nWhile its window is open, SouthTray leaves it alone.");
            btnAnalysis.Text = "Analysis"; btnAnalysis.AutoSize = true; btnAnalysis.Margin = Padding.Empty;
            btnAnalysis.Click += delegate { Hide(); tray.ShowAnalysis(); };
            tips.SetToolTip(btnAnalysis, "Measures the load of NordVPN's processes and services (and of SouthTray and OpenVPN):\nprocessor, memory, I/O operations and data read and written per hour.");
            btnOpenApp.Click += delegate { try { if (Nord.Installed) using (Process.Start(Paths.NordExe)) { } Hide(); } catch (Exception ex) { tray.Message = ex.Message; RefreshView(); } };
            btnReset.Text = "Reset connection"; btnReset.AutoSize = true; btnReset.Margin = new Padding(8, 0, 0, 0); btnReset.Anchor = AnchorStyles.Left;
            btnReset.Click += delegate { if (tray.ResetReady || OpenVpn.Running) tray.ManualReset(); else tray.SetupReset(); };
            resetTips = tips;
            btnExit.Text = "Exit"; btnExit.AutoSize = true; btnExit.Margin = Padding.Empty; btnExit.Anchor = AnchorStyles.Right;
            btnExit.Click += delegate { tray.Quit(); };
            middle.Controls.Add(btnReset);
            foot.Controls.Add(btnOpenApp, 0, 0); foot.Controls.Add(middle, 1, 0); foot.Controls.Add(btnExit, 2, 0);
            root.Controls.Add(foot);
            Controls.Add(root);

            foreach (Button b in new Button[] { btnAnalysis, btnOpenApp, btnExit, btnRefresh, btnReset, btnAction, btnCred, btnInstall })
            {
                b.AutoSize = true; b.AutoSizeMode = AutoSizeMode.GrowAndShrink; b.MinimumSize = new Size(0, 26); b.Padding = new Padding(6, 0, 6, 0); b.UseVisualStyleBackColor = true;
            }
            tips.SetToolTip(btnReset, "Press when the VPN is stuck or nothing gets through - SouthTray also does it by itself after about a minute.\nRestarts NordVPN's service: the tunnel goes, the PC gets its normal network back, the VPN is disconnected afterwards.");
            KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) Hide(); };
            // behaves like a flyout: closes when another window is used, also while an action runs (a notification shows that
            // then, see Tray.UpdateNotices). Only a question of its own keeps it open - but not in front, see LeaveFront.
            Deactivate += delegate { if (!DialogOpen && !IgnoreDeactivate && Visible && Opacity > 0) { Log.Write("window closed: another window was activated"); Hide(); } };
            VisibleChanged += delegate { if (!Visible) tray.PanelWasHidden(); };
            FormClosing += delegate(object s, FormClosingEventArgs e) { if (e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); } };
            // a changed client, protocol or location switches the connection - after a short pause, so that going through
            // the choices with the arrow keys, or changing two of them, costs one switch
            switchDelay.Interval = 1500;
            switchDelay.Tick += delegate
            {
                if (cbWhere.DroppedDown || cbProtocol.DroppedDown || tray.Busy) return;     // try again at the next tick
                switchDelay.Stop();
                Choice c = cbWhere.SelectedItem as Choice;
                if (c != null) tray.ApplyChoices(c.Target);
            };
            bypassDelay.Interval = 1500;
            bypassDelay.Tick += delegate { bypassDelay.Stop(); tray.ApplyBypass(); };
            idle.Interval = 500;
            idle.Tick += delegate
            {
                if (!Visible || Opacity == 0) return;
                if (LeaveFront()) return;
                bool editing = (tbName.Focused || tbNets.Focused) && (tbName.Text.Trim().Length > 0 || tbNets.Text.Trim().Length > 0);     // a new entry being typed
                if (DialogOpen || editing || cbWhere.DroppedDown || cbProtocol.DroppedDown || switchDelay.Enabled || Bounds.Contains(Cursor.Position)) { lastUse = DateTime.Now; return; }
                if ((DateTime.Now - lastUse).TotalSeconds > 10) { Log.Write("window closed: 10 s without use"); Hide(); }
            };
            HookUse(this);
            VisibleChanged += delegate { if (Visible) { lastUse = DateTime.Now; idle.Start(); } else idle.Stop(); };
            FillLocations(null);
        }

        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, string lParam);

        // Windows tells the window itself when it loses the focus, but not while one of its questions (a message, the
        // credentials) has it. So every half second: another program is in front, after this one was - then the window closes,
        // or with a question open, both go behind that program. A click on the tray icon brings them back (BringBack).
        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
        [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr window);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr window, int index);
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int cx, int cy, uint flags);
        delegate bool EachWindow(IntPtr window, IntPtr p);
        [DllImport("user32.dll")] static extern bool EnumThreadWindows(uint thread, EachWindow each, IntPtr p);
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
        [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
        const uint KeepPlace = 0x1 | 0x2 | 0x10 | 0x200;       // no size, no move, no activation, owner's order untouched
        bool wasInFront;
        bool LeaveFront()
        {
            IntPtr front = GetForegroundWindow(); uint process = 0;
            if (front == IntPtr.Zero) return false;
            GetWindowThreadProcessId(front, out process);
            if (process == GetCurrentProcessId()) { wasInFront = true; return false; }
            if (!wasInFront || IgnoreDeactivate) return false;
            if (!DialogOpen) { Log.Write("window closed: another program is in front"); Hide(); return true; }
            bool frontOnTop = (GetWindowLong(front, -20) & 0x8) != 0;
            foreach (IntPtr w in MyWindows())
            {
                if ((GetWindowLong(w, -20) & 0x8) == 0) continue;                  // went behind before; a question that came later did not
                SetWindowPos(w, (IntPtr)(-2), 0, 0, 0, 0, KeepPlace);              // not topmost any more
                if (!frontOnTop) SetWindowPos(w, front, 0, 0, 0, 0, KeepPlace);    // right behind the window in front
            }
            return true;
        }
        // the window and its questions, the lowest first; not the notifications and tool tips
        List<IntPtr> MyWindows()
        {
            List<IntPtr> r = new List<IntPtr>();
            EnumThreadWindows(GetCurrentThreadId(), delegate(IntPtr w, IntPtr p)
            {
                Control c = FromHandle(w);
                if (IsWindowVisible(w) && !(c is Notice) && (c is Form || (GetWindowLong(w, -16) & 0xC00000) == 0xC00000)) r.Insert(0, w);      // WS_CAPTION: a message box
                return true;
            }, IntPtr.Zero);
            return r;
        }
        public void BringBack()
        {
            wasInFront = false;            // stays up until it had the focus, also when Windows does not give it at once
            IntPtr top = Handle;
            foreach (IntPtr w in MyWindows()) { SetWindowPos(w, (IntPtr)(-1), 0, 0, 0, 0, KeepPlace); top = w; }
            SetForegroundWindow(top);      // the question, not the window that waits for its answer
        }

        // ---- the networks with their own route under OpenVPN (bypass-networks.txt, see BypassList)
        string BoxesFor() { return (tray.Cfg.OnlyListed ? "only|" : "except|") + NamesOf(tray.Cfg.Bypass); }
        static string NamesOf(List<BypassEntry> l) { return string.Join("|", l.ConvertAll(delegate(BypassEntry e) { return e.Name; }).ToArray()); }

        // one tick box per entry, in the order of the file; made again when entries were added, removed or edited by hand
        void BuildBypassBoxes()
        {
            List<BypassEntry> list = tray.Cfg.Bypass; bool only = tray.Cfg.OnlyListed;
            bypassBoxes.SuspendLayout();
            foreach (CheckBox c in bypassChecks) { bypassTips.SetToolTip(c, null); c.Dispose(); }
            bypassChecks.Clear(); bypassBoxes.Controls.Clear(); bypassBoxes.RowStyles.Clear();
            if (list.Count == 0) bypassBoxes.Controls.Add(lblNoBypass);
            int width = (int)content.ColumnStyles[0].Width - 24;
            foreach (BypassEntry entry in list)
            {
                BypassEntry e = entry;
                CheckBox c = new CheckBox();
                c.AutoSize = false; c.AutoEllipsis = true; c.Size = new Size(width, Font.Height + 4); c.Margin = new Padding(24, 0, 0, 1);
                c.Text = e.Name + " (" + e.NetworksText + ")"; c.Tag = e.Name;
                if (only) bypassTips.SetToolTip(c, e.Name + ": traffic to " + e.NetworksText + " goes through the tunnel." +
                    (e.Networks.Exists(OpenVpn.IsPrivate) ? "\nPrivate networks cannot be reached through NordVPN: while connected, they would not answer." : ""));
                else bypassTips.SetToolTip(c, e.Name + ": traffic to " + e.NetworksText + " goes out directly, not through the tunnel." +
                    (e.Domains.Count > 0 ? "\nNames under " + string.Join(", ", e.Domains.ToArray()) + " are answered by the DNS servers of the network\nyou are on, if those lie in these networks - all other names by NordVPN's DNS." : ""));
                c.CheckedChanged += delegate
                {
                    if (filling) return;
                    e.Tick(only, c.Checked); tray.Cfg.SaveBypass();
                    Log.Write("OpenVPN " + (only ? "only" : "bypass") + ": " + e.Name + (c.Checked ? " on" : " off") + " (" + e.NetworksText + ")");
                    if (only) tray.Message = Ops.OnlyNote(tray.Cfg);
                    // connected: apply it right away - after a short pause, so that several quick clicks cost one restart
                    if (OpenVpn.Running) { bypassDelay.Stop(); bypassDelay.Start(); }
                    RefreshView();
                };
                c.MouseDown += delegate { lastUse = DateTime.Now; };
                bypassChecks.Add(c); bypassBoxes.Controls.Add(c);
            }
            bypassBoxes.ResumeLayout();
            bypassBuiltFor = BoxesFor();
        }
        // after the list changed while the window is open: the window grows or shrinks, and stays inside the screen
        void BypassListChanged(bool applyNow)
        {
            BuildBypassBoxes(); RefreshView();
            if (Visible) FitInto(Screen.FromControl(this).WorkingArea);
            if (applyNow && OpenVpn.Running) { bypassDelay.Stop(); bypassDelay.Start(); }
        }

        // "Add": a name and networks (and DNS domains) become a ticked entry; the name of an existing entry changes that one
        void AddBypass()
        {
            string name = tbName.Text.Trim();
            List<string> nets, domains; string bad, why;
            if (!BypassList.ParseInput(tbNets.Text, out nets, out domains, out bad))
            {
                tray.Message = "Not an IPv4 address, network or domain: \"" + bad + "\". Examples: 198.51.100.7, 203.0.113.0/24 (/2 to /32).";
                RefreshView(); tbNets.Focus(); return;
            }
            if (nets.Count == 0) { tray.Message = "Enter the networks of the new entry, e.g. 203.0.113.0/24."; RefreshView(); tbNets.Focus(); return; }
            if (name.Length == 0) name = nets[0] + (nets.Count > 1 ? " and " + (nets.Count - 1) + " more" : "");
            List<BypassEntry> list = tray.Cfg.Bypass.ConvertAll(delegate(BypassEntry x) { return x.Copy(); });
            BypassEntry e = list.Find(delegate(BypassEntry x) { return string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase); });
            bool changed = e != null;
            if (e == null)
            {
                if (!BypassList.ValidName(name, list, null, out why)) { tray.Message = "Not added: " + why + "."; RefreshView(); tbName.Focus(); return; }
                e = new BypassEntry(); e.Name = name; list.Add(e);
            }
            e.Networks = nets; e.Domains = domains; e.Tick(tray.Cfg.OnlyListed, true);
            tray.Cfg.Bypass = list; tray.Cfg.SaveBypass();
            Log.Write("OpenVPN bypass: " + (changed ? "changed " : "added ") + e.Name + " (" + e.Details + ")");
            tray.Message = (changed ? "Changed: " : "Added: ") + e.Name + " (" + e.NetworksText + ")" + (OpenVpn.Running || !tray.Cfg.OpenVpnMode ? "." : " - applies at the next OpenVPN connection.") +
                           (e.Networks.Exists(OpenVpn.IsPrivate) && tray.Cfg.OnlyListed ? " " + Ops.OnlyNote(tray.Cfg) : "");
            tbName.Text = ""; tbNets.Text = "";
            BypassListChanged(true);
        }

        // "Remove ...": the entries listed to choose from; the chosen ones leave the list
        void RemoveBypass()
        {
            List<BypassEntry> list = tray.Cfg.Bypass;
            DialogOpen = true;
            List<string> gone;
            try
            {
                using (BypassRemoveForm f = new BypassRemoveForm(list, tray.Cfg.OnlyListed))
                {
                    if (f.ShowDialog(this) != DialogResult.OK) return;
                    gone = f.Chosen;
                }
            }
            finally { DialogOpen = false; lastUse = DateTime.Now; }
            if (gone.Count == 0) return;
            bool wasOn = false;
            List<BypassEntry> keep = new List<BypassEntry>();
            foreach (BypassEntry e in list) if (gone.Contains(e.Name)) wasOn |= e.Ticked(tray.Cfg.OnlyListed); else keep.Add(e.Copy());
            tray.Cfg.Bypass = keep; tray.Cfg.SaveBypass();
            Log.Write("OpenVPN bypass: removed " + string.Join(", ", gone.ToArray()));
            tray.Message = "Removed: " + string.Join(", ", gone.ToArray()) + ".";
            BypassListChanged(wasOn);
        }
        // the file changed outside SouthTray (edited by hand): read it again, before the window shows
        void ReloadBypass()
        {
            if (!tray.Cfg.ReloadBypassIfChanged()) return;
            if (tray.Cfg.BypassProblem.Length > 0) tray.Message = "bypass-networks.txt: not understood, kept as comments: " + tray.Cfg.BypassProblem;
            BuildBypassBoxes();
            if (OpenVpn.Running) tray.ApplyBypass();
        }

        // every click and key press in the window counts as use
        void HookUse(Control c)
        {
            c.MouseDown += delegate { lastUse = DateTime.Now; };
            c.KeyDown += delegate { lastUse = DateTime.Now; };
            foreach (Control child in c.Controls) HookUse(child);
        }
        public void Touch() { lastUse = DateTime.Now; }

        // address and state as wide as their text, the device name gets the rest; never a horizontal scroll bar
        void FitColumns()
        {
            int a = TextRenderer.MeasureText("100.100.100.100", lvPeers.Font).Width + 22, s = TextRenderer.MeasureText("online  999 ms", lvPeers.Font).Width + 22;
            int rest = lvPeers.ClientSize.Width - a - s - (lvPeers.Items.Count > 5 ? SystemInformation.VerticalScrollBarWidth : 0) - 2;
            if (rest > 40) { lvPeers.Columns[0].Width = rest; lvPeers.Columns[1].Width = a; lvPeers.Columns[2].Width = s; }
        }

        public void ReadEnvironment()
        {
            OpenVpnSetup.Readiness rd = OpenVpn.Ready();
            envOvpnInstalled = rd.Ready; envOvpnExe = rd.Exe; envOvpnVersion = rd.Version; envOvpnMissing = rd.Ready ? "" : rd.Missing;
            envCred = OpenVpn.Credentials(tray.Cfg)[0].Length > 0;
            try { envAutostart = Autostart.Enabled; } catch { envAutostart = false; }
        }

        // The window has a fixed layout (see the fixed sizes). On a screen lower than that (a laptop with 768 pixels), it
        // becomes as high as the screen allows and scrolls; on a high enough screen it is its full size again. Either way
        // it lies inside the screen, in the corner above the tray.
        TableLayoutPanel content;
        bool scrolling;
        void FitInto(Rectangle wa)
        {
            int frame = Height - ClientSize.Height, full = content.PreferredSize.Height + Padding.Vertical + frame, max = wa.Height - 20;
            if (!scrolling && full > max)
            {
                int w = Width;
                AutoSize = false; AutoScroll = true;
                Size = new Size(w + SystemInformation.VerticalScrollBarWidth, max);
                scrolling = true;
                Log.Write("window: the screen is lower than the window (" + full + " > " + max + " px) - it scrolls");
            }
            else if (scrolling && full <= max) { AutoScroll = false; AutoSize = true; scrolling = false; }
            else if (scrolling && Height != max) Height = max;
            Point want = new Point(Math.Max(wa.Left + 10, wa.Right - Width - 10), Math.Max(wa.Top + 10, wa.Bottom - Height - 10));
            if (Location != want) Location = want;
        }

#if TESTHOOKS
        public void FitTest(Rectangle wa) { FitInto(wa); }
#endif
        public void ShowNearTray()
        {
            ReadEnvironment();
            ReloadBypass();
            RefreshView();
            Rectangle wa = Screen.FromPoint(Cursor.Position).WorkingArea;
            wasInFront = false;
            Show();
            FitInto(wa);
            if (Opacity > 0) { SetWindowPos(Handle, (IntPtr)(-1), 0, 0, 0, 0, KeepPlace); Activate(); }
            if (!countriesRequested)
            {   // the list of countries is read once, in the background
                countriesRequested = true;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    CountryList l = null;
                    try { l = tray.Ops.Countries(); } catch (Exception ex) { Log.Write("country list not readable: " + ex.Message); }
                    try { BeginInvoke((MethodInvoker)delegate { if (l != null) FillLocations(l); }); } catch { }
                });
            }
        }

        // "Fastest server" and the countries: in both cases NordVPN picks the server itself (see the note at class Target)
        public void FillLocations(CountryList list)
        {
            countries = list ?? countries;
            Choice chosen = cbWhere.SelectedItem as Choice;                 // a choice the user just made stays selected
            Target last = chosen != null && switchDelay.Enabled ? chosen.Target : tray.Cfg.Last;
            filling = true;
            cbWhere.BeginUpdate(); cbWhere.Items.Clear();
            cbWhere.Items.Add(new Choice("Fastest server", new Target()));
            if (countries != null) foreach (string c in countries.Countries) { Target t = new Target(); t.Kind = "group"; t.Value = c; cbWhere.Items.Add(new Choice(c, t)); }
            else if (last.Kind == "group") cbWhere.Items.Add(new Choice(last.Value, last));
            int sel = 0;
            if (last.Kind == "group") for (int i = 1; i < cbWhere.Items.Count; i++) if (string.Equals(((Choice)cbWhere.Items[i]).Target.Value, last.Value, StringComparison.OrdinalIgnoreCase)) sel = i;
            cbWhere.SelectedIndex = sel; cbWhere.EndUpdate();
            filling = false;
        }

        public void RefreshView()
        {
            bool busy = tray.Busy; NetState st = tray.State;
            bool bad = st.Any && tray.Unhealthy, past = st.RoutedPast && !bad;
            bool ovpnMode = tray.Cfg.OpenVpnMode, ovpnRunning = st.OvpnState.Length > 0;
            lblState.Text = busy ? "Working ..." : bad ? "No traffic" : past ? "Tunnel up" : st.Any ? "Connected" : ovpnRunning ? "OpenVPN: " + st.OvpnState.ToLowerInvariant() : "Not connected";
            string where = tray.WhereText("");
            Insights w = tray.Where;
            int left = OpenVpn.LeftoverCount;
            lblDetail.Text = busy ? tray.BusyText : bad ? "The tunnel is up, but nothing gets through" + (st.Only ? " it." : ".") : past ? "The tunnel is up, but Windows routes " + (st.Only ? "its" : "internet") + " traffic past it." :
                             st.Only ? "only the ticked networks use the tunnel" : where.Length > 0 && (st.Any || left == 0) ? where + (w != null && w.Ip.Length > 0 ? "\nIP " + w.Ip : "") : st.Ovpn ? "through NordVPN, with OpenVPN" : st.Vpn ? "through NordVPN" : left > 0 ? "an openvpn left behind may carry the traffic" : !ovpnMode && !Nord.Installed ? "NordVPN is not installed" : "traffic goes out directly";
            // the client and protocol: while connected what carries the tunnel (green), otherwise what connects next (grey)
            string via, viaTip; bool live = st.Any || ovpnRunning;
            if (st.Ovpn || (ovpnRunning && !st.Vpn))
            {
                bool? tcp = OpenVpn.ConfigTcp; if (tcp == null) tcp = tray.Cfg.OvpnTcp;
                via = "OpenVPN client  " + Dot + "  " + (tcp.Value ? "TCP" : "UDP");
                viaTip = "Connected with the OpenVPN community client, over " + (tcp.Value ? "TCP" : "UDP") + " (from its config)." + (st.Only ? "\nOnly the ticked networks go through the tunnel." : "");
            }
            else if (st.Vpn)
            {
                string p = st.Tap ? NordExtras.LastVpnProtocol.ToLowerInvariant() : "";
                via = "NordVPN app  " + Dot + "  " + (!st.Tap ? "NordLynx" : p == "tcp" ? "OpenVPN TCP" : p == "udp" ? "OpenVPN UDP" : "OpenVPN");
                viaTip = "Connected with the NordVPN app, over " + (st.Tap ? "its OpenVPN adapter" + (p == "tcp" || p == "udp" ? " (" + p.ToUpperInvariant() + ", from NordVPN's settings)" : "") : "its NordLynx adapter (WireGuard)") + ".";
            }
            else
            {
                via = ovpnMode ? "OpenVPN client  " + Dot + "  " + (tray.Cfg.OvpnTcp ? "TCP" : "UDP")
                               : "NordVPN app  " + Dot + "  " + (tray.Cfg.NordProtocol == "auto" || !Array.Exists(NordExtras.Protocols, x => x == tray.Cfg.NordProtocol) ? "Automatic" : NordExtras.ProtocolName(tray.Cfg.NordProtocol));
                viaTip = "Not connected. The next connection uses this client and protocol (\"Connect with\" and \"Protocol\" below).";
            }
            if (lblVia.Text != via) lblVia.Text = via;
            bool connecting = live && !st.Any;          // openvpn runs, but has no connection (yet)
            if (connecting) viaTip = "OpenVPN runs but is not connected (" + st.OvpnState.ToLowerInvariant() + ").";
            if (past) { connecting = true; viaTip = "The tunnel is up, but the route " + (st.Only ? "for it" : "to the internet") + " goes through another adapter: traffic does not go into the tunnel."; }
            Color viaBack = bad ? Color.FromArgb(253, 222, 222) : connecting ? Color.FromArgb(255, 241, 204) : live ? Color.FromArgb(218, 242, 224) : SystemColors.ControlLight;
            Color viaFore = bad ? Color.FromArgb(160, 30, 30) : connecting ? Color.FromArgb(130, 60, 0) : live ? Color.FromArgb(20, 100, 45) : SystemColors.GrayText;
            if (lblVia.BackColor != viaBack) lblVia.BackColor = viaBack;
            if (lblVia.ForeColor != viaFore) lblVia.ForeColor = viaFore;
            if (actionTips != null && actionTips.GetToolTip(lblVia) != viaTip) actionTips.SetToolTip(lblVia, viaTip);
            string resetText = tray.ResetReady ? "Reset connection" : "Set up reset";
            if (btnReset.Text != resetText)
            {
                btnReset.Text = resetText;
                if (resetTips != null) resetTips.SetToolTip(btnReset, tray.ResetReady
                    ? "Press when the VPN is stuck or nothing gets through - SouthTray also does it by itself after about a minute.\nRestarts NordVPN's service: the tunnel goes, the PC gets its normal network back, the VPN is disconnected afterwards."
                    : "Sets up the scheduled task that restarts NordVPN's service when the VPN is stuck.\nAsks for administrator rights once.");
            }
            btnReset.Visible = Nord.Installed; btnReset.Enabled = !busy;
            // the one thing that needs doing now, in the box under the status line, with its button. "Action needed" (amber)
            // only for what SouthTray cannot do without the user.
            bool extrasPending = tray.ExtrasTaskReady && tray.ExtrasOn.Count > 0 && st.Vpn && !switchDelay.Enabled;     // not while a switch is due: it applies them
            bool conflict = !tray.ResetReady && tray.ResetChecked && tray.ResetProblem.Length > 0;
            bool needSetup = !tray.ResetReady && tray.ResetChecked && Nord.Installed && !conflict;
            bool ovpnTrouble = OpenVpn.Running && !st.Vpn;      // the OpenVPN client: its reset needs no task
            string act = bad && (tray.ResetReady || ovpnTrouble) ? "resetnow" : left > 0 ? "leftover" : conflict ? "conflict" : needSetup ? "setup" : tray.HelperNeeded && Nord.Installed ? "helper" : extrasPending ? "extras" :
                         tray.ResetReady && tray.ResetOutdated.Length > 0 && Nord.Installed ? "tasks" : tray.UpdateVersion.Length > 0 ? "update" : tray.Pipes > 80 && tray.ResetReady ? "pipes" : "";
            string actText = "";
            switch (act)
            {
                case "resetnow": actText = ovpnTrouble ? "Nothing gets through OpenVPN. SouthTray reconnects it by itself within about a minute, or now with:"
                                                       : "Nothing gets through the VPN. SouthTray resets the connection by itself within about a minute, or now with:"; break;
                case "leftover": actText = left + " openvpn process" + (left == 1 ? "" : "es") + " of earlier attempts still run" + (left == 1 ? "s" : "") + " without control and may carry this PC's traffic. Connecting with OpenVPN also ends " + (left == 1 ? "it." : "them."); break;
                case "setup": actText = "Action needed: press \"Set up reset\" once (one administrator prompt). Without it SouthTray cannot free the network when the VPN gets stuck."; break;
                case "conflict": actText = tray.ResetProblem + ". SouthTray leaves it alone, so it cannot free the network when the VPN gets stuck."; break;
                case "helper": actText = (ExtrasTask.Exists ? "SouthTray's task for NordVPN's extras is older than this SouthTray" : "SouthTray's task for NordVPN's extras is not set up") +
                                         ": " + (tray.Cfg.KeepOff != Extra.None ? NordExtras.Names(tray.Cfg.KeepOff) + " " + (tray.Cfg.KeepOff == Extra.ThreatProtection || tray.Cfg.KeepOff == Extra.DarkWebMonitor || tray.Cfg.KeepOff == Extra.Updater || tray.Cfg.KeepOff == Extra.Analytics ? "is" : "are") + " not kept off until it is set up." : "what SouthTray changed is not given back until it is set up."); break;
                case "extras": actText = "Applied when the VPN is off: " + ExtrasNames(tray.ExtrasOn) + ". Or now, about a minute without VPN:"; break;
                case "tasks": actText = "The reset task works, but should be renewed (one administrator prompt): " + tray.ResetOutdated + "."; break;
                case "update": actText = "NordVPN " + tray.UpdateVersion + " is available (installed: " + NordFeed.Installed + ")."; break;
                case "pipes": actText = "NordVPN's service holds " + tray.Pipes + " leftover connections from earlier app runs. A reset clears them" + (st.Vpn || st.Mesh ? " (VPN and Meshnet go off briefly)." : "."); break;
            }
            string actTip = act == "extras" ? actText + "\nNordVPN's service restarts for it: the VPN is disconnected and connected again." : actText;
            if (actionTips != null && actionTips.GetToolTip(lblAction) != actTip) actionTips.SetToolTip(lblAction, actTip);
            if (act != action)
            {
                action = act;
                btnAction.Text = act == "resetnow" ? "Reset connection now" : act == "leftover" ? "End now" : act == "setup" ? "Set up reset" : act == "conflict" ? "Details" : act == "helper" ? "Set up (administrator)" : act == "extras" ? "Apply now (VPN reconnects)" : act == "tasks" ? "Renew tasks (administrator)" :
                                 act == "update" ? "Update NordVPN to " + tray.UpdateVersion : act == "pipes" ? "Reset connection" : "";
                if (actionTips != null) actionTips.SetToolTip(btnAction, act == "setup" ? "Sets up the reset task with the helper of this SouthTray.\nAsks for administrator rights once. NordVPN's extras are not touched."
                    : act == "helper" ? "Sets up SouthTray's helper and its task for NordVPN's extras.\nAsks for administrator rights once."
                    : act == "tasks" ? "Sets up the tasks again with the helper of this SouthTray and removes the old helper.\nAsks for administrator rights once."
                    : act == "conflict" ? "What the task of that name runs, and what to do about it."
                    : act == "extras" ? "Disconnects the VPN, changes NordVPN's settings (its service restarts), connects again.\nAbout a minute without VPN."
                    : act == "leftover" ? "Ends these openvpn processes; OpenVPN's service takes back their routes.\nTraffic then goes out directly, until you connect again."
                    : act == "update" ? "Downloads NordVPN's installer from its update server, checks its signature and installs it.\nAsks for administrator rights once."
                    : "Restarts NordVPN's service: the tunnel goes, the PC gets its normal network back.");
                bool urgent = act == "setup" || act == "resetnow" || act == "leftover" || act == "conflict";
                actionBox.BackColor = urgent ? Color.FromArgb(255, 241, 204) : SystemColors.ControlLight;
                lblAction.ForeColor = urgent ? Color.FromArgb(130, 60, 0) : SystemColors.ControlText;
                lblAction.Font = urgent ? new Font(Font, FontStyle.Bold) : Font;
            }
            if (lblAction.Text != actText) lblAction.Text = actText;
            actionBox.Visible = act.Length > 0 && !busy; btnAction.Enabled = !busy;
            btnToggle.Text = "Disconnect"; btnToggle.Visible = st.Any || ovpnRunning; btnToggle.Enabled = !busy;
            btnConnect.Text = st.Any ? "Reconnect" : "Connect"; btnConnect.Enabled = !busy && (ovpnMode || Nord.Installed); cbWhere.Enabled = !busy;
            dot.Invalidate();

            filling = true;
            rbNord.Checked = !ovpnMode; rbOvpn.Checked = ovpnMode; rbNord.Enabled = rbOvpn.Enabled = !busy;
            if (!protocolFilled || protocolForOvpn != ovpnMode)
            {   // the choices of the client that connects
                protocolFilled = true; protocolForOvpn = ovpnMode;
                cbProtocol.Items.Clear();
                if (ovpnMode) cbProtocol.Items.AddRange(new object[] { "UDP", "TCP" });
                else foreach (string p in NordExtras.Protocols) cbProtocol.Items.Add(NordExtras.ProtocolName(p));
                if (actionTips != null) actionTips.SetToolTip(cbProtocol, ovpnMode
                    ? "How OpenVPN talks to NordVPN's servers. UDP: faster. TCP (port 443): gets through stricter firewalls.\nWhile connected, OpenVPN connects again with it."
                    : "The protocol of the NordVPN app. Automatic: NordVPN chooses (SouthTray leaves its setting alone).\nSouthTray changes it in NordVPN's settings (its service restarts); while connected it disconnects, changes it and connects again.");
            }
            int pi = ovpnMode ? (tray.Cfg.OvpnTcp ? 1 : 0) : Math.Max(0, Array.IndexOf(NordExtras.Protocols, tray.Cfg.NordProtocol));
            if (cbProtocol.SelectedIndex != pi) cbProtocol.SelectedIndex = pi;
            cbProtocol.Enabled = !busy;
            // the OpenVPN options are always there; with the NordVPN app unticked and grey. Only the boxes show that: the saved
            // choice (tray.Cfg) is not touched - "filling" keeps the handlers from saving - and comes back with OpenVPN.
            if (BoxesFor() != bypassBuiltFor) BuildBypassBoxes();
            rbOnly.Checked = tray.Cfg.OnlyListed; rbExcept.Checked = !tray.Cfg.OnlyListed; rbOnly.Enabled = rbExcept.Enabled = ovpnMode && !busy;
            foreach (CheckBox c in bypassChecks)
            {
                BypassEntry e = tray.Cfg.Bypass.Find(delegate(BypassEntry x) { return x.Name == (string)c.Tag; });
                c.Checked = ovpnMode && e != null && e.Ticked(tray.Cfg.OnlyListed); c.Enabled = ovpnMode;
            }
            // adding and removing work with either client: the list is kept for OpenVPN
            lblBypass.Enabled = lblNoBypass.Enabled = ovpnMode;
            btnAdd.Enabled = !busy; btnRemove.Enabled = !busy && tray.Cfg.Bypass.Count > 0;
            {
                bool inst = envOvpnInstalled, cred = envCred;
                lblOvpn.Text = !inst ? (envOvpnExe ? "OpenVPN " + envOvpnVersion + ": missing " + envOvpnMissing + "." : "OpenVPN is not installed.") : !cred ? "Service credentials missing:" : "OpenVPN " + envOvpnVersion + ";";
                lblOvpn.Enabled = ovpnMode;
                if (actionTips != null && actionTips.GetToolTip(lblOvpn) != lblOvpn.Text) actionTips.SetToolTip(lblOvpn, lblOvpn.Text);
                btnInstall.Text = envOvpnExe ? "Repair OpenVPN" : "Install OpenVPN";
                btnInstall.Visible = !inst; btnInstall.Enabled = btnCred.Enabled = ovpnMode && !busy;
                btnCred.Text = cred ? "Service credentials" : "Enter them";
            }
            chkMesh.Checked = st.Mesh; chkMesh.Enabled = !busy && tray.MeshSetting != null;
            chkClose.Checked = tray.Cfg.CloseNordApp;
            chkThreat.Checked = tray.Cfg.AllowThreat; chkDarkWeb.Checked = tray.Cfg.AllowDarkWeb; chkUpdater.Checked = tray.Cfg.AllowUpdater; chkAnalytics.Checked = tray.Cfg.AllowAnalytics;
            chkThreat.Enabled = chkDarkWeb.Enabled = chkUpdater.Enabled = chkAnalytics.Enabled = !busy;
            chkAuto.Checked = envAutostart;
            filling = false;
            lblSelf.Text = tray.MeshSetting == null ? "not set up in the NordVPN app" : st.Mesh ? "this PC: " + (tray.Cfg.Self.Length > 0 ? tray.Cfg.Self + "  " : "") + st.MeshIp : "off";

            // devices that have an address; the others are only counted
            int without = 0;
            lvPeers.BeginUpdate(); lvPeers.Items.Clear();
            foreach (Peer p in tray.Cfg.Peers)
            {
                if (p.Ip.Length == 0) { without++; continue; }
                string state;
                if (!tray.PeerStates.TryGetValue(p.Ip, out state)) state = st.Mesh ? "checking ..." : "";
                ListViewItem it = new ListViewItem(new string[] { p.Name.Length > 0 ? p.Name : "(" + (p.Os.Length > 0 ? p.Os + " device" : "device") + ")", p.Ip, state });
                it.ToolTipText = (p.Name.Length > 0 ? p.Name + ".nord  " : "") + p.Ip + (p.Os.Length > 0 ? "  (" + p.Os + ")" : "");
                if (state.StartsWith("online")) it.ForeColor = Color.FromArgb(20, 120, 50); else if (state == "no answer" || !st.Mesh) it.ForeColor = SystemColors.GrayText;
                lvPeers.Items.Add(it);
            }
            lvPeers.EndUpdate(); FitColumns();
            lblPeers.Text = tray.Cfg.Peers.Count == 0 ? "No device list yet: it comes from the NordVPN app." : "Device list of " + tray.Cfg.PeersTime + (without > 0 ? "; " + without + " without address." : ".");
            if (actionTips != null && actionTips.GetToolTip(lblPeers) != lblPeers.Text) actionTips.SetToolTip(lblPeers, lblPeers.Text + (without > 0 ? "\nDevices without a Meshnet address are not listed." : ""));
            if (actionTips != null && actionTips.GetToolTip(lblSelf) != lblSelf.Text) actionTips.SetToolTip(lblSelf, lblSelf.Text);
            btnRefresh.Enabled = tray.Cfg.Peers.Count > 0 && st.Mesh;      // greyed, not hidden: the row keeps its height
            string note = tray.MessageNow();
            if (!busy && note.Length == 0 && tray.ExtrasOn.Count > 0 && tray.ExtrasTaskReady && !st.Vpn && !tray.ExtrasSettingsAllowed())
                note = "NordVPN switched on again: " + ExtrasNames(tray.ExtrasOn) + ". SouthTray changes NordVPN's settings at most once a day; change them in the NordVPN app.";
            if (!busy && note.Length == 0 && tray.ExtrasProblem.Length > 0)
                note = "NordVPN's settings cannot be read (" + tray.ExtrasProblem + "): SouthTray changes nothing in them.";
            if (!busy && note.Length == 0 && tray.UpdateProblem.Length > 0)
                note = "The check for NordVPN updates keeps failing (" + tray.UpdateProblem + "). SouthTray tries again; NordVPN's own updater is kept off.";
            string status = busy ? "" : note;
            if (lblStatus.Text != status) { lblStatus.Text = status; if (actionTips != null) actionTips.SetToolTip(lblStatus, status); }
            lblStatus.ForeColor = tray.Message.StartsWith("Connected") || tray.Message.StartsWith("Disconnected") || tray.Message.StartsWith("Meshnet is") || tray.Message.StartsWith("Restored") || tray.Message.StartsWith("OpenVPN 2") || tray.Message.StartsWith("Saved") || tray.Message.StartsWith("No own") || tray.Message.StartsWith("Applied") || tray.Message.StartsWith("Already") ||
                tray.Message.StartsWith("NordVPN's extras:") || tray.Message.StartsWith("NordVPN was updated") || tray.Message.StartsWith("Threat Protection and") || tray.Message.StartsWith("Protocol") ? SystemColors.GrayText : Color.FromArgb(180, 60, 0);
            // the window keeps its size (see the fixed sizes above); should it change anyway (another DPI), keep it in the corner above the tray
            if (Visible) FitInto(Screen.FromControl(this).WorkingArea);
        }
    }

    // asks for the NordVPN service credentials (Nord Account > NordVPN > Set up NordVPN manually > Service credentials)
    sealed class CredentialsForm : Form
    {
        readonly TextBox tbUser = new TextBox(), tbPass = new TextBox();
        public string User { get { return tbUser.Text.Trim(); } }
        public string Password { get { return tbPass.Text.Trim(); } }

        public CredentialsForm(string user)
        {
            Text = "SouthTray - NordVPN service credentials"; Font = new Font("Segoe UI", 9f);
            try { Icon = Icon.ExtractAssociatedIcon(Paths.Self); } catch { }
            AutoScaleDimensions = new SizeF(7f, 15f); AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; MinimizeBox = false; ShowInTaskbar = false; TopMost = true;
            StartPosition = FormStartPosition.CenterScreen; AutoSize = true; AutoSizeMode = AutoSizeMode.GrowAndShrink; Padding = new Padding(12);
            TableLayoutPanel t = new TableLayoutPanel(); t.AutoSize = true; t.ColumnCount = 2; t.Dock = DockStyle.Fill;
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 260f));
            Label info = new Label(); info.AutoSize = true; info.MaximumSize = new Size(360, 0); info.Margin = new Padding(0, 0, 0, 8);
            info.Text = "SouthTray asks for these (not NordVPN, not OpenVPN): OpenVPN needs the service credentials of your Nord account - " +
                        "not your e-mail address and password. You find them in Nord Account > NordVPN > Set up NordVPN manually > Service credentials. " +
                        "SouthTray stores them for your Windows account only (encrypted with DPAPI) and gives them only to the openvpn it started.";
            t.Controls.Add(info, 0, 0); t.SetColumnSpan(info, 2);
            Button link = new Button(); link.Text = "Open Nord Account"; link.AutoSize = true; link.AutoSizeMode = AutoSizeMode.GrowAndShrink; link.Padding = new Padding(6, 0, 6, 0); link.Margin = new Padding(0, 0, 0, 10);
            link.Click += delegate { try { using (Process.Start("https://my.nordaccount.com/dashboard/nordvpn/manual-configuration/")) { } } catch { } };
            t.Controls.Add(link, 0, 1); t.SetColumnSpan(link, 2);
            Label lu = new Label(); lu.Text = "Username"; lu.AutoSize = true; lu.Anchor = AnchorStyles.Left; lu.Margin = new Padding(0, 0, 10, 0);
            Label lp = new Label(); lp.Text = "Password"; lp.AutoSize = true; lp.Anchor = AnchorStyles.Left; lp.Margin = new Padding(0, 0, 10, 0);
            tbUser.Dock = DockStyle.Fill; tbUser.Text = user ?? ""; tbPass.Dock = DockStyle.Fill; tbPass.UseSystemPasswordChar = true;
            t.Controls.Add(lu, 0, 2); t.Controls.Add(tbUser, 1, 2); t.Controls.Add(lp, 0, 3); t.Controls.Add(tbPass, 1, 3);
            FlowLayoutPanel buttons = new FlowLayoutPanel(); buttons.AutoSize = true; buttons.FlowDirection = FlowDirection.RightToLeft; buttons.Dock = DockStyle.Fill; buttons.Margin = new Padding(0, 10, 0, 0);
            Button ok = new Button(); ok.Text = "Save"; ok.DialogResult = DialogResult.OK; ok.AutoSize = true;
            Button cancel = new Button(); cancel.Text = "Cancel"; cancel.DialogResult = DialogResult.Cancel; cancel.AutoSize = true;
            buttons.Controls.Add(cancel); buttons.Controls.Add(ok);
            if (!string.IsNullOrEmpty(user))
            {   // saved ones: they can be deleted here (the caller does it on DialogResult.Abort)
                Button forget = new Button(); forget.Text = "Forget saved credentials"; forget.DialogResult = DialogResult.Abort; forget.AutoSize = true; forget.Margin = new Padding(3, 3, 24, 3);
                buttons.Controls.Add(forget);
            }
            t.Controls.Add(buttons, 0, 4); t.SetColumnSpan(buttons, 2);
            Controls.Add(t);
            AcceptButton = ok; CancelButton = cancel;
            FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                if (DialogResult == DialogResult.OK && (User.Length == 0 || Password.Length == 0)) { e.Cancel = true; MessageBox.Show(this, "Enter both, username and password.", "SouthTray"); }
            };
            Shown += delegate { if (tbUser.Text.Length > 0) tbPass.Focus(); else tbUser.Focus(); };
        }
    }

    // "Remove ..." in the window: the entries of bypass-networks.txt, each with a tick box; the ticked ones are removed
    sealed class BypassRemoveForm : Form
    {
        readonly CheckedListBox list = new CheckedListBox();
        readonly List<string> names = new List<string>();
        public List<string> Chosen
        {
            get { List<string> r = new List<string>(); foreach (int i in list.CheckedIndices) r.Add(names[i]); return r; }
        }

        public BypassRemoveForm(List<BypassEntry> entries, bool only)
        {
            Text = "SouthTray - remove networks"; Font = new Font("Segoe UI", 9f);
            try { Icon = Icon.ExtractAssociatedIcon(Paths.Self); } catch { }
            AutoScaleDimensions = new SizeF(7f, 15f); AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; MinimizeBox = false; ShowInTaskbar = false; TopMost = true;
            StartPosition = FormStartPosition.CenterScreen; AutoSize = true; AutoSizeMode = AutoSizeMode.GrowAndShrink; Padding = new Padding(12);
            TableLayoutPanel t = new TableLayoutPanel(); t.AutoSize = true; t.ColumnCount = 1; t.Dock = DockStyle.Fill;
            Label info = new Label(); info.AutoSize = true; info.MaximumSize = new Size(420, 0); info.Margin = new Padding(0, 0, 0, 8);
            info.Text = "Tick the entries to remove from the list of networks, for both choices of what goes through the tunnel. While " +
                        "OpenVPN is connected, a removed entry that was ticked " + (only ? "goes out directly" : "goes back into the tunnel") + " at once.";
            t.Controls.Add(info);
            list.CheckOnClick = true; list.IntegralHeight = false; list.Size = new Size(420, Math.Min(12, Math.Max(4, entries.Count)) * (Font.Height + 2) + 6);
            list.HorizontalScrollbar = true; list.Margin = new Padding(0, 0, 0, 4);
            foreach (BypassEntry e in entries) { names.Add(e.Name); list.Items.Add(e.Name + "  -  " + e.Details + (e.Ticked(only) ? "" : "  (unticked)")); }
            t.Controls.Add(list);
            FlowLayoutPanel buttons = new FlowLayoutPanel(); buttons.AutoSize = true; buttons.FlowDirection = FlowDirection.RightToLeft; buttons.Dock = DockStyle.Fill; buttons.Margin = new Padding(0, 8, 0, 0);
            Button ok = new Button(); ok.Text = "Remove"; ok.DialogResult = DialogResult.OK; ok.AutoSize = true; ok.Enabled = false;
            Button cancel = new Button(); cancel.Text = "Cancel"; cancel.DialogResult = DialogResult.Cancel; cancel.AutoSize = true;
            Button edit = new Button(); edit.Text = "Edit the file"; edit.AutoSize = true; edit.Margin = new Padding(3, 3, 24, 3);
            edit.Click += delegate
            {   // the window reads the file again when it opens next
                try
                {
                    if (!File.Exists(BypassList.FilePath)) BypassList.Save(entries);
                    using (Process.Start(Path.Combine(Environment.SystemDirectory, "notepad.exe"), "\"" + BypassList.FilePath + "\"")) { }
                    DialogResult = DialogResult.Cancel;
                }
                catch (Exception ex) { MessageBox.Show(this, "The file could not be opened: " + ex.Message, "SouthTray"); }
            };
            buttons.Controls.Add(cancel); buttons.Controls.Add(ok); buttons.Controls.Add(edit);
            t.Controls.Add(buttons);
            Controls.Add(t);
            CancelButton = cancel;
            // the count of ticked entries changes only after ItemCheck: look once the click is handled
            list.ItemCheck += delegate { BeginInvoke((MethodInvoker)delegate { ok.Enabled = list.CheckedIndices.Count > 0; ok.Text = list.CheckedIndices.Count > 1 ? "Remove " + list.CheckedIndices.Count : "Remove"; }); };
        }
    }

    // ------------------------------------------------------------------ the reset task, seen from the tray
    // Everything that needs administrator rights is done by SouthTray-admin.exe, which lies next to SouthTray.exe: "Set up
    // reset" starts it once with administrator rights (UAC). It copies itself to C:\Program Files\WindowsOptimization -
    // a folder only administrators can change, because the task runs that file with administrator rights - and registers
    // the task "\WindowsOptimization\Reset NordVPN connection" with "SouthTray-admin.exe --reset-service". Install-SouthTrayDev.ps1
    // does the same. The task runs as the account that set it up, with its highest rights: that account needs administrator
    // rights. No PowerShell script is involved, so the execution policy of the PC does not matter.
    enum HelperFeature { Extras, Protocol, TunnelCheck, Results }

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
                    if (!p.WaitForExit(timeoutMs)) return "it did not finish within " + (timeoutMs / 60000) + " minutes";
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
        public static volatile bool CheckedOurs;     // the last check found SouthTray's own task (for the offline fallback of Nord.ResetService)
        public static void Check(out bool ready, out string outdated) { string p; Check(out ready, out outdated, out p); }
        public static void Check(out bool ready, out string outdated, out string problem)
        {
            ready = false; outdated = ""; problem = "";
            try
            {
                TaskInfo info = ResetTask.Info;
                ResetKind kind = ResetTask.KindOf(info);
                string me = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
                if (kind == ResetKind.Foreign) problem = "A scheduled task \"" + ResetPaths.TaskPath + "\" exists that SouthTray did not set up (it runs " + (info.Command.Length > 0 ? Path.GetFileName(info.Command) : "something else") + ")";
                else if (kind == ResetKind.Inaccessible) problem = "The scheduled task \"" + ResetPaths.TaskPath + "\" cannot be read (" + info.Problem + ")";
                ready = kind == ResetKind.Admin || kind == ResetKind.LegacyCopy || kind == ResetKind.LegacyScript;
                CheckedOurs = ready;
                if (kind == ResetKind.LegacyCopy) outdated = "it runs NordTray-reset.exe, a copy of an older version";
                else if (kind == ResetKind.LegacyScript) outdated = "it runs Reset-NordVpnService.ps1 (set up by an older installer)";
                else if (kind == ResetKind.Admin)
                {
                    string v = "";
                    try { v = FileVersionInfo.GetVersionInfo(ResetTask.OldIn(info) ? OldNames.AdminExe : ResetPaths.AdminExe).FileVersion ?? ""; } catch { }
                    if (v.Length == 0) { ready = false; CheckedOurs = false; }      // the task is there, but the file it runs is not
                    else if (!info.For(me)) outdated = "it is set up for another Windows account";
                    else if (ResetTask.OldIn(info)) outdated = "it was set up by NordTray, as SouthTray was called before";
                    else if (!ResetTask.TakesId(info)) outdated = "it was set up by an older version";
                }
            }
            catch { }
        }

        // What the installed helper can do (AppInfo.HelperLevel): since 1.8 its product version says so ("helper-level 4").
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
        public static bool HelperKnows(HelperFeature f)
        {
            int need = f == HelperFeature.Extras ? 1 : f == HelperFeature.Protocol ? 2 : f == HelperFeature.TunnelCheck ? 3 : 4;
            return HelperLevel() >= need;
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
            List<string> done = new List<string>();
            int me = Process.GetCurrentProcess().Id, session = Process.GetCurrentProcess().SessionId;
            // only this copy, in this sign-in: another copy or another user's SouthTray is not ended
            foreach (Process p in Process.GetProcessesByName("SouthTray"))
            {
                try { if (p.Id != me && p.SessionId == session && ResetPaths.SamePath(p.MainModule.FileName, Paths.Self)) { p.Kill(); p.WaitForExit(3000); done.Add("SouthTray ended"); } } catch { } finally { p.Dispose(); }
            }
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                {
                    string v = k == null ? null : k.GetValue("SouthTray") as string;
                    if (v != null && v.IndexOf(Paths.Self, StringComparison.OrdinalIgnoreCase) >= 0) { k.DeleteValue("SouthTray", false); done.Add("SouthTray no longer starts with Windows"); }
                }
            }
            catch (Exception ex) { done.Add("autostart entry not removed: " + ex.Message); }
            ResetKind kind = ResetTask.Kind;
            if (kind == ResetKind.Admin || kind == ResetKind.LegacyCopy || kind == ResetKind.LegacyScript || File.Exists(ResetPaths.InstalledHelper) || File.Exists(ResetPaths.LegacyExe))
            {
                int code;
                string problem = Request("--remove-reset", 300000, out code);
                done.Add(problem.Length == 0 ? "SouthTray's tasks removed, NordVPN's extras given back, its helper in " + ResetPaths.Dir + " removed" :
                         code == 7 ? "Tasks removed, but not everything SouthTray changed in NordVPN could be given back now (its settings change only while the VPN is off). The helper and its record stay: disconnect the VPN and run --uninstall again." :
                         "NOT removed: " + problem);
            }
            if (OpenVpn.Running) done.Add("openvpn still runs (a VPN connected with OpenVPN): it was left alone; disconnect it in SouthTray first, or end it in Task Manager.");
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
                foreach (string f in Directory.GetFiles(Paths.Home))
                {
                    string n = Path.GetFileName(f);
                    bool own = Regex.IsMatch(n, "^((Nord|South)Tray\\.exe|(Nord|South)Tray-admin\\.exe|settings\\.txt(\\.new)?|bypass-networks\\.txt(\\.new)?|bypass-networks-default\\.txt|(Nord|South)Tray\\.log.*|nordvpn-load-.*\\.txt|README\\.txt|LICENSE\\.txt|(Nord|South)Tray-codesign\\.cer|(Nord|South)Tray\\.cat|(nord|south)tray-dump.*\\.txt)$", RegexOptions.IgnoreCase);
                    (own ? mine : other).Add(n);
                }
                foreach (string d in Directory.GetDirectories(Paths.Home)) (Path.GetFileName(d).Equals("openvpn", StringComparison.OrdinalIgnoreCase) ? mine : other).Add(Path.GetFileName(d) + "\\");
            }
            catch { }
            if (other.Count == 0) return "SouthTray's settings and log are in " + Paths.Home + ": nothing else is in that folder, delete it to remove the rest.";
            return "SouthTray's files in " + Paths.Home + " (the folder holds other files too - keep those): " + string.Join(", ", mine.ToArray()) + ".";
        }
    }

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

            //   --uninstall              undo everything this exe set up on this PC (asks for administrator rights if needed)
            // What needs administrator rights is done by SouthTray-admin.exe (see ResetSetup).
            if (args.Length >= 1 && args[0] == "--uninstall") { Application.EnableVisualStyles(); return ResetSetup.Uninstall(); }

            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);

            // Without the tray icon:  --dump <file>   what the tool sees
            //                         (to share: device names and addresses, user and PC names left out; --dump <file> --full keeps them)
        //                         --do connect[:group:<country>|:quick] | disconnect | mesh:on | mesh:off | reset   one operation
            //                         (and ovpn-connect, ovpn-disconnect, ovpn-bypass:<list>, ovpn-only:<list>, ovpn-config: see Do)
            // Only in a test build (Build-SouthTrayPortable.ps1 -TestHooks):
            //                         --render <file.png>   picture of the window and the icons
            //                         --idle-test           the window's closing by itself
            //                         --do cancel-test | start-app | ovpn-authtest
            TakeOver.Settings();
            if (args.Length >= 2 && args[0] == "--dump") return Dump(args[1], args.Length >= 3 && args[2] == "--full");
            if (args.Length >= 2 && args[0] == "--do") return Do(args[1]);
#if TESTHOOKS
            if (args.Length >= 2 && args[0] == "--render") { using (Tray t = new Tray()) t.RenderPanel(args[1]); return 0; }
            if (args.Length >= 1 && args[0] == "--idle-test") { using (Tray t = new Tray()) t.IdleTest(); return 0; }
            if (args.Length >= 3 && args[0] == "--render-analysis") { AnalysisForm.RenderTest(args[1], int.Parse(args[2]), Paths.Home); return 0; }
#endif

            bool first;
            using (Mutex m = new Mutex(true, OldNames.InstanceLock, out first))
            {
                if (!first)
                {   // Already running (it starts with Windows): ask that one to open its window. This is what a shortcut does.
                    try { AllowSetForegroundWindow(-1); using (EventWaitHandle e = EventWaitHandle.OpenExisting(ShowEvent)) e.Set(); } catch { }
                    return 0;
                }
                Application.ThreadException += delegate(object s, ThreadExceptionEventArgs e) { Log.Write("error: " + e.Exception); };
                TakeOver.Autostart();
                using (EventWaitHandle show = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEvent))
                {
                    Tray tray = new Tray();
                    ThreadPool.RegisterWaitForSingleObject(show, delegate { tray.OpenWindow(); }, null, -1, false);
                    Application.Run(tray);
                }
            }
            return 0;
        }
        const string ShowEvent = OldNames.ShowEvent;
        [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int processId);

        static int Do(string what)
        {
            Ops ops = new Ops(); ops.Cfg = Settings.Load();
            ops.Progress = delegate(string text) { Log.Write("  " + text); };
            bool owned = false;
            try
            {
                // the tray (its actions and its app check) must not work on the NordVPN app at the same time
                owned = Nord.TakeAppControl(0);
                if (!owned) { Log.Write("--do " + what + ": waiting for the tray to finish what it is doing"); owned = Nord.TakeAppControl(10 * 60000); }
                if (!owned) throw new Exception("another SouthTray action has been running for 10 minutes");
                string[] p = what.Split(':');
                if (p[0] == "connect")
                {
                    Target t = p.Length == 1 ? ops.Cfg.Last : Target.Parse(string.Join("|", p, 1, p.Length - 1));
                    if (p.Length > 1 && p[1] == "quick") t = new Target();
                    ops.Connect(t); ops.Cfg.WantVpn = true; ops.Cfg.Save();
                }
                else if (p[0] == "disconnect") { ops.Disconnect(); ops.Cfg.WantVpn = false; ops.Cfg.Save(); }
                else if (p[0] == "mesh" && p.Length == 2 && (p[1] == "on" || p[1] == "off")) ops.Meshnet(p[1] == "on");
                else if (p[0] == "reset") { bool back = ops.RecoverNetwork("Reset requested."); Log.Write("  " + ops.Result + (back ? Ops.VpnNow(Nord.GetState()) : "")); return back ? 0 : 1; }
#if TESTHOOKS
                else if (p[0] == "cancel-test") ops.CancelTest();
                else if (p[0] == "start-app") ops.StartAppOnly();
                else if (p[0] == "ovpn-authtest") ops.OpenVpnAuthTest();
#endif
                else if (p[0] == "ovpn-connect")
                {
                    Target t = p.Length == 1 ? ops.Cfg.Last : p[1] == "quick" ? new Target() : Target.Parse(string.Join("|", p, 1, p.Length - 1));
                    ops.ConnectOpenVpn(t); ops.Cfg.WantVpn = true; ops.Cfg.Save();
                }
                else if (p[0] == "ovpn-disconnect") { OpenVpn.Attach(ops.Cfg); ops.DisconnectOpenVpn(); ops.Cfg.WantVpn = false; ops.Cfg.Save(); }
                else if (p[0] == "ovpn-bypass" || p[0] == "ovpn-only")
                {   // ovpn-bypass:<name>,<name> (or "none"): everything through the tunnel except these entries of
                    // bypass-networks.txt; ovpn-only:<name>,<name>: only these entries (names as in the window, case does
                    // not matter) - what the choice and the tick boxes do. The tray must not run (it holds the management connection).
                    string arg = p.Length > 1 ? string.Join(":", p, 1, p.Length - 1).Trim() : "none";
                    List<string> want = new List<string>();
                    if (!arg.Equals("none", StringComparison.OrdinalIgnoreCase))
                        foreach (string n in arg.Split(',')) if (n.Trim().Length > 0) want.Add(n.Trim());
                    foreach (string n in want)
                        if (!ops.Cfg.Bypass.Exists(delegate(BypassEntry e) { return string.Equals(e.Name, n, StringComparison.OrdinalIgnoreCase); }))
                            throw new Exception("bypass-networks.txt has no entry \"" + n + "\"; it has: " + (ops.Cfg.Bypass.Count == 0 ? "none" : string.Join(", ", ops.Cfg.Bypass.ConvertAll(delegate(BypassEntry e) { return e.Name; }).ToArray())));
                    bool only = p[0] == "ovpn-only";
                    foreach (BypassEntry e in ops.Cfg.Bypass) e.Tick(only, want.Exists(delegate(string n) { return string.Equals(e.Name, n, StringComparison.OrdinalIgnoreCase); }));
                    ops.Cfg.OnlyListed = only; ops.Cfg.Save(); ops.Cfg.SaveBypass();
                    OpenVpn.Attach(ops.Cfg);
                    ops.ApplyOpenVpnBypass();
                }
                else if (p[0] == "ovpn-config")
                {   // writes the config for the first recommended server, without connecting
                    Target t = p.Length == 1 ? ops.Cfg.Last : p[1] == "quick" ? new Target() : Target.Parse(string.Join("|", p, 1, p.Length - 1));
                    List<OvpnServer> s = OpenVpn.Recommend(t, 1, ops.Cfg.OvpnTcp);
                    Log.Write("--do ovpn-config: " + OpenVpn.WriteConfig(s[0], ops.Cfg) + " for " + s[0].Name);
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
            try
            {
                sb.AppendLine(full ? "SouthTray diagnostics (full: device names and addresses, user and PC names included)" : "SouthTray diagnostics (for sharing: device names and addresses, user and PC names left out; --full keeps them)");
                Ops ops = new Ops(); ops.Cfg = Settings.Load();
                NetState st = Nord.GetState();
                st.Route = Nord.Route();
                bool win; DateTime started; bool app = Nord.AppRunning(out win, out started);
                sb.AppendLine("SouthTray         : " + Paths.Self + (Paths.Portable ? "  (portable)" : "  (installed)") + ";  settings and log in " + Paths.Home);
                sb.AppendLine("NordVPN.exe      : " + (Nord.Installed ? Paths.NordExe : "not found"));
                sb.AppendLine("app running      : " + app + (app ? "  window open: " + win + "  since " + started.ToString("HH:mm:ss") : ""));
                sb.AppendLine("adapter present  : " + st.Adapter);
                sb.AppendLine("VPN connected    : " + st.Vpn + ";  route to the internet: " + (st.Route == 1 ? "into a VPN adapter" : st.Route == 2 ? "through another adapter" : "not known"));
                sb.AppendLine("Meshnet on       : " + st.Mesh + (st.MeshIp.Length > 0 && full ? "  (" + st.MeshIp + ")" : ""));
                bool? ms = Nord.MeshSetting();
                sb.AppendLine("Meshnet setting  : " + (ms == null ? "none" : ms.Value.ToString()));
                sb.AppendLine("last target      : " + ops.Cfg.Last.Label + "  [" + ops.Cfg.Last + "]");
                Stopwatch sw = Stopwatch.StartNew(); CountryList l = ops.Countries();
                sb.AppendLine("countries        : " + l.Countries.Count + ", read in " + sw.ElapsedMilliseconds + " ms" + (l.Countries.Count > 0 ? "; first " + l.Countries[0] + ", last " + l.Countries[l.Countries.Count - 1] + "; Germany listed: " + l.Countries.Contains("Germany") : ""));
                List<Nord.AppEvent> ev = Nord.AppStates(DateTime.Now.AddMinutes(-30));
                sb.AppendLine("app reports      : " + (ev.Count == 0 ? "nothing in the last 30 minutes" : ev[ev.Count - 1].State + " at " + ev[ev.Count - 1].When.ToString("yyyy-MM-dd HH:mm:ss") + " (" + ev.Count + " state lines)"));
                List<Nord.AppEvent> all = Nord.AppStates(DateTime.MinValue);
                sb.AppendLine("app log, recent  : " + all.Count + " state lines" + (all.Count > 0 ? ", " + all[0].When.ToString("yyyy-MM-dd HH:mm:ss") + " to " + all[all.Count - 1].When.ToString("yyyy-MM-dd HH:mm:ss") + " (" + all[all.Count - 1].State + ")" : ""));
                bool resetReady; string resetOutdated, resetProblem; ResetSetup.Check(out resetReady, out resetOutdated, out resetProblem);
                sb.AppendLine("traffic passes   : " + Nord.Probe() + ";  local network answers: " + Nord.LocalNetworkUp());
                sb.AppendLine("reset task       : " + ResetTask.Kind + (resetReady ? ", ready" : ", NOT ready") + (resetOutdated.Length > 0 ? "; " + resetOutdated : "") + (resetProblem.Length > 0 ? "; " + resetProblem : "") + ";  helper " + ResetSetup.HelperText());
                string tpState, updState;
                NordExtras.ServiceOn(NordExtras.TpService, out tpState); NordExtras.ServiceOn(NordExtras.Updater, out updState);
                List<string> extrasOn = NordExtras.SwitchesOn(Extra.All);
                string unreadable; NordExtras.SwitchesOn(Extra.All, out unreadable);
                sb.AppendLine("NordVPN extras   : kept off: " + (ops.Cfg.KeepOff == Extra.None ? "none (left alone)" : NordExtras.Names(ops.Cfg.KeepOff)) + ";  task " + (ExtrasTask.Exists ? (ExtrasTask.TakesWishes ? "ready" : "not usable (not SouthTray's, or older)") : "not set up") + (unreadable.Length > 0 ? ";  settings NOT readable: " + unreadable : ""));
                sb.AppendLine("  data consent   : " + NordExtras.ConsentName(NordExtras.Consent) + " (" + NordExtras.Consent + ")");
                sb.AppendLine("  protocol       : NordVPN app " + NordExtras.ConnectionProtocol + " (SouthTray: " + NordExtras.ProtocolName(ops.Cfg.NordProtocol) + (NordExtras.ProtocolPending(ops.Cfg.NordProtocol) ? ", to be applied" : "") + "), OpenVPN client " + (ops.Cfg.OvpnTcp ? "TCP" : "UDP"));
                sb.AppendLine("  services       : Threat Protection " + tpState + ";  updater " + updState + ";  disabled by SouthTray: " + string.Join(", ", new List<string>(NordExtras.DisabledBySouthTray().Keys).ToArray()));
                sb.AppendLine("  switches on    : " + (extrasOn.Count == 0 ? "none" : string.Join(", ", extrasOn.ToArray())) + "   (" + NordExtras.SettingsFiles(false).Length + " settings file(s))");
                try { string inst; NordFeed.Release r = NordFeed.Newer(out inst); sb.AppendLine("NordVPN update   : installed " + inst + ", " + (r == null ? "the newest" : r.Version + " available")); }
                catch (Exception ex) { sb.AppendLine("NordVPN update   : check failed: " + ex.Message); }
                sb.AppendLine("services         : nordvpn-service pid " + ServiceApi.ServicePid("nordvpn-service") + ", " + OpenVpnSetup.ServiceName + " pid " + ServiceApi.ServicePid(OpenVpnSetup.ServiceName) + ";  administrator account: " + ResetSetup.AdminMember());
                sb.AppendLine("bypass networks  : " + ops.Cfg.Bypass.Count + " in bypass-networks.txt, " + OpenVpn.Ticked(ops.Cfg).Count + " ticked for \"" + (ops.Cfg.OnlyListed ? "only these through the tunnel" : "everything except these through the tunnel") + "\"" +
                              (full ? ": " + string.Join("; ", OpenVpn.Ticked(ops.Cfg).ConvertAll(delegate(BypassEntry e) { return e.Name + " " + e.Details; }).ToArray()) : "") +
                              (ops.Cfg.BypassProblem.Length > 0 ? ";  not understood: " + (full ? ops.Cfg.BypassProblem : "some lines") : ""));
                sb.AppendLine("openvpn          : " + OpenVpn.CountLeftovers() + " process(es) left behind, not under SouthTray's control");
                List<Peer> peers; string self; DateTime when;
                bool map = Nord.ReadMeshMap(out peers, out self, out when);
                sb.AppendLine("device list      : " + (map ? peers.Count + " devices, from " + when.ToString("yyyy-MM-dd HH:mm:ss") + (full ? ", this PC: " + self + " = " + Nord.DeviceName(self) : "") : "none in the app's log"));
                int n = 0;
                foreach (Peer p in peers) { n++; sb.AppendLine("  " + (full ? (p.Ip.Length > 0 ? Nord.DeviceName(p.Ip) : "").PadRight(28) + p.Ip.PadRight(18) : ("device " + n).PadRight(28) + (p.Ip.Length > 0 ? "100.x.x.x" : "").PadRight(18)) + p.Os); }
                // NordVPN's address service only when the location lookup is on (settings.txt: lookup=1)
                if (!ops.Cfg.Lookup) sb.AppendLine("location lookup  : off (lookup=0) - not asked");
                else
                {
                    try { Insights i = Nord.GetInsights(); sb.AppendLine("location lookup  : protected " + i.Protected + ", " + i.City + ", " + i.Country); }
                    catch (Exception ex) { sb.AppendLine("location lookup  : failed: " + ex.Message); }
                }
                using (Process me = Process.GetCurrentProcess()) sb.AppendLine("this process     : " + (me.WorkingSet64 / 1048576) + " MB working set, " + (me.PrivateMemorySize64 / 1048576) + " MB private");
            }
            catch (Exception ex) { sb.AppendLine("ERROR: " + ex); }
            File.WriteAllText(file, full ? sb.ToString() : Redact.Text(sb.ToString()));
            return 0;
        }
    }
}
