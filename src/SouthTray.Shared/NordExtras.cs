using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace SouthTray
{
    // NordVPN's extras: what the app adds besides the VPN and Meshnet. Each one can be kept off by SouthTray.
    [Flags] enum Extra { None = 0, ThreatProtection = 1, DarkWebMonitor = 2, Updater = 4, Analytics = 8, All = 15 }

    //   Threat Protection (web protection with all its categories, file and download protection, the scanners, email
    //   protection, ad and tracker blocking; also CyberSec, the older Threat Protection Lite): the Windows service
    //   nordsec-threatprotection-service with its child process, and switches in NordVPN's settings
    //   Dark Web Monitor (also "Pro"): switches in NordVPN's settings; no process of its own (Nord's servers watch, the
    //   app shows the alerts)
    //   NordVPN's updater: the service NordUpdaterService; while it is off, SouthTray looks for updates itself (NordFeed)
    //   Analytics (telemetry): the data consent that the app and the service read at their start from
    //   HKLM\SOFTWARE\NordSec\InstalledProducts\NordVPN\DataConsentV2, value Consent (DWORD). NordVPN's own values:
    //   Undefined=0, EssentialOnly=1, All=2, Analytics=3, Advertising=4. Kept off = EssentialOnly, what the most restrictive
    //   choice in the app stores: its telemetry library (libmoose) then sends only the events NordVPN marks as essential.
    // The switches are in C:\ProgramData\NordVPN\settings\<8 hex digits>.json (and a .bak copy), which nordvpn-service
    // writes and keeps in memory: changed only while that service is stopped (SouthTray-admin.exe --extras).
    // Layout (NordVPN 8.16/8.17): one object "SettingsDto" holds every switch as a true/false member and the protocol as
    // "ConnectionProtocol", "VpnProtocol" and "ConnectionQuery"/"Protocol". SouthTray reads and changes exactly those
    // members, and only in a file of that layout from a NordVPN 8.x ("LastRunAppVersion"); another layout counts as
    // "cannot read / apply" and nothing is changed. Undocumented: a NordVPN update can rename or move them.
    static partial class NordExtras
    {
        public const string TpService = "nordsec-threatprotection-service", Updater = "NordUpdaterService";
        public static readonly string[] TpProcesses = { "nordsec-threatprotection-service", "nordsec-threatprotection-service-app" };
        public const string UpdaterProcess = "NordUpdateService";
#if OFFLINE_TESTS
        public static readonly string SettingsDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "profiles");
#else
        public static readonly string SettingsDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NordVPN\\settings");
#endif
        const string Root = "SettingsDto/";
        // the switches of each extra: true/false members of SettingsDto with these names. Not VPN, Meshnet, Kill Switch,
        // split tunnelling or protocols; not the "...EnabledOnFirstTimeUse" markers or pop-up flags.
        static readonly Regex ThreatKey = new Regex("^(ThreatProtection\\w*Enabled|FileProtectionEnabled|FilesDeepScanEnabled|WebProtection\\w*Enabled|EmailProtection\\w*CategoryEnabled|CyberSec)$");
        static readonly Regex DarkWebKey = new Regex("^\\w*DarkWebMonitor\\w*Enabled$");
        static bool IsSwitch(string key, Extra which)
        {
            return ((which & Extra.ThreatProtection) != 0 && ThreatKey.IsMatch(key)) || ((which & Extra.DarkWebMonitor) != 0 && DarkWebKey.IsMatch(key));
        }

        // what the tray asks the task for: "tp=0,dwm=0,upd=1,ana=0,vp=a,id=0123abcd" (0: keep it off, 1: it may run; vp: the
        // protocol of the NordVPN app, see Protocols; id: the request, see RequestId)
        // protocol: null leaves NordVPN's protocol alone and sends no "vp=" - which helpers from before the protocol
        // choice do not understand, so SouthTray sends it only when the protocol is to change. id: only to a helper of
        // level 4 (null: none).
        public static string Wishes(Extra off, string protocol, string id, bool allowSettings = true)
        {
            return "tp=" + ((off & Extra.ThreatProtection) != 0 ? "0" : "1") + ",dwm=" + ((off & Extra.DarkWebMonitor) != 0 ? "0" : "1") +
                   ",upd=" + ((off & Extra.Updater) != 0 ? "0" : "1") + ",ana=" + ((off & Extra.Analytics) != 0 ? "0" : "1") + (protocol != null ? ",vp=" + ProtocolCode(protocol) : "") +
                   (allowSettings ? "" : ",settings=0") + (RequestId.Valid(id) ? ",id=" + id : "");
        }
        public static bool ParseWishes(string text, out Extra off, out Extra on, out string protocol, out string id)
        {
            bool allowSettings;
            return ParseWishes(text, out off, out on, out protocol, out id, out allowSettings);
        }
        public static bool ParseWishes(string text, out Extra off, out Extra on, out string protocol, out string id, out bool allowSettings)
        {
            off = Extra.None; on = Extra.None; protocol = null; id = null;          // no "vp=": leave the protocol alone
            allowSettings = true;
            if (text == null || !Regex.IsMatch(text, "^(tp|dwm|upd|ana)=[01](,(tp|dwm|upd|ana)=[01]){0,3}(,vp=(a|nl|ou|ot))?(,settings=0)?(,id=[0-9a-f]{8})?$")) return false;
            foreach (string part in text.Split(','))
            {
                if (part == "settings=0") { allowSettings = false; continue; }
                if (part.StartsWith("vp=")) { protocol = ProtocolFromCode(part.Substring(3)); continue; }
                if (part.StartsWith("id=")) { id = part.Substring(3); continue; }
                Extra e = part.StartsWith("tp") ? Extra.ThreatProtection : part.StartsWith("dwm") ? Extra.DarkWebMonitor : part.StartsWith("upd") ? Extra.Updater : Extra.Analytics;
                if (((off | on) & e) != 0) return false;
                if (part.EndsWith("0")) off |= e; else on |= e;
            }
            return allowSettings || protocol == null;
        }
        public static string Names(Extra e)
        {
            List<string> r = new List<string>();
            if ((e & Extra.ThreatProtection) != 0) r.Add("Threat Protection");
            if ((e & Extra.DarkWebMonitor) != 0) r.Add("Dark Web Monitor");
            if ((e & Extra.Updater) != 0) r.Add("NordVPN's updater");
            if ((e & Extra.Analytics) != 0) r.Add("Analytics");
            return string.Join(", ", r.ToArray());
        }

        public static string[] SettingsFiles(bool withBackups)
        {
            List<string> r = new List<string>();
            try
            {
                foreach (string f in Directory.GetFiles(SettingsDir))
                    if (Regex.IsMatch(Path.GetFileName(f), "^[0-9A-Fa-f]{8}\\.json" + (withBackups ? "(\\.bak)?" : "") + "$")) r.Add(f);
            }
            catch { }
            r.Sort(StringComparer.OrdinalIgnoreCase);
            return r.ToArray();
        }

        // one settings file, read and checked: its bytes, the text without byte order mark, and where each value is
        internal sealed class SettingsFile
        {
            public string Path = "", Text = "", Problem = "";
            public byte[] Raw = new byte[0];
            public int Bom;
            public Dictionary<string, JsonSpan> Values = new Dictionary<string, JsonSpan>(StringComparer.Ordinal);
            public bool Ok { get { return Problem.Length == 0; } }
            public JsonSpan Get(string path) { JsonSpan s; return Values.TryGetValue(path, out s) ? s : null; }
        }
        static SettingsFile Load(string file)
        {
            SettingsFile f = new SettingsFile(); f.Path = file;
            try
            {
                f.Raw = File.ReadAllBytes(file);
                f.Bom = f.Raw.Length >= 3 && f.Raw[0] == 0xEF && f.Raw[1] == 0xBB && f.Raw[2] == 0xBF ? 3 : 0;
                f.Text = new UTF8Encoding(false, true).GetString(f.Raw, f.Bom, f.Raw.Length - f.Bom);
                foreach (JsonSpan s in JsonScan.Scan(f.Text))
                {
                    if (f.Values.ContainsKey(s.Path) && s.Path.StartsWith(Root) && !s.Path.Contains("[]"))
                        throw new FormatException("Duplicate settings member " + s.Path);
                    if (s.Path == "SettingsDto" && f.Values.ContainsKey(s.Path)) throw new FormatException("Duplicate SettingsDto");
                    f.Values[s.Path] = s;
                }
                JsonSpan root = f.Get("SettingsDto"), version = f.Get(Root + "LastRunAppVersion");
                if (root == null || root.Kind != 'o') f.Problem = "no \"SettingsDto\" object (a layout SouthTray does not know)";
                else if (version != null && version.Kind == 's' && version.Text.Length > 0 && !version.Text.StartsWith("8.")) f.Problem = "written by NordVPN " + version.Text + " (SouthTray knows the layout of 8.x)";
            }
            catch (Exception ex) { f.Problem = "not readable: " + ex.Message; }
            return f;
        }

        // the switches of these extras that are on (readable without administrator rights). problem: "" when every
        // settings file could be read and has the known layout; otherwise why not - then the list says nothing.
        public static List<string> SwitchesOn(Extra which, out string problem)
        {
            List<string> r = new List<string>(); problem = "";
            string[] files = SettingsFiles(false);
            if (files.Length == 0) { problem = "no settings file in " + SettingsDir; return r; }
            if ((which & (Extra.ThreatProtection | Extra.DarkWebMonitor)) == 0) return r;
            foreach (string file in files)
            {
                SettingsFile f = Load(file);
                if (!f.Ok) { problem = System.IO.Path.GetFileName(file) + ": " + f.Problem; continue; }
                foreach (JsonSpan s in f.Values.Values)
                {
                    if (!s.Path.StartsWith(Root) || s.Path.IndexOf('/', Root.Length) >= 0 || s.Kind != 'b' || s.Text != "true") continue;
                    string key = s.Path.Substring(Root.Length);
                    if (IsSwitch(key, which) && !r.Contains(key)) r.Add(key);
                }
            }
            r.Sort(StringComparer.Ordinal);
            return r;
        }
        public static List<string> SwitchesOn(Extra which) { string p; return SwitchesOn(which, out p); }
        // which extras these switches belong to
        public static Extra Of(IEnumerable<string> switches)
        {
            Extra e = Extra.None;
            foreach (string s in switches) e |= DarkWebKey.IsMatch(s) ? Extra.DarkWebMonitor : ThreatKey.IsMatch(s) ? Extra.ThreatProtection : Extra.None;
            return e;
        }

        // ---- the protocol of the NordVPN app: "auto" (NordVPN's choice; SouthTray leaves the setting alone), "nordlynx",
        // "openvpn_udp", "openvpn_tcp". NordVPN keeps it in the same settings file (NordVpn.Core's enums, written in
        // camelCase): "ConnectionProtocol" (Auto, Nordlynx_Udp, Openvpn_Udp_XorUdp, Openvpn_Tcp_XorTcp), and the protocol of
        // the connection itself, "VpnProtocol" and "Protocol" of "ConnectionQuery" (NordLynxUdp, Udp, Tcp).
        public static readonly string[] Protocols = { "auto", "nordlynx", "openvpn_udp", "openvpn_tcp" };
        public static string ProtocolName(string p)
        {
            return p == "nordlynx" ? "NordLynx" : p == "openvpn_udp" ? "OpenVPN UDP" : p == "openvpn_tcp" ? "OpenVPN TCP" : "Automatic (NordVPN's choice)";
        }
        static string ProtocolCode(string p) { return p == "nordlynx" ? "nl" : p == "openvpn_udp" ? "ou" : p == "openvpn_tcp" ? "ot" : "a"; }
        static string ProtocolFromCode(string c) { return c == "nl" ? "nordlynx" : c == "ou" ? "openvpn_udp" : c == "ot" ? "openvpn_tcp" : "auto"; }
        static string ConnectionValue(string p) { return p == "nordlynx" ? "nordlynx_Udp" : p == "openvpn_udp" ? "openvpn_Udp_XorUdp" : p == "openvpn_tcp" ? "openvpn_Tcp_XorTcp" : "auto"; }
        static string VpnValue(string p) { return p == "nordlynx" ? "nordLynxUdp" : p == "openvpn_udp" ? "udp" : p == "openvpn_tcp" ? "tcp" : null; }
        public const string ProtocolKey = "protocol";       // in the state file: SouthTray changed the protocol (to give "auto" back)
        public const string ProtocolBeforeKey = "protocolbefore";     // ... and what it was before (index into Protocols)
        // the current setting as one of Protocols (-1: something SouthTray does not know)
        public static string ProtocolFromValue(string value)
        {
            foreach (string protocol in Protocols)
                if (string.Equals(value, ConnectionValue(protocol), StringComparison.OrdinalIgnoreCase)) return protocol;
            return "auto";
        }

        static string FirstValue(string path)
        {
            foreach (string file in SettingsFiles(false))
            {
                SettingsFile f = Load(file);
                JsonSpan s = f.Ok ? f.Get(path) : null;
                if (s != null && s.Kind == 's') return s.Text;
            }
            return "";
        }
        // NordVPN's setting as it is ("" when not found)
        public static string ConnectionProtocol { get { return FirstValue(Root + "ConnectionProtocol"); } }
        // the protocol of NordVPN's last (or current) connection: "nordLynxUdp", "udp", "tcp" ("" when not found)
        public static string LastVpnProtocol { get { return FirstValue(Root + "VpnProtocol"); } }
        public static bool ProtocolIs(string wanted)
        {
            bool found = false;
            foreach (string file in SettingsFiles(false))
            {
                SettingsFile f = Load(file);
                if (!f.Ok) return false;
                JsonSpan conn = f.Get(Root + "ConnectionProtocol");
                if (conn == null || conn.Kind != 's' || !string.Equals(conn.Text, ConnectionValue(wanted), StringComparison.OrdinalIgnoreCase)) return false;
                found = true;
                if (wanted != "auto")
                {
                    foreach (string field in new string[] { "VpnProtocol", "ConnectionQuery/Protocol" })
                    {
                        JsonSpan value = f.Get(Root + field);
                        if (value != null && (value.Kind != 's' || value.Text != VpnValue(wanted))) return false;
                    }
                }
            }
            return found;
        }
        public static bool ProtocolPending(string wanted)
        {
            if (wanted != "auto") return ConnectionProtocol.Length > 0 && !ProtocolIs(wanted);
            try { return new ProfileJournal().HasProtocol || State().ContainsKey(ProtocolKey); }
            catch { return true; } // the helper reports an unreadable journal before editing
        }

        // Changes NordVPN's settings (administrator rights, nordvpn-service stopped): these switches to the value, and the
        // protocol (null: unchanged), in every settings file and its backup copy. One transaction: every file is read and
        // checked first (an unknown layout or an unreadable file: nothing is changed), the new texts are checked again,
        // the files from before are saved to ResetPaths.SettingsBackup, and only then are the files replaced, one after
        // another; if one replacement fails, the files already replaced get their old bytes back. Only the values change;
        // every other byte of each file stays as it was. Returns the number of values changed; originals: the bytes
        // from before of each file that changed (for an undo).
        public static int Edit(ICollection<string> toFalse, ICollection<string> toTrue, string protocol, ProfileJournal journal, out Dictionary<string, byte[]> originals)
        {
            originals = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
            string[] files = SettingsFiles(true);
            if (files.Length == 0) throw new Exception("no settings file in " + SettingsDir);
            string conn = protocol == null || protocol == "auto" ? null : ConnectionValue(protocol), vpn = protocol == null ? null : VpnValue(protocol);
            Dictionary<string, byte[]> after = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
            int changed = 0;
            foreach (string file in files)
            {
                SettingsFile f = Load(file);
                if (!f.Ok) throw new Exception(System.IO.Path.GetFileName(file) + ": " + f.Problem + " - nothing changed");
                List<KeyValuePair<JsonSpan, string>> edits = new List<KeyValuePair<JsonSpan, string>>();
                foreach (string key in toFalse) { JsonSpan s = f.Get(Root + key); if (s != null && s.Kind == 'b' && s.Text != "false") edits.Add(new KeyValuePair<JsonSpan, string>(s, "false")); }
                if (conn != null) Want(f, Root + "ConnectionProtocol", conn, edits);
                if (vpn != null) { Want(f, Root + "VpnProtocol", vpn, edits); Want(f, Root + "ConnectionQuery/Protocol", vpn, edits); }
                journal.Plan(f, toTrue, protocol == "auto", edits);
                if (edits.Count == 0) continue;
                edits.Sort(delegate(KeyValuePair<JsonSpan, string> a, KeyValuePair<JsonSpan, string> b) { return b.Key.Start.CompareTo(a.Key.Start); });      // from the end: positions stay valid
                StringBuilder text = new StringBuilder(f.Text);
                foreach (KeyValuePair<JsonSpan, string> e in edits) { text.Remove(e.Key.Start, e.Key.Length); text.Insert(e.Key.Start, e.Value); }
                string edited = text.ToString();
                // the new text: valid, and every changed value is what was asked
                Dictionary<string, JsonSpan> check = new Dictionary<string, JsonSpan>(StringComparer.Ordinal);
                foreach (JsonSpan s in JsonScan.Scan(edited)) if (!check.ContainsKey(s.Path)) check[s.Path] = s;
                foreach (KeyValuePair<JsonSpan, string> e in edits)
                {
                    JsonSpan s; check.TryGetValue(e.Key.Path, out s);
                    string got = s == null ? null : edited.Substring(s.Start, s.Length);
                    if (got != e.Value) throw new Exception(System.IO.Path.GetFileName(file) + ": " + e.Key.Path + " would not be " + e.Value + " - nothing changed");
                }
                byte[] body = new UTF8Encoding(false).GetBytes(edited);
                byte[] all = new byte[f.Bom + body.Length];
                Buffer.BlockCopy(f.Raw, 0, all, 0, f.Bom);                 // the byte order mark, if the file had one
                Buffer.BlockCopy(body, 0, all, f.Bom, body.Length);
                after[file] = all; originals[file] = f.Raw;
                changed += edits.Count;
            }
            if (after.Count == 0) return 0;
            // the files from before, kept where only administrators can write (the last change's only)
            Directory.CreateDirectory(ResetPaths.SettingsBackup);
            foreach (KeyValuePair<string, byte[]> kv in originals) File.WriteAllBytes(System.IO.Path.Combine(ResetPaths.SettingsBackup, System.IO.Path.GetFileName(kv.Key)), kv.Value);
            foreach (KeyValuePair<string, byte[]> kv in after) File.WriteAllBytes(kv.Key + ".southtray", kv.Value);
            List<string> replaced = new List<string>();
            try
            {
                journal.Save();
                foreach (KeyValuePair<string, byte[]> kv in after) { File.Replace(kv.Key + ".southtray", kv.Key, null, true); replaced.Add(kv.Key); }
            }
            catch (Exception ex)
            {
                string undo = "";
                foreach (string file in replaced) { try { File.WriteAllBytes(file, originals[file]); } catch (Exception uex) { undo += " " + System.IO.Path.GetFileName(file) + " NOT put back: " + uex.Message + ";"; } }
                foreach (string file in after.Keys) { try { File.Delete(file + ".southtray"); } catch { } }
                if (undo.Length == 0) journal.Undo();
                throw new Exception("writing NordVPN's settings failed (" + ex.Message + "); the files from before are back" + (undo.Length > 0 ? " except:" + undo + " a copy is in " + ResetPaths.SettingsBackup : ""));
            }
            return changed;
        }
        static void Want(SettingsFile f, string path, string value, List<KeyValuePair<JsonSpan, string>> edits)
        {
            JsonSpan s = f.Get(path);
            if (s != null && s.Kind == 's' && s.Text != value) edits.Add(new KeyValuePair<JsonSpan, string>(s, "\"" + value + "\""));
        }
        // the bytes from before back (administrator rights, nordvpn-service stopped)
        public static void Restore(Dictionary<string, byte[]> originals)
        {
            foreach (KeyValuePair<string, byte[]> kv in originals)
            {
                string tmp = kv.Key + ".southtray";
                File.WriteAllBytes(tmp, kv.Value);
                File.Replace(tmp, kv.Key, null);
            }
        }
        // what is not as asked after a change, with the service running again: switches, the protocol, unreadable files
        public static List<string> NotAsWanted(ICollection<string> toFalse, ICollection<string> toTrue, string protocol)
        {
            List<string> r = new List<string>();
            foreach (string file in SettingsFiles(false))
            {
                SettingsFile f = Load(file);
                if (!f.Ok) { r.Add(System.IO.Path.GetFileName(file) + ": " + f.Problem); continue; }
                foreach (string key in toFalse) { JsonSpan s = f.Get(Root + key); if (s != null && s.Kind == 'b' && s.Text != "false" && !r.Contains(key)) r.Add(key); }
            }
            if (protocol != null && protocol != "auto" && !ProtocolIs(protocol)) r.Add("protocol (NordVPN has " + ConnectionProtocol + ")");
            return r;
        }

        // What SouthTray changed, and how it was before - only that is given back. "<service>=<2|3>": a service SouthTray
        // disabled, with its start type; "consent=<0..4>": the data consent before SouthTray set EssentialOnly;
        // "protocol=1": SouthTray changed the protocol, "protocolbefore=<n>": the protocol before (index into Protocols);
        // "switch.<name>=1": a switch SouthTray set to false that was true.
        // A service someone else disabled (Threat Protection, say) stays.
        public static string StateFile { get { return Path.Combine(ResetPaths.Dir, "southtray-extras.txt"); } }
        public const string ConsentKey = "consent", SwitchPrefix = "switch.";
        public static Dictionary<string, int> State(bool strict = false)
        {
            Dictionary<string, int> r = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            try
            {
                string[] lines;
                try { lines = File.ReadAllLines(StateFile); }
                catch (FileNotFoundException)
                {
                    try { lines = File.ReadAllLines(OldNames.StateFile); }
                    catch (FileNotFoundException) { return r; }
                }
                foreach (string l in lines)
                {
                    string[] p = l.Split('='); int v;
                    if (p.Length != 2 || !int.TryParse(p[1], out v)) throw new InvalidDataException("Malformed settings recovery record.");
                    string k = p[0].Trim();
                    bool ok = k == ConsentKey ? v >= -1 && v <= 4 : k == ProtocolKey ? v == 1 : k == ProtocolBeforeKey ? v >= 0 && v < Protocols.Length :
                              k.StartsWith(SwitchPrefix, StringComparison.Ordinal) ? v == 1 && Regex.IsMatch(k.Substring(SwitchPrefix.Length), "^\\w{1,80}$") :
                              (k == TpService || k == Updater) && (v == ServiceApi.Automatic || v == ServiceApi.Manual);
                    if (!ok || r.ContainsKey(k)) throw new InvalidDataException("Invalid settings recovery record: " + k);
                    r.Add(k, v);
                }
            }
            catch (DirectoryNotFoundException) { return r; }
            catch { if (strict) throw; r.Clear(); }
            return r;
        }
        public static Dictionary<string, int> DisabledBySouthTray()
        {
            Dictionary<string, int> r = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, int> kv in State()) if (kv.Key != ConsentKey && kv.Key != ProtocolKey && kv.Key != ProtocolBeforeKey && !kv.Key.StartsWith(SwitchPrefix, StringComparison.Ordinal)) r[kv.Key] = kv.Value;
            return r;
        }
        // the switches of these extras that SouthTray switched off and that are to be switched on again
        public static List<string> SwitchedOffBySouthTray(Extra which)
        {
            List<string> r = new List<string>();
            foreach (string k in State().Keys)
                if (k.StartsWith(SwitchPrefix, StringComparison.Ordinal) && IsSwitch(k.Substring(SwitchPrefix.Length), which)) r.Add(k.Substring(SwitchPrefix.Length));
            new ProfileJournal().AddSwitches(which, r);
            r.Sort(StringComparer.Ordinal);
            return r;
        }

        // ---- the data consent (see above): readable by everyone, written with administrator rights
        const string ConsentPath = "SOFTWARE\\NordSec\\InstalledProducts\\NordVPN\\DataConsentV2";
        public const int EssentialOnly = 1;
        public static int Consent
        {
            get { try { return ReadConsent(); } catch { return -2; } }
        }

        // An unreadable key must never be recorded as absent by the helper.
        public static int ReadConsent()
        {
            using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey key = root.OpenSubKey(ConsentPath))
            {
                object value = key == null ? null : key.GetValue("Consent");
                if (value == null) return -1;
                if (!(value is int) || (int)value < 0 || (int)value > 4)
                    throw new InvalidDataException("Unsupported NordVPN consent value.");
                return (int)value;
            }
        }
        public static string ConsentName(int v)
        {
            switch (v) { case -2: return "unreadable"; case 0: return "undefined"; case 1: return "essential only"; case 2: return "all"; case 3: return "analytics"; case 4: return "advertising"; default: return "not set"; }
        }
        public static void SetConsent(int value)
        {
            using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey k = b.CreateSubKey(ConsentPath))
            {
                // Timestamp belongs to NordVPN. Leave its value and presence untouched.
                if (value == -1) k.DeleteValue("Consent", false);
                else k.SetValue("Consent", value, RegistryValueKind.DWord);
            }
            if (ReadConsent() != value) throw new IOException("NordVPN consent could not be verified.");
        }

        // a service that is not disabled, or still runs (false when it does not exist)
        public static bool ServiceOn(string name, out string state)
        {
            bool? running;
            return ServiceOn(name, out state, out running);
        }

        public static bool ServiceOn(string name, out string state, out bool? running)
        {
            running = null;
            state = "unknown or not installed";
            try
            {
                using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(name))
                {
                    System.ServiceProcess.ServiceStartMode mode = sc.StartType;
                    System.ServiceProcess.ServiceControllerStatus status = sc.Status;
                    running = status == System.ServiceProcess.ServiceControllerStatus.Running;
                    state = (mode == System.ServiceProcess.ServiceStartMode.Disabled ? "disabled" : mode.ToString().ToLowerInvariant() + " start") + ", " + status.ToString().ToLowerInvariant();
                    return mode != System.ServiceProcess.ServiceStartMode.Disabled || status != System.ServiceProcess.ServiceControllerStatus.Stopped;
                }
            }
            catch { return false; }
        }
    }
}
