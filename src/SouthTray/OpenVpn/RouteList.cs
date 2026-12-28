using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace SouthTray
{
    // Networks with their own route while OpenVPN is connected: one line of bypass-networks.txt, one tick box in the window.
    // It has a tick for each of the two ways to route (Settings.OnlyListed): a network to keep out of the tunnel (the
    // campus, the LAN) is rarely one to send into it - with one shared tick, changing the way would send the LAN's own
    // DNS servers into the tunnel.
    sealed class RouteEntry
    {
        public string Name = "";
        public bool BypassSelected;                                        // ticked for "everything except": Networks go out directly
        public bool IncludeSelected;                                    // ticked for "only": Networks go through the tunnel
        public bool IsSelected(bool only) { return only ? IncludeSelected : BypassSelected; }
        public void Tick(bool only, bool value) { if (only) IncludeSelected = value; else BypassSelected = value; }
        public List<string> Networks = new List<string>();     // a.b.c.d/n, normalized (OpenVpn.ParseNetworks)
        public List<string> Domains = new List<string>();      // names answered by the DNS servers of the network one is on
        public string NetworksText { get { return string.Join(", ", Networks.ToArray()); } }
        public string Details { get { return NetworksText + (Domains.Count > 0 ? "; DNS: " + string.Join(", ", Domains.ToArray()) : ""); } }
        public RouteEntry Copy()
        {
            RouteEntry e = new RouteEntry(); e.Name = Name; e.BypassSelected = BypassSelected; e.IncludeSelected = IncludeSelected;
            e.Networks = new List<string>(Networks); e.Domains = new List<string>(Domains);
            return e;
        }
    }

    // The networks that can go past the OpenVPN tunnel, in bypass-networks.txt next to settings.txt: SouthTray has none
    // built in. The window makes a tick box of each line, adds lines ("Add") and removes them ("Remove ..."); the file
    // can also be edited by hand - the window reads it again when it opens and the file has changed.
    static class RouteList
    {
        public static string FilePath { get { return Path.Combine(Paths.DataDirectory, "bypass-networks.txt"); } }
        static readonly string[] Header = {
            "# SouthTray: networks with their own route while OpenVPN is connected - one tick box each in SouthTray's window.",
            "# One line per entry:   on | name | networks | DNS domains",
            "#   on / off     the tick for \"Everything through the tunnel, except\": on - these networks go out directly",
            "#                a second one after a slash is the tick for \"Only these through the tunnel\": off/on - these networks",
            "#                go through the tunnel, the rest goes out directly (none: off)",
            "#   name         as shown in the window (no \"|\"), unique",
            "#   networks     IPv4 addresses or networks, a.b.c.d or a.b.c.d/n (/2 to /32), separated by commas",
            "#   DNS domains  optional, kept but without effect: names under the DNS domain of the network you are on are",
            "#                answered by its DNS servers anyway; all other names by NordVPN's DNS (with \"Everything, except\")",
            "# Private networks (10.x, 172.16-31.x, 192.168.x) go out directly with \"Everything, except\", ticked or not.",
            "# SouthTray rewrites this file when you tick, add or remove an entry in its window; it reads hand edits when its",
            "# window opens. Lines it does not understand are kept as comments starting with \"# not understood:\".",
            "# Example:   on | Campus | 10.0.0.0/8 | campus.example.org" };
        public const int MaxName = 40;
        static readonly object gate = new object();
        static string known = "";                              // the file's content (hash) when last read or written by this process
        // "": there is no file. By content, not by time: an edit can keep the time, and a copy can change it
        internal static string Fingerprint(string file)
        {
            if (!File.Exists(file)) return "";
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            using (FileStream s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                return BitConverter.ToString(sha.ComputeHash(s)).Replace("-", "");
        }
        static List<string> notUnderstood = new List<string>(); // kept when the file is written again

        // The entries a new list starts with: bypass-networks-default.txt next to SouthTray.exe, part of the release (in
        // its signed catalog), in the same form. Read once, when this account's list is created; never again.
        public static string DefaultsPath { get { return Path.Combine(Path.GetDirectoryName(Paths.Self), "bypass-networks-default.txt"); } }

        // reads this account's file; problem: the lines that were not understood ("" if none)
        public static List<RouteEntry> Load(out string problem)
        {
            lock (gate)
            {
                List<string> bad;
                try
                {
                    string before = Fingerprint(FilePath);
                    List<RouteEntry> r = Read(FilePath, out bad, out problem);
                    if (problem.Length == 0 && before != Fingerprint(FilePath)) problem = "changed during read, retrying";
                    if (problem.Length == 0) { known = before; notUnderstood = bad; }
                    return r;
                }
                catch (Exception ex) { problem = ex.Message; return new List<RouteEntry>(); }
            }
        }
        // the entries of a file in this form (none if it does not exist), the lines not understood, and why
        public static List<RouteEntry> Read(string file, out List<string> bad, out string problem)
        {
            List<RouteEntry> r = new List<RouteEntry>(); bad = new List<string>(); problem = "";
            try
            {
                if (!File.Exists(file) && file == DefaultsPath) return r;
                foreach (string raw in File.ReadAllLines(file, new UTF8Encoding(false, true)))
                {
                    string line = raw.Trim();
                    if (line.StartsWith("# not understood:", StringComparison.Ordinal)) { bad.Add(line.Substring(17).Trim()); continue; }
                    if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
                    RouteEntry e; string why;
                    if (!ParseLine(line, r, out e, out why)) { bad.Add(line); problem += (problem.Length > 0 ? "; " : "") + "\"" + line + "\": " + why; continue; }
                    r.Add(e);
                }
            }
            catch (Exception ex) { problem = "not readable: " + ex.Message; }
            return r;
        }
        // a new list: the given entries (from the old settings) and then each default entry whose name is not among them
        public static List<RouteEntry> WithDefaults(List<RouteEntry> first)
        {
            List<RouteEntry> r = new List<RouteEntry>(first);
            List<string> bad; string problem;
            foreach (RouteEntry d in Read(DefaultsPath, out bad, out problem))
                if (!r.Exists(delegate(RouteEntry x) { return string.Equals(x.Name, d.Name, StringComparison.OrdinalIgnoreCase); })) r.Add(d);
            if (problem.Length > 0) Log.Write("bypass-networks-default.txt: not understood: " + problem);
            return r;
        }
        static bool ParseLine(string line, List<RouteEntry> before, out RouteEntry e, out string why)
        {
            e = new RouteEntry(); why = "";
            string[] p = line.Split('|');
            if (p.Length < 3 || p.Length > 4) { why = "not on | name | networks | DNS domains"; return false; }
            Match on = Regex.Match(p[0].Trim().ToLowerInvariant(), "^(on|off)(?:\\s*/\\s*(on|off))?$");
            if (!on.Success) { why = "starts with neither on nor off (or on/off, off/on ...)"; return false; }
            e.BypassSelected = on.Groups[1].Value == "on"; e.IncludeSelected = on.Groups[2].Value == "on";
            if (!ValidName(p[1].Trim(), before, null, out why)) return false;
            e.Name = p[1].Trim();
            List<string> nets, domains; string bad;
            if (!OpenVpn.ParseNetworks(p[2], out nets, out bad)) { why = "invalid network: " + bad; return false; }
            List<string> misplaced;
            if (!ParseInput(p.Length == 4 ? p[3] : "", out misplaced, out domains, out bad) || misplaced.Count > 0)
            { why = "the fourth column accepts DNS names only"; return false; }
            if (nets.Count == 0) { why = "no network"; return false; }
            e.Networks = nets; e.Domains = domains;
            return true;
        }
        public static bool ValidName(string name, List<RouteEntry> list, RouteEntry except, out string why)
        {
            why = "";
            if (name.Length == 0) why = "no name";
            else if (name.Length > MaxName) why = "a name of more than " + MaxName + " characters";
            else if (name.IndexOf('|') >= 0 || Regex.IsMatch(name, "[\\x00-\\x1f]")) why = "a name with \"|\" or a control character";
            else foreach (RouteEntry o in list) if (o != except && string.Equals(o.Name, name, StringComparison.OrdinalIgnoreCase)) why = "a second entry named " + name;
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
        public static void Save(List<RouteEntry> list, bool createOnly = false, string backup = null)
        {
            lock (gate)
            {
                if (!createOnly && ChangedOutside) throw new IOException("Routing file changed. Reopen the panel to read the new file.");
                List<string> l = new List<string>(Header);
                l.Add("");
                foreach (RouteEntry e in list)
                    l.Add(((e.BypassSelected ? "on" : "off") + (e.IncludeSelected ? "/on" : "")).PadRight(3) + " | " + e.Name + " | " + e.NetworksText + (e.Domains.Count > 0 ? " | " + string.Join(", ", e.Domains.ToArray()) : ""));
                foreach (string b in notUnderstood) l.Add("# not understood: " + b);
                Directory.CreateDirectory(Paths.DataDirectory);
                string tmp = FilePath + "." + Guid.NewGuid().ToString("N") + ".new";
                try
                {
                    File.WriteAllLines(tmp, l.ToArray(), new UTF8Encoding(false));
                    if (createOnly || !File.Exists(FilePath)) File.Move(tmp, FilePath);
                    else File.Replace(tmp, FilePath, backup, true);
                }
                finally { if (File.Exists(tmp)) File.Delete(tmp); }
                known = Fingerprint(FilePath);
            }
        }
        // the file was changed by someone else since this process last read or wrote it
        public static bool ChangedOutside
        {
            get { lock (gate) { try { return Fingerprint(FilePath) != known; } catch { return true; } } }
        }

        // Versions up to 1.8 had fixed tick boxes and an "Others" field in settings.txt; their meaning moves into the file
        // once, when it does not exist yet: one entry each (list: null until the first one).
        public static void AddOld(ref List<RouteEntry> list, string name, bool on, string nets, string domains)
        {
            if (list == null) list = new List<RouteEntry>();
            if (list.Exists(delegate(RouteEntry x) { return x.Name == name; })) return;
            RouteEntry e = new RouteEntry(); e.Name = name; e.BypassSelected = on; string bad;
            ParseInput(nets + "," + domains, out e.Networks, out e.Domains, out bad);
            list.Add(e);
        }
    }
}
