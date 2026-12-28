using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace SouthTray
{
    static class OpenVpn
    {
        public const string ServiceName = OpenVpnSetup.ServiceName;
        public static readonly string Dir = Path.Combine(Paths.DataDirectory, "openvpn");
        static string OwnerFile { get { return Path.Combine(Dir, "owner.id"); } }
        static string OwnedConfig(bool create)
        {
            if (create && !File.Exists(OwnerFile)) WriteWhole(OwnerFile, Guid.NewGuid().ToString("N"));
            if (!File.Exists(OwnerFile)) return "";
            Guid owner;
            if (!Guid.TryParseExact(File.ReadAllText(OwnerFile), "N", out owner))
                throw new IOException("OpenVPN owner.id is unreadable. Check the session before connecting.");
            return "southtray-" + owner.ToString("N") + ".ovpn";
        }
        // livePolicy: what the config of the running openvpn asks for. confirmed: it connected with that, and traffic passed
        static volatile string livePolicy, liveProtocol;
        static volatile bool confirmed;
        static volatile Parts live;                    // what that config was made from (null: started by another SouthTray process)
        static volatile Parts made;                    // ... of the config made last, see MakeConfig and Start
        // the config openvpn runs with uses TCP (null: no config)
        public static bool? ConfigTcp
        {
            get
            {
                if (!Running || (liveProtocol != "tcp" && liveProtocol != "udp")) return null;
                return liveProtocol == "tcp";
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
        static readonly Func<Uri, bool> NordHosts = SafeHttp.AllowedHosts("api.nordvpn.com", "downloads.nordcdn.com");
        static string Http(string url) { return SafeHttp.Text(url, NordHosts, 4 * 1048576, 15000); }
        static Dictionary<string, int> countryIds;
        public static List<string> ApiCountries()
        {
            if (countryIds == null)
            {
                Dictionary<string, int> d = CountryIds(Http("https://api.nordvpn.com/v1/servers/countries"));
                if (d.Count == 0) return new List<string>();           // not kept: asked again next time
                countryIds = d;
            }
            List<string> names = new List<string>(countryIds.Keys); names.Sort(StringComparer.CurrentCultureIgnoreCase);
            return names;
        }
        internal static Dictionary<string, int> CountryIds(string text)
        {
            Dictionary<string, int> d = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            List<object> l = Json.Parse(text) as List<object>;
            if (l != null) foreach (object o in l) { Dictionary<string, object> c = Json.Obj(o); string n = Json.Str(c, "name"); int id; if (n.Length > 0 && int.TryParse(Json.Str(c, "id"), out id)) d[n] = id; }
            return d;
        }
        public static List<OpenVpnServer> Recommend(Target t, int count, bool tcp)
        {
            string url = "https://api.nordvpn.com/v1/servers/recommendations?filters%5Bservers_technologies%5D%5Bidentifier%5D=openvpn_" + (tcp ? "tcp" : "udp") + "&limit=" + count;
            if (t.Kind == "group")
            {
                ApiCountries();
                int id;
                if (countryIds == null) throw new Exception("NordVPN's list of countries is empty at the moment. Try again later, or connect to the fastest server.");
                if (!countryIds.TryGetValue(t.Value, out id)) throw new Exception("NordVPN's server list has no country \"" + t.Value + "\".");
                url += "&filters%5Bcountry_id%5D=" + id;
            }
            List<OpenVpnServer> r = new List<OpenVpnServer>();
            List<object> l = Json.Parse(Http(url)) as List<object>;
            if (l != null)
                foreach (object o in l)
                {
                    Dictionary<string, object> s = Json.Obj(o);
                    OpenVpnServer v = new OpenVpnServer(); v.Name = Json.Str(s, "name"); v.Host = Json.Str(s, "hostname").ToLowerInvariant(); v.Ip = Json.Str(s, "station");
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
        sealed class Parts { public string Host, Ca, Ta; public bool Tcp; public List<string> Remotes; }
        // the config as text, for Start
        public static string MakeConfig(OpenVpnServer s, Settings cfg)
        {
            Parts p = Fetch(s, cfg.OpenVpnTcp);
            string text = Build(p, cfg);
            made = p;
            return text;
        }
        // only to look at ("--do ovpn-config"): no connection is ever made from this file
        public static string WritePreview(OpenVpnServer s, Settings cfg)
        {
            string text = Build(Fetch(s, cfg.OpenVpnTcp), cfg), file = Path.Combine(Dir, "preview.ovpn");
            Directory.CreateDirectory(Dir);
            WriteWhole(file, text);
            return file;
        }
        static Parts Fetch(OpenVpnServer s, bool tcp)
        {
            if (!Regex.IsMatch(s.Host, "^[a-z0-9-]+\\.nordvpn\\.com$")) throw new Exception("not a NordVPN server name: " + s.Host);
            string ovpn = Http("https://downloads.nordcdn.com/configs/files/ovpn_" + (tcp ? "tcp" : "udp") + "/servers/" + s.Host + (tcp ? ".tcp.ovpn" : ".udp.ovpn"));
            string ca, ta;
            try { ca = CleanCertificates(Block(ovpn, "ca")); ta = CleanStaticKey(Block(ovpn, "tls-auth")); }
            catch { ca = null; ta = null; }
            if (ca == null || ta == null) throw new Exception("NordVPN's config for " + s.Host + " is not in the expected form.");
            List<string> remotes = Remotes(ovpn);
            if (remotes.Count == 0 && ValidIp(s.Ip)) remotes.Add(s.Ip + (tcp ? " 443" : " 1194"));
            if (remotes.Count == 0) throw new Exception("NordVPN's config for " + s.Host + " names no server address.");
            return new Parts { Host = s.Host, Tcp = tcp, Remotes = remotes, Ca = ca, Ta = ta };
        }
        static List<string> Remotes(string config)
        {
            List<string> remotes = new List<string>();
            foreach (Match m in Regex.Matches(config, @"^[ \t]*remote[ \t]+(\d{1,3}(?:\.\d{1,3}){3})[ \t]+(\d{1,5})[ \t]*\r?$", RegexOptions.Multiline))
            {
                int port = int.Parse(m.Groups[2].Value);
                string r = m.Groups[1].Value + " " + port;
                if (ValidIp(m.Groups[1].Value) && port >= 1 && port <= 65535 && !remotes.Contains(r)) remotes.Add(r);
            }
            if (remotes.Count > 8) remotes.RemoveRange(8, remotes.Count - 8);
            return remotes;
        }
        // The same checked values from a config SouthTray wrote before; null when it is not one. Nothing else in the file counts.
        static Parts Reread(string config)
        {
            Match host = Regex.Match(config, @"^verify-x509-name ([a-z0-9-]+\.nordvpn\.com) name\r?$", RegexOptions.Multiline), proto = Regex.Match(config, @"^proto (tcp-client|udp)\r?$", RegexOptions.Multiline);
            string ca, ta;
            try { ca = CleanCertificates(Block(config, "ca")); ta = CleanStaticKey(Block(config, "tls-auth")); }
            catch { return null; }
            List<string> remotes = Remotes(config);
            if (!host.Success || !proto.Success || ca == null || ta == null || remotes.Count == 0) return null;
            return new Parts { Host = host.Groups[1].Value, Tcp = proto.Groups[1].Value == "tcp-client", Remotes = remotes, Ca = ca, Ta = ta };
        }
        // the one place a config is put together, for a new connection and for a route change
        static string Build(Parts p, Settings cfg)
        {
            cfg.RequireRoutes();
            RequireUsableRoutes(cfg);
            bool tcp = p.Tcp; List<string> remotes = p.Remotes;
            StringBuilder b = new StringBuilder();
            b.Append("# written by SouthTray for ").Append(p.Host).Append(" (").Append(tcp ? "TCP" : "UDP").Append(") - rewritten at every connection\n");
            b.Append("client\ndev tun\ndisable-dco\nproto ").Append(tcp ? "tcp-client" : "udp").Append('\n');
            // The adapter's address and DNS through OpenVPN's Interactive Service instead of the TAP driver's DHCP: only then
            // does openvpn give the "dns" lines to the service, which turns them into NRPT rules (in DHCP mode it only sets
            // the adapter's DNS servers, and Windows goes on asking those of the other adapters too).
            b.Append("ip-win32 netsh\n");
            foreach (string r in remotes) b.Append("remote ").Append(r).Append('\n');
            b.Append("remote-random\nnobind\nresolv-retry 20\nserver-poll-timeout 10\n");
            b.Append("tun-mtu 1500\nmssfix 1450\npersist-key\nping 10\nping-restart 60\nreneg-sec 0\n");
            // a clean exit logs out at the server, so the session does not count against the device limit (UDP only: over
            // TCP the server notices the end by itself, and openvpn refuses the option there)
            if (!tcp) b.Append("explicit-exit-notify 1\n");
            b.Append("verify-x509-name ").Append(p.Host).Append(" name\nremote-cert-tls server\nauth-user-pass\n");
            b.Append("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\ndata-ciphers-fallback AES-256-CBC\nauth SHA512\n");
            // 3 would write every management command, the username included, into openvpn.log; 4 only while debugging
            b.Append(Debugging ? "verb 4\n" : "verb 2\n");
            b.Append(BypassLines(cfg, remotes));
            b.Append("key-direction 1\n<ca>\n").Append(p.Ca).Append("\n</ca>\n<tls-auth>\n").Append(p.Ta).Append("\n</tls-auth>\n");
            return b.ToString();
        }
        // more in openvpn.log and in SouthTray's log: only in a test build, and only while the file openvpn\debug exists
        public static bool Debugging
        {
            get
            {
#if TESTHOOKS
                return File.Exists(Path.Combine(Dir, "debug"));
#else
                return false;
#endif
            }
        }
        // With "everything except the ticked networks", NordVPN's DNS servers must stay in the tunnel: a ticked network that
        // contains one would send every name lookup out directly. Said before anything is disconnected.
        public static void RequireUsableRoutes(Settings cfg)
        {
            if (cfg.OnlyListed) return;
            foreach (RouteEntry e in Ticked(cfg)) foreach (string n in e.Networks) foreach (string ip in TunnelTest)
                if (Inside(ip, n)) throw new InvalidOperationException("The ticked entry \"" + e.Name + "\" cannot be used: its network " + n + " contains " + ip + ", NordVPN's DNS server, which has to stay in the tunnel. Untick it, or give it a smaller network.");
        }

        // What goes into the tunnel and what does not. One block in the config, marked by "# bypass: <key>", so that it can be
        // replaced while openvpn runs (see RewriteBypass). Two ways (Settings.OnlyListed):
        //  - everything except the ticked networks: routes past the tunnel for them and for private networks; all names by
        //    NordVPN's DNS, except those under the DNS domains of the networks the PC is on
        //  - only the ticked networks: the routes and the DNS that NordVPN's server sends are refused (OnlyLines)
        // The key: the networks and domains, sorted - the same routes give the same key, whatever the entries are called;
        // it starts with "only" for the second way.
        public static string BypassKey(Settings c)
        {
            if (c.OnlyListed)
            {
                List<string> only = new List<string>();
                foreach (RouteEntry e in Ticked(c)) foreach (string n in e.Networks) if (!only.Contains(n)) only.Add(n);
                only.Sort(StringComparer.Ordinal); only.Insert(0, "only"); only.Add("end");
                return string.Join(" ", only.ToArray());
            }
            List<string> nets = new List<string>();
            foreach (RouteEntry e in Ticked(c))
            {
                foreach (string n in e.Networks) if (!nets.Contains(n)) nets.Add(n);
            }
            nets.Sort(StringComparer.Ordinal);
            nets.Add("end");
            return string.Join(" ", nets.ToArray());
        }
        public static List<RouteEntry> Ticked(Settings c)
        {
            List<RouteEntry> r = new List<RouteEntry>();
            foreach (RouteEntry e in c.Bypass) if (e.IsSelected(c.OnlyListed)) r.Add(e);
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
        static void OnlyLines(StringBuilder b, List<RouteEntry> ticked, List<string> remotes)
        {
            foreach (string f in Refused) b.Append("pull-filter ignore \"").Append(f).Append("\"\n");
            List<string> routed = new List<string>();
            foreach (RouteEntry e in ticked) foreach (string n in e.Networks) if (!routed.Contains(n)) routed.Add(n);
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
        // the private networks that go out directly with "everything except", ticked or not (see BypassLines)
        static readonly string[] PrivateDirect = { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16" };
        // a network (a.b.c.d/n) that lies wholly in one of those: with "everything except", it never goes into the tunnel
        public static bool AlwaysDirect(string network)
        {
            int prefix; string[] p = network.Split('/');
            if (p.Length != 2 || !int.TryParse(p[1], out prefix)) return false;
            foreach (string d in PrivateDirect) if (prefix >= int.Parse(d.Split('/')[1]) && Inside(p[0], d)) return true;
            return false;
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
            List<RouteEntry> ticked = Ticked(cfg);
            if (cfg.OnlyListed) { OnlyLines(b, ticked, remotes); return b.ToString(); }
            List<string> routed = new List<string>();
            foreach (RouteEntry e in ticked)
                foreach (string n in e.Networks)
                {
                    if (routed.Contains(n)) continue;
                    routed.Add(n);
                    int slash = n.IndexOf('/');
                    b.Append("route ").Append(n.Substring(0, slash)).Append(' ').Append(MaskOf(int.Parse(n.Substring(slash + 1)))).Append(" net_gateway\n");
                }
            // Private networks never go into the tunnel, ticked or not: NordVPN's servers cannot reach them, so inside it a
            // campus network, a file server or the LAN would only stop answering. (The tunnel's own subnet has a narrower
            // route and stays in the tunnel; Meshnet's 100.64.0.0/10 is NordLynx's.)
            foreach (string n in PrivateDirect)
            {
                if (routed.Contains(n)) continue;
                routed.Add(n);
                int slash = n.IndexOf('/');
                b.Append("route ").Append(n.Substring(0, slash)).Append(' ').Append(MaskOf(int.Parse(n.Substring(slash + 1)))).Append(" net_gateway\n");
            }
            // Names: NordVPN's DNS, through the tunnel. A DNS server without "resolve-domains" becomes a catch-all NRPT rule
            // (OpenVPN's Interactive Service, see "ip-win32 netsh" in Build), so Windows asks no other adapter's DNS
            // servers - those of the network one is on are private addresses outside the tunnel, and the network would see
            // every name. The service adds an exception for the DNS domain of each connected adapter (a campus network's
            // own domain, campus.example.org say), answered by that adapter's DNS servers, so that its internal names resolve.
            // Only one DNS server group takes effect on Windows: the DNS domains of the entries cannot add rules of their own.
            b.Append("dns server 0 address ").Append(string.Join(" ", TunnelTest)).Append('\n');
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
        // the bypass the config of the running openvpn has ("" when unknown)
        public static string AppliedBypass()
        {
            return Running ? livePolicy ?? "" : "";
        }
        // openvpn connected with that bypass and traffic was seen to pass (by this process, or by the one that started it)
        public static bool PolicyConfirmed { get { return Running && confirmed; } }
        public static void ConfirmPolicy()
        {
            lock (gate)
            {
                if (!Running) return;
                confirmed = true;
                try
                {
                    string[] l = File.ReadAllLines(SessionFile);
                    if (l.Length > Verified && l[0] == pid.ToString() && l[Verified] != "verified") { l[Verified] = "verified"; WriteWhole(SessionFile, string.Join("\n", l)); }
                }
                catch (Exception ex) { Log.Write("OpenVPN session record not updated: " + ex.Message); }
            }
        }

        internal static string ConfigPolicy(string candidate)
        {
            foreach (string line in candidate.Split('\n'))
                if (line.StartsWith("# bypass: ", StringComparison.Ordinal)) return line.Substring(10).Trim();
            throw new InvalidDataException("Missing routing policy in the proposed configuration.");
        }
        // the running openvpn (its config) sends only the listed networks into the tunnel
        public static bool AppliedOnly { get { return AppliedBypass().StartsWith("only ", StringComparison.Ordinal); } }
        // With only the listed networks in the tunnel: does it pass traffic? One of NordVPN's DNS servers answers, and the
        // route to it goes into the tunnel.
        internal static string ProbeDestination(string policy)
        {
            foreach (string ip in new string[] { "1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222" })
            {
                bool direct = false;
                foreach (string network in policy.Split(' ')) if (Inside(ip, network)) { direct = true; break; }
                if (!direct) return ip;
            }
            return null;
        }
        public static RouteStatus CheckRoute()
        {
            string applied = AppliedBypass();
            if (applied.Length == 0) return RouteStatus.Unknown;
            if (applied.StartsWith("only ", StringComparison.Ordinal))
            {
                RouteStatus first = Nord.Route(TunnelTest[0], true, false);
                RouteStatus second = Nord.Route(TunnelTest[1], true, false);
                if (first == RouteStatus.Tunnel || second == RouteStatus.Tunnel) return RouteStatus.Tunnel;
                return first == second ? first : RouteStatus.Unknown;
            }
            // NordVPN's DNS servers have to be reached through the tunnel as well, whatever an address on the internet does
            foreach (string ip in TunnelTest) if (Nord.Route(ip, true, false) == RouteStatus.Outside) return RouteStatus.Outside;
            string destination = ProbeDestination(applied);
            return destination == null ? RouteStatus.Unknown : Nord.Route(destination, true, false);
        }

        public static bool TunnelPasses()
        {
            foreach (string ip in TunnelTest)
            {
                if (Nord.Route(ip, true, false) != RouteStatus.Tunnel) continue;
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
        // The config for the same server with the current bypass (see Coordinator.ApplyOpenVpnBypass), put together anew from
        // what the running one was made from: remembered, or read from this folder's own config and checked as strictly as
        // NordVPN's file. null: neither is there - connect anew.
        public static string RewriteBypass(Settings cfg)
        {
            Parts p = live;
            if (p == null)
            {
                string own = OwnedConfig(false), file = Path.Combine(Dir, own);
                if (own.Length > 0 && File.Exists(file)) p = Reread(File.ReadAllText(file));
            }
            if (p == null) return null;
            string text = Build(p, cfg);
            made = p;
            return text;
        }
#if OFFLINE_TESTS
        internal static string RebuildForTest(string config, Settings cfg) { Parts p = Reread(config); return p == null ? null : Build(p, cfg); }
#endif

        // ---- the running openvpn.exe
        static readonly object gate = new object();
        static OpenVpnManagementConnection mgmt;
        static int pid;
        static long pidStart;                  // its start time (UTC ticks): a process id alone can belong to another program later
        static bool stoppedOnPurpose;
        static DateTime startedAt = DateTime.MinValue;         // of the last start by this process
        // Stopped by SouthTray - by this process, or by another one ("--do"): Stop deletes session.dat, so a session file that
        // is still there for a dead openvpn means that it ended by itself.
        public static bool EndedOnPurpose { get { return stoppedOnPurpose || !File.Exists(SessionFile); } }

        // The openvpn SouthTray started: this process id, still running, the program OpenVPN's installation names (by its
        // full path), with a matching creation time. Legacy records without it remain unverified.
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
        // The openvpn in use, held by a handle from its start (or from attaching) until it has ended: while the handle is
        // open the process id cannot go to another program, and whether it runs and ending it need no further look at it.
        // (Its path was the only proof before: when that could not be read, a running openvpn counted as ended.)
        sealed class Held { public int Id; public long Started; public Microsoft.Win32.SafeHandles.SafeWaitHandle Handle; }
        static volatile Held held;
        const int SyncTerminate = 0x100001;                    // SYNCHRONIZE | PROCESS_TERMINATE
        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "OpenProcess")] static extern Microsoft.Win32.SafeHandles.SafeWaitHandle OpenHandle(int access, bool inherit, int id);
        [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(Microsoft.Win32.SafeHandles.SafeWaitHandle handle, uint ms);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(Microsoft.Win32.SafeHandles.SafeWaitHandle process, uint code);
        static bool Hold(int id, long expectedStart)
        {
            Held h = held;
            if (h != null && h.Id == id) return h.Started == expectedStart;
            LetGo();
            Microsoft.Win32.SafeHandles.SafeWaitHandle handle = OpenHandle(SyncTerminate, false, id);
            if (handle.IsInvalid || expectedStart <= 0 || StartTicks(id) != expectedStart || !ResetPaths.SamePath(ImagePath(id), Exe))
            {
                handle.Dispose();
                return false;
            }
            held = new Held { Id = id, Started = expectedStart, Handle = handle };
            return true;
        }
        static void LetGo() { Held h = held; held = null; if (h != null) h.Handle.Dispose(); }
        // Waits for the process to end by itself, then ends it. true: it is gone.
        static bool End(int id, long expectedStart, int graceMs)
        {
            Held current = held;
            if (current != null && current.Id == id) return current.Started == expectedStart && EndHandle(current.Handle, graceMs);
            using (var handle = OpenHandle(SyncTerminate, false, id))
            {
                if (handle.IsInvalid) return Marshal.GetLastWin32Error() == 87;
                if (expectedStart <= 0 || !Ours(id, expectedStart)) return false;
                return EndHandle(handle, graceMs);
            }
        }
        static bool EndHandle(Microsoft.Win32.SafeHandles.SafeWaitHandle handle, int graceMs)
        {
            uint status = WaitForSingleObject(handle, (uint)graceMs);
            if (status == 0) return true;
            if (status != 0x102) return false;
            TerminateProcess(handle, 1);
            return WaitForSingleObject(handle, 5000) == 0;
        }
        static bool MayStillRun(int id, long started)
        {
            if (id <= 0) return false;
            using (var handle = OpenHandle(0x100000, false, id))
            {
                if (handle.IsInvalid) return Marshal.GetLastWin32Error() != 87;
                if (WaitForSingleObject(handle, 0) == 0) return false;
                long observed = StartTicks(id);
                return started <= 0 || observed == 0 || observed == started;
            }
        }
        // The record of the running openvpn, session.dat, one value a line: process id, management port, management password
        // (DPAPI), start time (UTC ticks), program, bypass, protocol; since 1.16 also "verified" or "" (see ConfirmPolicy), the
        // folder it was written in, and the sign-in. A copy of the folder has the record too, but not the right to that openvpn.
        const int Verified = 7, Origin = 8, SignIn = 9;
        static int OwnSignIn() { using (Process me = Process.GetCurrentProcess()) return me.SessionId; }
        // null: this copy wrote the record; otherwise why not. command: the process's command line, asked for only when needed
        internal static string Foreign(string[] record, string dir, int signIn, string ownConfig, Func<string> command)
        {
            if (record.Length > SignIn)
            {
                if (!ResetPaths.SamePath(record[Origin], dir)) return "it belongs to the copy in " + record[Origin];
                if (record[SignIn] != signIn.ToString()) return "it belongs to another sign-in";
            }
            string cmd = command() ?? "";
            if (cmd.Length == 0) return record.Length > SignIn ? null : "its command line cannot be read";
            // the config's name holds this folder's owner.id
            if (IsSouthTrayCommand(cmd) && ownConfig.Length > 0 && cmd.IndexOf("--config \"" + ownConfig + "\" ", StringComparison.OrdinalIgnoreCase) >= 0) return null;
            return "it was started with another configuration";
        }
        static string commandOf; static string commandText;           // asked once for each process
        static string CommandLine(int id, long started)
        {
            string key = id + ":" + started;
            if (commandOf == key) return commandText;
            string text = "";
            try
            {
                using (System.Management.ManagementObjectSearcher q = new System.Management.ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE ProcessId = " + id))
                using (System.Management.ManagementObjectCollection found = q.Get())
                    foreach (System.Management.ManagementBaseObject o in found) using (o) text = o["CommandLine"] as string ?? "";
            }
            catch (Exception ex) { Log.Write("command line of openvpn " + id + " not readable: " + ex.Message); }
            if (text.Length > 0) { commandText = text; commandOf = key; }
            return text;
        }
        static string foreignSaid = "";
        // "ended", "running" (this copy's), or "unverified": something may run that is not certainly this copy's
        static string StatusOf(string[] record)
        {
            int id; long start;
            if (record.Length < 5 || !int.TryParse(record[0], out id) || !long.TryParse(record[3], out start) || start <= 0 || id <= 0) return "unverified";
            if (!MayStillRun(id, start)) return "ended";
            if (!ResetPaths.SamePath(record[4], Exe) || !Ours(id, start)) return "unverified";
            string foreign = Foreign(record, Dir, OwnSignIn(), OwnedConfig(false), delegate { return CommandLine(id, start); });
            if (foreign == null) return "running";
            if (foreignSaid != id + foreign) { foreignSaid = id + foreign; Log.Write("OpenVPN session " + id + " not taken over: " + foreign); }
            return "unverified";
        }
        // Before anything is disconnected for a new connection: no openvpn may run that could be another copy's
        public static void RequireKnownSessions()
        {
            lock (gate)
            {
                if (pid <= 0 && SavedSessionStatus() == "unverified") throw new InvalidOperationException("An OpenVPN session of another copy, or one that cannot be verified, may still run. Disconnect it in the copy that started it.");
                FindLeftovers();
                if (uncertainOwner) throw new InvalidOperationException("Another or unverified OpenVPN session exists. Close it in its originating copy first.");
            }
        }
        public static string SavedSessionStatus()
        {
            try { return StatusOf(File.ReadAllLines(SessionFile)); }
            catch (FileNotFoundException) { return "ended"; }
            catch (DirectoryNotFoundException) { return "ended"; }
            catch { return "unverified"; }
        }
        static bool Ours(int id, long startTicks)
        {
            if (id <= 0) return false;
            try
            {
                Held h = held;
                if (h != null && h.Id == id) return h.Started == startTicks && WaitForSingleObject(h.Handle, 0) == 0x102;      // WAIT_TIMEOUT: still runs
                string exe = Exe;
                if (exe.Length == 0 || !ResetPaths.SamePath(ImagePath(id), exe)) return false;
                return startTicks > 0 && StartTicks(id) == startTicks;
            }
            catch { return false; }
        }

        // openvpn processes of this sign-in that SouthTray started (its config name and options on their command line) but no
        // longer controls: their management password is lost. Each can hold a tunnel with the routes of the whole PC while
        // SouthTray says "not connected". Not among them: the openvpn of the current session, also that of session.dat.
        static bool uncertainOwner;
        static readonly Dictionary<int, long> identities = new Dictionary<int, long>();
        static List<int> FindLeftovers()
        {
            List<int> r = new List<int>();
            uncertainOwner = false;
            identities.Clear();
            string ours = OwnedConfig(false);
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
            foreach (Process process in Process.GetProcessesByName("openvpn"))
            using (process)
            {
                try { if (process.Id != known && process.SessionId == session) any = true; }
                catch (InvalidOperationException) { } // already exited
                catch { uncertainOwner = true; }
            }
            if (!any) return r;
            try
            {
                using (System.Management.ManagementObjectSearcher q = new System.Management.ManagementObjectSearcher("SELECT ProcessId, SessionId, CommandLine FROM Win32_Process WHERE Name = 'openvpn.exe'"))
                using (System.Management.ManagementObjectCollection found = q.Get())
                    foreach (System.Management.ManagementBaseObject o in found)
                        using (o)
                        {
                            int id = Convert.ToInt32(o["ProcessId"]); string cmd = o["CommandLine"] as string ?? "";
                        if (id == known || Convert.ToInt32(o["SessionId"]) != session) continue;
                        if (cmd.Length == 0) { uncertainOwner = true; continue; }
                        if (!IsSouthTrayCommand(cmd)) continue;
                        long created = StartTicks(id);
                        if (ours.Length == 0 || cmd.IndexOf("--config \"" + ours + "\" ", StringComparison.OrdinalIgnoreCase) < 0 ||
                            created <= 0 || !Ours(id, created))
                        {
                            uncertainOwner = true;
                            continue;
                        }
                        identities[id] = created;
                        r.Add(id);
                        }
            }
            catch (Exception ex) { uncertainOwner = true; Log.Write("openvpn processes not readable: " + ex.Message); }
            return r;
        }
        public static bool IsSouthTrayCommand(string commandLine)
        {
            return Regex.IsMatch(commandLine, @"--config ""(?:nordtray|southtray(?:-[0-9a-f]{32})?)\.ovpn"" ", RegexOptions.IgnoreCase)
                && commandLine.IndexOf(" --management-hold", StringComparison.OrdinalIgnoreCase) >= 0;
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
            {
                long created;
                using (var handle = OpenHandle(SyncTerminate, false, id))
                {
                    if (!handle.IsInvalid && identities.TryGetValue(id, out created) && Ours(id, created) && EndHandle(handle, 0)) ended++;
                    else { left++; Log.Write("leftover openvpn " + id + " could not be confirmed ended"); }
                }
            }
            LeftoverCount = left;
            if (ended > 0) { Log.Write("openvpn: " + ended + " leftover process" + (ended == 1 ? "" : "es") + " of earlier attempts ended"); Thread.Sleep(1500); }
            return ended;
        }
        public static bool Running { get { return Ours(pid, pidStart); } }
        public static OpenVpnManagementConnection Session { get { return mgmt; } }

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
                        if (a.Address.AddressFamily == AddressFamily.InterNetwork && a.Address.GetAddressBytes()[0] != 169) return true; // routing is verified independently, and may be unknown
                }
            }
            catch { }
            return false;
        }
        // An adapter alone cannot prove the route. CheckRoute requires management evidence.
        public static void Status(out bool connected, out string text)
        {
            connected = false; text = "";
            if (!Running) return;
            OpenVpnManagementConnection m = mgmt;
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
                    if (!File.Exists(SessionFile)) { if (pid > 0 && MayStillRun(pid, pidStart)) return; if (mgmt != null) { mgmt.Close(); mgmt = null; } pid = 0; pidStart = 0; LetGo(); return; }
                    string[] l = File.ReadAllLines(SessionFile);       // see StatusOf
                    int p, port; long started = 0;
                    if (l.Length < 3 || !int.TryParse(l[0], out p) || !int.TryParse(l[1], out port) || port < 1 || port > 65535) return;
                    if (l.Length < 5 || !long.TryParse(l[3], out started) || started <= 0) return;
                    if (l.Length >= 5 && !ResetPaths.SamePath(l[4], Exe)) { Log.Write("OpenVPN session of another openvpn.exe (" + l[4] + ") - not attached"); return; }
                    string status = StatusOf(l);
                    if (status == "unverified") return;                // whatever is held stays held
                    if (status == "ended") { if (mgmt != null) { mgmt.Close(); mgmt = null; } pid = 0; pidStart = 0; confirmed = false; live = null; LetGo(); return; }
                    if (l.Length > Verified && l[Verified] == "verified") { if (p == pid) confirmed = true; } else if (p != pid) confirmed = false;
                    string[] now = Credentials(cfg);
                    if (p == pid && mgmt != null && mgmt.IsOpen) { mgmt.SetCredentials(now[0], now[1]); return; }
                    if (p != pid) { stoppedOnPurpose = false; live = null; confirmed = l.Length > Verified && l[Verified] == "verified"; }            // another openvpn than the one stopped last
                    livePolicy = l.Length >= 7 ? l[5] : null;
                    liveProtocol = l.Length >= 7 ? l[6] : null;
                    pid = p; pidStart = started != 0 ? started : StartTicks(p);
                    if (!Hold(p, started)) Log.Write("openvpn " + p + ": no handle - recognised by its path and start time");
                    if (mgmt != null) mgmt.Close();
                    mgmt = new OpenVpnManagementConnection(port, Unprotect(l[2]), now[0], now[1], p);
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
            using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", "openvpn\\service", PipeDirection.InOut, PipeOptions.Asynchronous))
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
                MemoryStream ms = new MemoryStream();
                byte[] buf = new byte[4096];
                Stopwatch elapsed = Stopwatch.StartNew();
                try
                {
                    IAsyncResult sent = pipe.BeginWrite(msg, 0, msg.Length, null, null);
                    if (!sent.AsyncWaitHandle.WaitOne(5000)) throw new TimeoutException("OpenVPN service write timed out.");
                    pipe.EndWrite(sent);
                    do
                    {
                        IAsyncResult read = pipe.BeginRead(buf, 0, buf.Length, null, null);
                        if (!read.AsyncWaitHandle.WaitOne((int)Math.Max(0, 15000 - elapsed.ElapsedMilliseconds)))
                            throw new TimeoutException("OpenVPN service response timed out. Check the session before retrying.");
                        int n = pipe.EndRead(read);
                        if (n <= 0) throw new EndOfStreamException("Incomplete OpenVPN service response.");
                        if (ms.Length + n > 65536) throw new IOException("Oversized OpenVPN service response.");
                        ms.Write(buf, 0, n);
                    } while (!pipe.IsMessageComplete);
                }
                finally { Array.Clear(msg, 0, msg.Length); }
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

        // candidate: the text of a config from MakeConfig or RewriteBypass
        public static void Start(string candidate, string user, string pass)
        {
            lock (gate)
            {
                if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(pass))
                    throw new InvalidOperationException("Enter service credentials before restarting OpenVPN.");
                string policy = ConfigPolicy(candidate);
                Directory.CreateDirectory(Dir);
                string ownedName = OwnedConfig(true);
                FindLeftovers();
                if (uncertainOwner) throw new Exception("Another or unverified OpenVPN session exists. Close it in its originating copy first.");
                if (!StopLocked()) throw new Exception("An OpenVPN process may still be running. Resolve it before reconnecting.");
                if (uncertainOwner) throw new Exception("Could not verify other OpenVPN sessions.");
                WriteWhole(Path.Combine(Dir, ownedName), candidate);
                livePolicy = policy; confirmed = false; live = made;
                liveProtocol = candidate.Contains("\nproto tcp") ? "tcp" : "udp";
                int port = FreePort(); string pw = RandomPassword();
                string options = "--config \"" + ownedName + "\" --log \"" + Path.GetFileName(LogFile) + "\" --management 127.0.0.1 " + port + " stdin --management-hold --management-query-passwords";
                startedAt = DateTime.Now;
                try
                {
                    int id = StartViaService(Dir, options, pw + "\n");
                    // the service (checked in StartViaService) says which process it started: held from here on
                    long created = StartTicks(id);
                    if (!Hold(id, created))
                        throw new Exception("The OpenVPN process identity could not be confirmed. Check the previous session before retrying.");
                    pid = id;
                    pidStart = created;
                    stoppedOnPurpose = false;
                    // the management connection is used only after its other end proves to be this openvpn (see OpenVpnManagementConnection.Open)
                    mgmt = new OpenVpnManagementConnection(port, pw, user, pass, id);
                    if (!mgmt.Open(8000)) Log.Write("OpenVPN management interface not reachable yet");
                    // written only now, so that another SouthTray process (the tray, while "--do" runs) attaches only after this one
                    WriteWhole(SessionFile, string.Join("\n", new string[] { id.ToString(), port.ToString(), Protect(pw),
                        pidStart.ToString(), Exe, livePolicy, liveProtocol, "", Dir, OwnSignIn().ToString() }));
                }
                catch (Exception ex)
                {   // Retain verified ownership if termination fails.
                    Log.Write("openvpn start failed: " + ex.Message);
                    if (pid > 0 && !End(pid, pidStart, 0))
                    {
                        Log.Write("openvpn " + pid + " could not be ended. Retaining the handle.");
                        throw;
                    }
                    if (mgmt != null) { mgmt.Close(); mgmt = null; }
                    LetGo(); pid = 0; pidStart = 0; stoppedOnPurpose = true;
                    try { File.Delete(SessionFile); } catch { }
                    // also one the service started without SouthTray learning its id; it may still be on its way when the
                    // service did not answer in time
                    for (int i = 0; EndLeftoversLocked() == 0 && ex is TimeoutException && i < 5; i++) Thread.Sleep(2000);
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
            if (id <= 0)
            {
                string saved = SavedSessionStatus();
                if (saved == "unverified") return false;
                if (saved == "running")
                {
                    string[] record = File.ReadAllLines(SessionFile);
                    if (record.Length < 5 || !int.TryParse(record[0], out id) || !long.TryParse(record[3], out started) || started <= 0) return false;
                }
                if (!Ours(id, started) && MayStillRun(id, started)) return false;
            }
            if (Ours(id, started))
            {
                bool asked = mgmt != null && mgmt.IsOpen;
                if (asked) mgmt.Send("signal SIGTERM");
                // it can hang while closing the TAP adapter; ended, Windows closes the adapter and the service removes routes and DNS
                if (!End(id, started, asked ? 5000 : 0))
                {
                    pid = id; pidStart = started;                // still known, so that the next try ends it
                    Log.Write("openvpn " + id + " could not be ended - its session record stays");
                    return false;
                }
            }
            else if (MayStillRun(id, started)) return false;
            if (mgmt != null) { mgmt.Close(); mgmt = null; }
            LetGo(); pid = 0; pidStart = 0;
            livePolicy = liveProtocol = null; confirmed = false; live = null;
            if (File.Exists(SessionFile)) File.Delete(SessionFile);
            EndLeftoversLocked();
            return LeftoverCount == 0;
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
}
