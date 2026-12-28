using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace SouthTray
{
    enum FilterLayer { ConnectV4, ConnectV6 }

    // One filter. The kinds of conditions all have to match; within one kind (apps, networks, interfaces) any of them.
    // Of SouthTray's filters a permit always wins over a block.
    sealed class FilterRule
    {
        public string Name = "";
        public FilterLayer Layer;
        public bool Permit, Loopback;
        public List<string> Apps = new List<string>(), Networks = new List<string>();
        public List<ulong> Interfaces = new List<ulong>();
        public int Protocol = -1, Port = -1;                   // the other side's port
        public override string ToString()
        {
            return Layer + "|" + Permit + "|" + Loopback + "|" + string.Join(",", Apps.ToArray()) + "|" + string.Join(",", Networks.ToArray()) + "|" +
                   string.Join(",", Interfaces.ConvertAll(delegate(ulong u) { return u.ToString(); }).ToArray()) + "|" + Protocol + "|" + Port;
        }
    }

    // What the rules need to know about this PC
    sealed class BlockWorld
    {
        public List<ulong> Tunnels = new List<ulong>();                        // the adapters of NordVPN and OpenVPN (LUIDs)
        public List<string> OnLink = new List<string>(), OnLink6 = new List<string>();      // the subnets this PC is on
        public List<string> Dns = new List<string>(), Dns6 = new List<string>();            // the DNS servers of its other adapters
        public List<string> Apps = new List<string>();                         // programs that are never blocked

        [DllImport("iphlpapi.dll")] static extern int ConvertInterfaceGuidToLuid(ref Guid guid, out ulong luid);

        static List<string> known; static double knownAt;
        // client: the tray's file. The programs are looked for every ten minutes only (some of their folders change with updates)
        public static BlockWorld Look(string client)
        {
            BlockWorld w = new BlockWorld();
            foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (Regex.IsMatch(n.Name, @"-\d{4}\z")) continue;               // a filter driver on an adapter, not an adapter
                if (IsTunnel(n.Name, n.Description))
                {
                    Guid g; ulong luid;
                    if (Guid.TryParse(n.Id, out g) && ConvertInterfaceGuidToLuid(ref g, out luid) == 0 && !w.Tunnels.Contains(luid)) w.Tunnels.Add(luid);
                    continue;
                }
                if (n.OperationalStatus != OperationalStatus.Up) continue;
                IPInterfaceProperties p = n.GetIPProperties();
                foreach (UnicastIPAddressInformation a in p.UnicastAddresses) Add(a.Address.AddressFamily == AddressFamily.InterNetwork ? w.OnLink : w.OnLink6, Subnet(a.Address, a.PrefixLength));
                foreach (IPAddress d in p.DnsAddresses) Add(d.AddressFamily == AddressFamily.InterNetwork ? w.Dns : w.Dns6, d.AddressFamily == AddressFamily.InterNetwork ? d + "/32" : Plain(d) + "/128");
            }
            w.Tunnels.Sort(); w.OnLink.Sort(StringComparer.Ordinal); w.OnLink6.Sort(StringComparer.Ordinal); w.Dns.Sort(StringComparer.Ordinal); w.Dns6.Sort(StringComparer.Ordinal);
            if (known == null || BlockPipe.Awake() - knownAt > 600) { known = Programs(); knownAt = BlockPipe.Awake(); }
            w.Apps.AddRange(known);
            if (client.Length > 0) Add(w.Apps, client);
            return w;
        }
        static void Add(List<string> list, string text) { if (text.Length > 0 && !list.Contains(text)) list.Add(text); }
        internal static bool IsTunnel(string name, string description) { return Regex.IsMatch(description + " " + name, "(?i)NordLynx|TAP-Windows|OpenVPN|Data Channel Offload"); }
        static string Plain(IPAddress a) { return new IPAddress(a.GetAddressBytes()).ToString(); }      // without the scope id
        // the subnet of an address of this PC, "" when it is too wide to be one: a network must not be able to exempt
        // half of the internet by handing out a huge subnet
        internal static string Subnet(IPAddress address, int prefix)
        {
            bool v4 = address.AddressFamily == AddressFamily.InterNetwork;
            if (prefix < (v4 ? 16 : 48) || prefix > (v4 ? 32 : 128)) return "";
            byte[] b = address.GetAddressBytes();
            for (int i = 0; i < b.Length; i++) { int bits = Math.Max(0, Math.Min(8, prefix - i * 8)); b[i] &= (byte)(0xFF << (8 - bits)); }
            return new IPAddress(b) + "/" + prefix;
        }

        // Never blocked: what sets the VPN up again (NordVPN, OpenVPN, this helper; the tray is added above), and the
        // security and management tools of the PC: they have to stay reachable whatever happens to the VPN.
        static List<string> Programs()
        {
            List<string> r = new List<string>();
            string files = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), x86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                   data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string[] tools = { "CrowdStrike", "Tenable", "ServiceNow", "Windows Defender", "Windows Defender Advanced Threat Protection", "Microsoft Intune Management Extension",
                               "SentinelOne", "Sophos", "Rapid7", "Qualys", "Trellix", "McAfee", "ESET", "Bitdefender", "Cisco\\AMP", "Palo Alto Networks\\Traps", "Trend Micro" };
            List<string> folders = new List<string>(new string[] { Path.Combine(files, "NordVPN"), Path.Combine(data, "Microsoft\\Windows Defender\\Platform"), Path.Combine(windows, "CCM") });
            foreach (string t in tools) { folders.Add(Path.Combine(files, t)); folders.Add(Path.Combine(x86, t)); }
            string ovpn = OpenVpnSetup.Exe;
            if (ovpn.Length > 0) folders.Add(Path.GetDirectoryName(ovpn));
            foreach (string f in folders) Exes(f, 0, r);
            if (File.Exists(ResetPaths.AdminExe)) Add(r, ResetPaths.AdminExe);
            r.Sort(StringComparer.OrdinalIgnoreCase);
            return r;
        }
        static void Exes(string folder, int depth, List<string> r)
        {
            if (depth > 6 || r.Count > 2000) return;
            try
            {
                if (!Directory.Exists(folder) || (depth > 0 && (File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0)) return;
                foreach (string f in Directory.GetFiles(folder, "*.exe")) if (!r.Contains(f)) r.Add(f);
                foreach (string d in Directory.GetDirectories(folder)) Exes(d, depth + 1, r);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }              // a folder that lets nobody in: its programs are not listed
        }
    }

    // The filters for a scope. They are the same whether the VPN is connected or not: what belongs into the tunnel may leave
    // through a tunnel adapter only. So nothing gets out in the moment the tunnel goes, before anybody could react.
    // Not covered: WSL and Hyper-V machines behind Windows' address translation. Their packets do not pass the layers of the
    // host (tried on 2026-12-28, also the forward layer); only permanent Hyper-V firewall rules would reach them.
    static class BlockRules
    {
        // Windows' kernel: the outer connection of some tunnels, and that of security tools whose driver connects by itself
        public const string Kernel = "System";
        // never through the tunnel anyway: private networks, carrier NAT and Meshnet, link-local, multicast, broadcast
        static readonly string[] Local = { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32" };
        const string Internet6 = "2000::/3";                    // all public IPv6 addresses

        public static List<FilterRule> Make(BlockScope scope, BlockWorld w)
        {
            List<FilterRule> r = new List<FilterRule>();
            if (!scope.Any) return r;
            string svchost = ResetPaths.SystemTool("svchost.exe");
            foreach (bool v6 in new bool[] { false, true })
            {
                // no IPv6 network can be listed: with "only", IPv6 never goes through the tunnel
                if (v6 && scope.Only) continue;
                FilterLayer connect = v6 ? FilterLayer.ConnectV6 : FilterLayer.ConnectV4;
                List<string> near = new List<string>(v6 ? w.OnLink6 : w.OnLink), dns = v6 ? w.Dns6 : w.Dns;
                if (!v6)
                {
                    foreach (string n in Local) if (!near.Contains(n)) near.Add(n);
                    if (!scope.Only) foreach (string n in scope.Networks) if (!near.Contains(n)) near.Add(n);
                }
                r.Add(new FilterRule { Name = "this PC itself", Layer = connect, Permit = true, Loopback = true });
                if (w.Tunnels.Count > 0) r.Add(new FilterRule { Name = "through the tunnel", Layer = connect, Permit = true, Interfaces = w.Tunnels });
                for (int i = 0; i < w.Apps.Count; i += 100)
                    r.Add(new FilterRule { Name = "VPN clients and security tools", Layer = connect, Permit = true, Apps = w.Apps.GetRange(i, Math.Min(100, w.Apps.Count - i)) });
                // not everything of it: Windows sends the pings of all programs from its kernel
                foreach (int protocol in new int[] { 6, 17 })
                    r.Add(new FilterRule { Name = "tunnels and security drivers in Windows' kernel", Layer = connect, Permit = true, Apps = new List<string> { Kernel }, Protocol = protocol });
                if (near.Count > 0) r.Add(new FilterRule { Name = "local and excluded networks", Layer = connect, Permit = true, Networks = near });
                r.Add(new FilterRule { Name = "name lookups of Windows", Layer = connect, Permit = true, Apps = new List<string> { svchost }, Port = 53 });
                if (dns.Count > 0) r.Add(new FilterRule { Name = "DNS servers of this PC", Layer = connect, Permit = true, Apps = new List<string> { svchost }, Networks = dns });
                r.Add(new FilterRule { Name = "address of this PC (DHCP)", Layer = connect, Permit = true, Apps = new List<string> { svchost }, Protocol = 17, Port = v6 ? 547 : 67 });
                FilterRule b = new FilterRule { Name = "outside the tunnel", Layer = connect };
                if (v6) b.Networks.Add(Internet6); else if (scope.Only) b.Networks.AddRange(scope.Networks);
                r.Add(b);
            }
            return r;
        }
    }
}
