using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SouthTray
{
    enum RouteStatus { Unknown, Tunnel, Outside }

    sealed class NetState
    {
        public bool Adapter, NordTunnelUp, Mesh;        // NordTunnelUp: the tunnel of the NordVPN app
        public bool Tap;                       // ... and it runs over its OpenVPN adapter (TAP), not NordLynx
        public bool OpenVpnTunnelUp;                      // the OpenVPN tunnel
        public string OpenVpnState = "";          // what openvpn reports (CONNECTED, RECONNECTING, ...)
        public string MeshIp = "";
        public bool SelectiveRouting;                      // ... and only the listed networks go into it (OpenVPN, Settings.OnlyListed)
        public RouteStatus Route;
        public bool Changing;                  // the NordVPN app is working on the connection: its routes are there before it is connected
        public bool HasTunnel { get { return NordTunnelUp || OpenVpnTunnelUp; } }
        public bool Verified { get { return HasTunnel && !Changing && Route == RouteStatus.Tunnel; } }
        public bool RouteWarning { get { return HasTunnel && !Verified; } }
        public string RouteMessage
        {
            get { return Changing ? "NordVPN is still working on the connection" : Route == RouteStatus.Unknown ? "Tunnel up, IPv4 route not verified" : "Tunnel up, traffic routed past it"; }
        }
        public bool SameTunnel(NetState o) { return o != null && o.NordTunnelUp == NordTunnelUp && o.Tap == Tap && o.OpenVpnTunnelUp == OpenVpnTunnelUp && o.SelectiveRouting == SelectiveRouting; }
        public bool Same(NetState o) { return SameTunnel(o) && o.Adapter == Adapter && o.OpenVpnState == OpenVpnState && o.Mesh == Mesh && o.MeshIp == MeshIp && o.Route == Route && o.Changing == Changing; }
    }

    sealed class Insights { public string Ip = "", Country = "", City = ""; public bool Protected; }

    // Read the bounded local server cache, then fall back to the API if the layout changes.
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
            try
            {
                using (FileStream fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (StreamReader reader = new StreamReader(fs, new UTF8Encoding(false, true)))
                {
                    if (fs.Length <= 8 * 1048576) r.Countries = ParseCountries(reader.ReadToEnd());
                }
            }
            catch (Exception ex) { Log.Write("Cannot read local country cache: " + ex.Message); }
            return r;
        }

        internal static List<string> ParseCountries(string text)
        {
            List<string> r = new List<string>();
            Dictionary<string, object> root = Json.Obj(Json.Parse(text));
            object locations;
            if (root == null || !root.TryGetValue("Locations", out locations) || !(locations is List<object>)) return r;
            foreach (object item in (List<object>)locations)
            {
                Dictionary<string, object> location = Json.Obj(item);
                object country;
                if (location == null || !location.TryGetValue("Country", out country)) continue;
                string name = Json.Str(Json.Obj(country), "Name");
                if (name.Length > 0 && !r.Contains(name)) r.Add(name);
            }
            r.Sort(StringComparer.CurrentCultureIgnoreCase);
            return r;
        }
    }
}
