using System;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace SouthTray
{
    // NordVPN's own update feed, the one its updater reads: HKLM\SOFTWARE\NordSec\InstalledProducts\NordVPN names it (FeedUrl),
    // the channel (Channel, empty: "default") and the installed version (CurrentVersion). Each release in the feed has a
    // version, the installer's URL, its SHA-256 and the arguments for a silent installation.
    static class NordFeed
    {
        public sealed class Release { public string Version = "", Url = "", Hash = "", Arguments = ""; }
        const string Key = "SOFTWARE\\NordSec\\InstalledProducts\\NordVPN";
        // NordVPN's download servers; every address of the feed and of the installer, redirects included, must be one
        public static readonly Func<Uri, bool> Hosts = SafeHttp.AllowedHosts(".nordcdn.com");

        static string Value(string name)
        {
            try
            {
                using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (RegistryKey k = b.OpenSubKey(Key)) return k == null ? "" : (k.GetValue(name) as string ?? "");
            }
            catch { return ""; }
        }
        public static string Installed { get { return Value("CurrentVersion"); } }

        // the newest release of the channel if it is newer than the installed version, otherwise null
        public static Release Newer(out string installed)
        {
            installed = Installed;
            Version have;
            if (!System.Version.TryParse(installed, out have)) throw new Exception("the installed NordVPN version is not known (registry: " + Key + ")");
            Uri feed;
            if (!Uri.TryCreate(Value("FeedUrl"), UriKind.Absolute, out feed) || feed.Scheme != "https" || !Hosts(feed))
                throw new Exception("NordVPN's update feed is not an https address at nordcdn.com: " + Value("FeedUrl"));
            string channel = Value("Channel");
            if (!Regex.IsMatch(channel, "^[\\w-]{1,40}$")) channel = "default";
            string xml = SafeHttp.Text(feed.AbsoluteUri, Hosts, 2 * 1048576, 15000);
            System.Xml.XmlDocument doc = new System.Xml.XmlDocument();
            doc.XmlResolver = null;                                     // no external entities
            doc.LoadXml(xml);
            Release best = null; Version bestV = have;
            bool channelSeen = false;
            foreach (System.Xml.XmlNode c in doc.SelectNodes("/channels/channel"))
            {
                System.Xml.XmlAttribute name = c.Attributes["name"];
                if (name == null || name.Value != channel) continue;
                channelSeen = true;
                foreach (System.Xml.XmlNode rel in c.SelectNodes("releases/release"))
                {
                    System.Xml.XmlNode v = rel.SelectSingleNode("version"), u = rel.SelectSingleNode("update");
                    Version ver;
                    if (v == null || u == null || !System.Version.TryParse(v.InnerText.Trim(), out ver) || ver <= bestV) continue;
                    Release x = new Release(); x.Version = ver.ToString();
                    if (u.Attributes["url"] != null) x.Url = u.Attributes["url"].Value;
                    if (u.Attributes["hash"] != null) x.Hash = u.Attributes["hash"].Value;
                    if (u.Attributes["arguments"] != null) x.Arguments = u.Attributes["arguments"].Value;
                    best = x; bestV = ver;
                }
            }
            if (!channelSeen) throw new Exception("NordVPN's update feed has no channel \"" + channel + "\"");
            return best;
        }
    }
}
