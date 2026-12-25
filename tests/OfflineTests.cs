#if OFFLINE_TESTS
using System;
using System.Collections.Generic;
using System.IO;

namespace SouthTray
{
    static class OfflineTests
    {
        static void Check(bool ok, string label)
        {
            if (!ok) throw new InvalidOperationException(label);
            Console.WriteLine("PASS " + label);
        }
        static int Main()
        {
            try
            {
                string here = AppDomain.CurrentDomain.BaseDirectory;
                Check(Paths.DataDirectory == here.TrimEnd('\\') && NordExtras.SettingsDir.StartsWith(here) && ResetPaths.Dir.StartsWith(here), "isolated paths");
                TestProfiles();
                TestPreferences();
                TestRoutes();
                TestCommands();
                TestStatus();
                TestParsing();
                Extra on, off; string protocol, id;
                Check(!NordExtras.ParseWishes("tp=1,tp=0", out off, out on, out protocol, out id), "contradictory switches rejected");
                return 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
        }

        static void TestCommands()
        {
            Check(!CommandLine.Valid("connect:group:") && !CommandLine.Valid("connect:quick:extra")
                && !CommandLine.Valid("ovpn-only") && !CommandLine.Valid("mesh:maybe")
                && !CommandLine.Valid("ovpn-bypass:Office,,Home"), "invalid CLI grammar");
            List<string> names = CommandLine.RouteNames("A%2CB,%6Eone");
            Check(names.Count == 2 && names[0] == "A,B" && names[1] == "none"
                && CommandLine.RouteNames("none").Count == 0, "escaped route names");
            Extra off, on; string protocol, id; bool settings;
            Check(NordExtras.ParseWishes("ana=0,settings=0,id=0123abcd", out off, out on, out protocol, out id, out settings)
                && !settings && off == Extra.Analytics && id == "0123abcd", "service-only request scope");
            Check(Nord.ResetSucceeded("finished (id 0123abcd, ok): done", id)
                && !Nord.ResetSucceeded("finished (id 0123abcd, failed): error", id)
                && !Nord.ResetSucceeded("finished (id abcd0123, ok): old", id), "matching reset success only");
            TaskInfo task = new TaskInfo { Parsed = true, Actions = 1, Execs = 1, Command = Paths.Self, Arguments = "--extras $(Arg0)" };
            Check(task.Runs(Paths.Self, "--extras") && !task.ReadyForCurrentUser(), "incomplete task is not ready");
            task.Arguments += " trailing";
            Check(!task.Runs(Paths.Self, "--extras"), "unexpected task argument rejected");
        }

        static void TestStatus()
        {
            NetState state = new NetState { NordTunnelUp = true };
            Check(!state.Verified && state.RouteWarning, "unknown route is not verified");
            state.Route = RouteStatus.Outside;
            Check(!state.Verified && state.RouteWarning, "outside route is not verified");
            state.Route = RouteStatus.Tunnel;
            Check(state.Verified && !state.RouteWarning, "tunnel with verified route");
            Check(OpenVpn.ProbeDestination("1.1.1.1/32 end") != "1.1.1.1", "route probe avoids bypass");
            Directory.CreateDirectory(OpenVpn.Dir);
            File.WriteAllText(Path.Combine(OpenVpn.Dir, "southtray.ovpn"), "proto tcp-client\n# bypass: only end\n");
            Check(OpenVpn.AppliedBypass() == "" && OpenVpn.ConfigTcp == null, "disk config does not establish live state");
            File.WriteAllText(Path.Combine(OpenVpn.Dir, "session.dat"), "broken\n");
            Check(OpenVpn.SavedSessionStatus() == "unverified", "unreadable session blocks cleanup");
            long cpu;
            List<ProcessSample> snapshot = ProcessSnapshot.Take(out cpu);
            int current = System.Diagnostics.Process.GetCurrentProcess().Id;
            Check(snapshot.Exists(delegate(ProcessSample sample) { return sample.Pid == current && sample.Name.Length > 0; })
                && cpu > 0, "native snapshot includes the current process");
        }

        static void TestParsing()
        {
            var names = CountryList.ParseCountries("{ \"Locations\" : [ {\"Country\":{\"Name\":\"Spain\", \"Id\": 1}} ] }");
            Check(names.Count == 1 && names[0] == "Spain", "country cache field order and whitespace");
            foreach (string invalid in new string[] { "{\"k\":1,\"k\":2}", "{\"a\":\"\\z\"}", "[1,]", "{\"Locations\":[" })
            {
                bool objectRejected = false, spanRejected = false;
                try { Json.Parse(invalid); } catch (FormatException) { objectRejected = true; }
                try { JsonScan.Scan(invalid); } catch (FormatException) { spanRejected = true; }
                Check(objectRejected && spanRejected, "both parsers reject " + invalid);
            }
            File.WriteAllText(NordExtras.StateFile, "consent=-1\nconsent=2\n");
            bool rejected = false;
            try { NordExtras.State(true); } catch (InvalidDataException) { rejected = true; }
            Check(rejected, "duplicate restoration record rejected");
        }

        static void TestProfiles()
        {
            Directory.CreateDirectory(NordExtras.SettingsDir);
            string a = Path.Combine(NordExtras.SettingsDir, "00000001.json");
            string b = Path.Combine(NordExtras.SettingsDir, "00000002.json");
            string first = "{\"SettingsDto\":{\"CyberSec\":true,\"ConnectionProtocol\":\"auto\",\"VpnProtocol\":\"udp\"}}";
            string second = "{\"SettingsDto\":{\"CyberSec\":false,\"ConnectionProtocol\":\"other\",\"ConnectionQuery\":{\"Protocol\":\"custom\"}}}";
            File.WriteAllText(a, first);
            File.WriteAllText(b, second);
            File.WriteAllText(a + ".bak", second);
            Check(!NordExtras.ProtocolIs("auto"), "all profiles checked");
            var keys = NordExtras.SwitchesOn(Extra.ThreatProtection);
            string[] none = new string[0];
            Dictionary<string, byte[]> originals;
            var journal = new NordExtras.ProfileJournal();
            NordExtras.Edit(keys, none, "openvpn_tcp", journal, out originals);
            Check(journal.Verify(none, false).Count == 0 && originals.Count == 3, "per-profile edit and verification");
            journal = new NordExtras.ProfileJournal();
            NordExtras.Edit(none, keys, "auto", journal, out originals);
            Check(journal.Verify(keys, true).Count == 0 && File.ReadAllText(a) == first && File.ReadAllText(b) == second &&
                  File.ReadAllText(a + ".bak") == second && !new NordExtras.ProfileJournal().HasProtocol, "exact profile and backup restoration");
            journal = new NordExtras.ProfileJournal();
            NordExtras.Edit(keys, none, "openvpn_tcp", journal, out originals);
            File.WriteAllText(b, File.ReadAllText(b).Replace("openvpn_Tcp_XorTcp", "manual"));
            journal = new NordExtras.ProfileJournal();
            NordExtras.Edit(none, keys, "auto", journal, out originals);
            Check(journal.Verify(keys, true).Count > 0 && File.ReadAllText(b).Contains("manual"), "outside edits preserved");
        }
        static void TestPreferences()
        {
            var first = Settings.Load();
            Check(!first.AllowAnalytics && !first.AllowUpdater && first.AllowDarkWeb && first.AllowThreat, "extras defaults");
            first.RestoreOnStartup = true;
            first.Save();
            var cli = Settings.Load();
            cli.RestoreOnStartup = false;
            cli.Save();
            first.RefreshPreferences();
            Check(!first.RestoreOnStartup, "idle tray observes CLI disconnect");
            first.RestoreOnStartup = true;
            first.Save();
            cli = Settings.Load();
            cli.RestoreOnStartup = false;
            cli.Save();
            first.CloseNordApp = false;
            first.Save();
            var result = Settings.Load();
            Check(!result.RestoreOnStartup && !result.CloseNordApp, "stale tray save preserves CLI disconnect");
        }
        static void TestRoutes()
        {
            string path = RouteList.FilePath;
            File.WriteAllText(path, "off/on | Office | 192.0.2.0/24\n");
            var cfg = Settings.Load();
            cfg.OnlyListed = true;
            string before = OpenVpn.BypassKey(cfg);
            File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddMinutes(-1));
            using (File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                Check(!cfg.ReloadBypassIfChanged() && OpenVpn.BypassKey(cfg) == before, "locked file preserves policy");
            Check(cfg.ReloadBypassIfChanged(), "retry after unlock");
            cfg.Bypass[0].Domains.Add("intranet.example");
            Check(OpenVpn.BypassKey(cfg) == before, "metadata alone does not restart routing");
            bool failed = false;
            using (File.Open(Paths.SettingsFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                cfg.Bypass[0].IncludeSelected = false;
                try { cfg.SaveRouteChoice(false); } catch (IOException) { failed = true; }
            }
            Check(failed && cfg.OnlyListed && cfg.Bypass[0].IncludeSelected, "failed preference write restores prior routing policy");
            File.WriteAllText(path, "on | Office | 192.0.2.0/24 | 203.0.113.1\n");
            Check(!cfg.ReloadBypassIfChanged() && cfg.BypassProblem.Length > 0, "addresses rejected in DNS column");
            File.WriteAllText(path, "");
            Check(cfg.ReloadBypassIfChanged() && cfg.Bypass.Count == 0, "valid empty policy");
        }
    }
}
#endif
