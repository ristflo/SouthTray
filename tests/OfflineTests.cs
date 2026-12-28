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
                TestWishes();
                TestTasks();
                TestResetCycle();
                TestTrust();
                TestRecords();
                TestDownloads();
                TestAppEvidence();
                TestSessions();
                TestMigration();
                TestRouteChoice();
                TestReturnedSwitches();
                TestLeftOver();
                TestAppStart();
                TestSharedTasks();
                TestAnalysis();
                TestBlockRules();
                TestBlockChoice();
                TestNordRepair();
                TestNordResumes();
                TestVersion();
                TestBlockPipe();
                return 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
        }

        // the option, the task and the record as the rules in AppStart see them
        sealed class FakeStart : AppStart.World
        {
            public Dictionary<string, string> Records = new Dictionary<string, string>();
            public string Option = "False", Id = "nord|args|me";
            public OtherTask State = OtherTask.Enabled;
            public bool Running, OtherStarts, OptionLocked, TaskLocked, EndsAfterSwitch;
            public override string Get(string name) { string v; return Records.TryGetValue(name, out v) ? v : null; }
            public override void Set(string name, string value) { if (value == null) Records.Remove(name); else Records[name] = value; }
            public override bool AppRunning() { return Running; }
            public override string Minimized() { return Option; }
            public override void SetMinimized(string from, string to) { if (OptionLocked || Option != from) throw new IOException("locked"); Option = to; }
            public override OtherTask Task(out string identity) { identity = Id; return State; }
            public override void SwitchTask(string identity, bool on)
            {
                if (TaskLocked || identity != Id) throw new IOException("task");
                State = on ? OtherTask.Enabled : OtherTask.Disabled;
                if (EndsAfterSwitch) throw new IOException("ended here");
            }
            public override bool ACopyStartsWithWindows() { return OtherStarts; }
        }
        static FakeStart NewStart() { FakeStart w = new FakeStart(); AppStart.Now = w; return w; }
        static void TestAppStart()
        {
            AppStart.World real = AppStart.Now;
            try
            {
                // "start minimized"
                FakeStart w = NewStart();
                Check(AppStart.Prepare(false) && w.Option == "True", "background start: option on");
                w.Running = true;
                Check(!AppStart.GiveBackMinimized() && w.Option == "True" && AppStart.MinimizedPending, "option kept while the app runs");
                w.Running = false;
                Check(AppStart.GiveBackMinimized() && w.Option == "False" && w.Records.Count == 0, "option back once the app is gone");
                w = NewStart(); w.Option = "true";
                Check(!AppStart.Prepare(false) && !AppStart.GiveBackMinimized() && w.Option == "true" && w.Records.Count == 0, "the user's own option stays on");
                Check(AppStart.Prepare(true) && w.Option == "False" && AppStart.GiveBackMinimized() && w.Option == "true", "opened with its window: option off for that start, exact value back");
                w = NewStart();
                AppStart.Prepare(false); w.Option = "False";
                Check(!AppStart.GiveBackMinimized() && w.Option == "False" && w.Records.Count == 0, "option changed by somebody else stays");
                w = NewStart(); AppStart.Prepare(false);
                Check(AppStart.Prepare(true) == false && w.Option == "False" && w.Records.Count == 0, "background start given back before the user's start");
                w = NewStart(); w.OptionLocked = true;
                Check(Error(delegate { AppStart.Prepare(false); }).Length > 0 && w.Records.Count == 0, "failed change leaves no record");
                w = NewStart(); w.Option = "maybe";
                Check(Error(delegate { AppStart.Prepare(true); }).Length > 0 && w.Option == "maybe" && w.Records.Count == 0, "unknown option value untouched");
                w = NewStart(); w.Option = null;
                Check(!AppStart.Prepare(false) && !AppStart.Prepare(true) && w.Records.Count == 0, "app without the option");
                w = NewStart(); w.Running = true; w.Option = "True";
                Check(!AppStart.Prepare(true) && w.Option == "True", "running app: option untouched");
                w = NewStart(); AppStart.Prepare(false); w.OptionLocked = true;
                Check(Error(delegate { AppStart.GiveBackMinimized(); }).Length > 0 && AppStart.MinimizedPending, "failed hand-back is kept for later");

                // NordVPN's own start at sign-in
                w = NewStart();
                Check(AppStart.TakeSignIn().Contains("disabled") && w.State == OtherTask.Disabled && AppStart.TakeSignIn() == "", "sign-in task disabled once");
                Check(AppStart.GiveBackSignIn().Contains("enabled again") && w.State == OtherTask.Enabled && w.Records.Count == 0, "sign-in task given back");
                w = NewStart(); w.State = OtherTask.Disabled;
                Check(AppStart.TakeSignIn() == "" && AppStart.GiveBackSignIn() == "" && w.State == OtherTask.Disabled, "task that was off before stays off");
                w = NewStart(); AppStart.TakeSignIn(); w.State = OtherTask.Enabled;
                Check(AppStart.TakeSignIn().Contains("leaves it on") && AppStart.TakeSignIn() == "" && w.State == OtherTask.Enabled, "task enabled again by the user stays on");
                Check(AppStart.GiveBackSignIn() == "" && AppStart.TakeSignIn().Contains("disabled"), "unticked and ticked: SouthTray takes it again");
                w = NewStart(); AppStart.TakeSignIn(); w.Id = "nord|new|me";
                Check(AppStart.GiveBackSignIn() == "" && w.State == OtherTask.Disabled && w.Records.Count == 0, "changed task is not enabled");
                w = NewStart(); AppStart.TakeSignIn(); w.Id = "nord|new|me"; w.State = OtherTask.Enabled;
                Check(AppStart.TakeSignIn().Contains("disabled") && AppStart.GiveBackSignIn().Length > 0 && w.State == OtherTask.Enabled, "replaced task is taken and given back");
                w = NewStart(); w.State = OtherTask.Foreign;
                Check(AppStart.TakeSignIn() == "" && w.Records.Count == 0, "unknown task untouched");
                w = NewStart(); w.TaskLocked = true;
                Check(Error(delegate { AppStart.TakeSignIn(); }).Length > 0 && w.State == OtherTask.Enabled, "task that cannot be disabled");
                w.TaskLocked = false;
                Check(AppStart.TakeSignIn().Contains("disabled"), "disabled at the next try");
                w = NewStart(); w.EndsAfterSwitch = true;
                Error(delegate { AppStart.TakeSignIn(); }); w.EndsAfterSwitch = false;
                Check(w.State == OtherTask.Disabled && AppStart.GiveBackSignIn().Length > 0 && w.State == OtherTask.Enabled, "ended right after disabling: still given back");
                w = NewStart(); AppStart.TakeSignIn(); w.State = OtherTask.Missing; AppStart.TakeSignIn();
                Check(w.Records.Count == 0, "task gone: nothing to give back");
                w = NewStart(); w.Records["SignInTask"] = "left";
                Check(AppStart.TakeSignIn() == "" && w.State == OtherTask.Enabled, "opt-out of the install script");

                // removing SouthTray
                List<string> done = new List<string>();
                w = NewStart(); AppStart.Prepare(false); AppStart.TakeSignIn();
                Check(AppStart.GiveBackAll(done) && done.Count == 2 && w.Option == "False" && w.State == OtherTask.Enabled && w.Records.Count == 0, "removal gives back both");
                w = NewStart(); AppStart.Prepare(false); AppStart.TakeSignIn(); w.OtherStarts = true;
                Check(AppStart.GiveBackAll(done) && w.Option == "False" && w.State == OtherTask.Disabled && w.Records.Count == 1, "another copy starts with Windows: the task stays its business");
                w = NewStart(); AppStart.Prepare(false); w.Running = true;
                Check(!AppStart.GiveBackAll(done) && w.Option == "True" && AppStart.MinimizedPending, "removal waits for the running app");

                // what 1.14 and 1.15 changed without a record
                const string at = "2026-12-25 23:23:45  ", off = at + "NordVPN's own start at sign-in disabled (task \"NordVPN scheduled start\"): x\r\n";
                w = NewStart(); w.Option = "True"; w.State = OtherTask.Disabled;
                AppStart.TakeOverUnrecorded(at + "started 1.14 (x\r\n" + off + at + "started 1.15 (x\r\n");
                Check(w.Records.Count == 2 && AppStart.GiveBackMinimized() && w.Option == "False" && AppStart.GiveBackSignIn().Length > 0 && w.State == OtherTask.Enabled, "changes of 1.15 given back");
                foreach (string log in new string[] { "", at + "started 1.13 (x\r\n", off + at + "started 1.15 (x\r\n" + at + "started 1.16 (x\r\n", off + at + "started 1.15 (x\r\n" + at + "started 1.16.0 (x\r\n" })
                {
                    w = NewStart(); w.Option = "True"; w.State = OtherTask.Disabled;
                    AppStart.TakeOverUnrecorded(log);
                    Check(w.Records.Count == 0, "nothing taken over: " + (log.Length == 0 ? "no log" : log.Substring(log.LastIndexOf("started"), 12)));
                }
                w = NewStart(); w.State = OtherTask.Disabled;
                AppStart.TakeOverUnrecorded(at + "started 1.15 (x\r\n");
                Check(w.Records.Count == 0, "task disabled by the user before 1.15 stays the user's");
            }
            finally { AppStart.Now = real; }
            Check(!Autostart.OffIn(null) && !Autostart.OffIn(new byte[] { 2, 0 }) && Autostart.OffIn(new byte[] { 3, 0 }), "startup entry switched off in Task Manager");
        }

        // ---- "Block traffic while the VPN is interrupted"
        // what Windows does with SouthTray's filters: a permit that matches wins, else a block that matches, else it passes
        static bool Passes(List<FilterRule> rules, FilterLayer layer, string app, string ip, ulong adapter, int protocol = 6, int port = 443, bool loopback = false)
        {
            bool blocked = false;
            foreach (FilterRule r in rules)
            {
                if (r.Layer != layer || (r.Loopback && !loopback) || (r.Protocol >= 0 && r.Protocol != protocol) || (r.Port >= 0 && r.Port != port)) continue;
                if (r.Apps.Count > 0 && !r.Apps.Exists(delegate(string a) { return a.Equals(app, StringComparison.OrdinalIgnoreCase); })) continue;
                if (r.Interfaces.Count > 0 && !r.Interfaces.Contains(adapter)) continue;
                if (r.Networks.Count > 0 && !r.Networks.Exists(delegate(string n) { return In(ip, n); })) continue;
                if (r.Permit) return true;
                blocked = true;
            }
            return !blocked;
        }
        static bool In(string ip, string network)
        {
            string[] p = network.Split('/');
            byte[] a = System.Net.IPAddress.Parse(ip).GetAddressBytes(), b = System.Net.IPAddress.Parse(p[0]).GetAddressBytes();
            if (a.Length != b.Length) return false;
            for (int i = 0; i < int.Parse(p[1]); i++) if (((a[i / 8] ^ b[i / 8]) & (0x80 >> (i % 8))) != 0) return false;
            return true;
        }
        static BlockWorld World()
        {
            BlockWorld w = new BlockWorld(); w.Tunnels.Add(7); w.OnLink.Add("198.51.100.0/24"); w.OnLink6.Add("2001:db8:1::/64"); w.Dns.Add("9.9.9.9/32"); w.Apps.Add("C:\\vpn\\openvpn.exe");
            return w;
        }
        static void TestBlockRules()
        {
            string dns = ResetPaths.SystemTool("svchost.exe"); const string web = "C:\\web.exe", vpn = "C:\\VPN\\openvpn.exe";
            FilterLayer c4 = FilterLayer.ConnectV4, c6 = FilterLayer.ConnectV6;
            List<FilterRule> all = BlockRules.Make(BlockScope.Parse("all 203.0.113.0/24"), World());
            Check(!Passes(all, c4, web, "1.1.1.1", 1) && Passes(all, c4, web, "1.1.1.1", 7), "block: only through the tunnel");
            Check(!Passes(all, c4, web, "1.1.1.1", 1, 17, 53) && !Passes(all, c4, web, "1.1.1.1", 1, 1, 0), "block: no program's own DNS, no ping");
            Check(Passes(all, c4, web, "203.0.113.9", 1) && !Passes(all, c4, web, "203.0.114.9", 1), "block: an excluded network goes out directly");
            Check(Passes(all, c4, web, "10.1.2.3", 1) && Passes(all, c4, web, "192.168.0.1", 1) && Passes(all, c4, web, "100.87.1.2", 1) && Passes(all, c4, web, "198.51.100.77", 1) && Passes(all, c4, web, "224.0.0.251", 1), "block: local networks and Meshnet stay");
            Check(!Passes(all, c4, web, "172.32.0.1", 1) && !Passes(all, c4, web, "11.0.0.1", 1) && !Passes(all, c4, web, "192.169.0.1", 1), "block: the neighbours of private networks do not");
            Check(Passes(all, c4, vpn, "1.1.1.1", 1) && Passes(all, c4, BlockRules.Kernel, "1.1.1.1", 1) && Passes(all, c4, BlockRules.Kernel, "1.1.1.1", 1, 17, 51820), "block: VPN clients and Windows' kernel pass");
            Check(!Passes(all, c4, BlockRules.Kernel, "1.1.1.1", 1, 1, 0) && Passes(all, c4, BlockRules.Kernel, "10.1.1.1", 1, 1, 0), "block: pings, which the kernel sends for all programs");
            Check(Passes(all, c4, dns, "8.8.8.8", 1, 17, 53) && Passes(all, c4, dns, "9.9.9.9", 1) && Passes(all, c4, dns, "1.1.1.1", 1, 17, 67) && !Passes(all, c4, dns, "8.8.8.8", 1), "block: name lookups and DHCP of Windows, nothing else of svchost");
            Check(Passes(all, c4, web, "127.0.0.1", 1, 6, 80, true) && Passes(all, c6, web, "::1", 1, 6, 80, true), "block: this PC itself");
            Check(!Passes(all, c6, web, "2606:4700::1111", 1) && Passes(all, c6, web, "2001:db8:1::5", 1) && Passes(all, c6, web, "fe80::1", 1) && Passes(all, c6, vpn, "2606:4700::1111", 1), "block: public IPv6");
            List<FilterRule> only = BlockRules.Make(BlockScope.Parse("only 1.1.1.1/32 203.0.113.0/24"), World());
            Check(!Passes(only, c4, web, "1.1.1.1", 1) && !Passes(only, c4, web, "203.0.113.9", 1) && Passes(only, c4, web, "1.1.1.1", 7) && Passes(only, c4, web, "1.1.1.2", 1) && Passes(only, c6, web, "2606:4700::1111", 1), "block: only the listed networks");
            Check(BlockRules.Make(BlockScope.Parse("only"), World()).Count == 0, "block: nothing listed, nothing blocked");
            BlockWorld bare = new BlockWorld(); List<FilterRule> r = BlockRules.Make(BlockScope.Parse("all"), bare);
            Check(!Passes(r, c4, web, "1.1.1.1", 7) && r.TrueForAll(delegate(FilterRule x) { return !x.Permit || x.Loopback || x.Apps.Count + x.Networks.Count + x.Interfaces.Count > 0; }), "block: no tunnel adapter is no open door");
            foreach (string bad in new string[] { null, "", "none", "all 1.2.3.4", "all 1.2.3.4/0", "all 1.2.3.4/24", "all 1.2.3.400/32", "all  1.2.3.4/32", "only 1.2.3.4/33", "all 1.2.3.4/32\n", "ALL" })
                Check(BlockScope.Parse(bad) == null, "block: not understood: " + (bad ?? "null").Replace("\n", "\\n"));
            Check(BlockScope.FromPolicy("") == "all" && BlockScope.FromPolicy("end") == "all" && BlockScope.FromPolicy("1.2.3.4/32 end") == "all 1.2.3.4/32" && BlockScope.FromPolicy("only 1.2.3.4/32 end") == "only 1.2.3.4/32" && BlockScope.FromPolicy("only end") == "only", "block: from the way to route");
            Func<string, int, string> subnet = delegate(string ip, int n) { return BlockWorld.Subnet(System.Net.IPAddress.Parse(ip), n); };
            Check(subnet("128.0.5.9", 1) == "" && subnet("20.1.2.3", 15) == "" && subnet("20.1.2.3", 20) == "20.1.0.0/20" && subnet("2001:db8::5", 64) == "2001:db8::/64" && subnet("2001:db8::5", 3) == "", "block: a huge subnet is not local");
            Check(BlockWorld.IsTunnel("OpenVPN TAP-Windows6", "TAP-Windows Adapter V9") && BlockWorld.IsTunnel("NordLynx", "NordLynx Tunnel") && !BlockWorld.IsTunnel("Ethernet 2", "Intel(R) Ethernet Connection"), "block: tunnel adapters");
            if (IntPtr.Size == 8)
                Check(System.Runtime.InteropServices.Marshal.SizeOf(typeof(TrafficFilters.Filter)) == 200 && System.Runtime.InteropServices.Marshal.SizeOf(typeof(TrafficFilters.Condition)) == 40
                    && System.Runtime.InteropServices.Marshal.SizeOf(typeof(TrafficFilters.Session)) == 72 && System.Runtime.InteropServices.Marshal.SizeOf(typeof(TrafficFilters.SubLayer)) == 72, "block: layout of Windows' structures");
        }
        static void TestVersion()
        {
            Check(System.Text.RegularExpressions.Regex.IsMatch(AppInfo.Version, @"\A\d+\.\d+\.\d+\z") && AppInfo.FileVersion == AppInfo.Version + ".0", "version: major.minor.patch");
            string longest = "VPN connected (OpenVPN, listed networks only) - Vienna, Austria - Meshnet on", tip = Tray.TipText(longest, 127);
            Check(tip == "SouthTray " + AppInfo.Version + "\n" + longest && tip.Length <= 127, "tooltip: version and the whole state");
            tip = Tray.TipText(longest, 63); Check(tip.Length == 63 && tip.StartsWith("SouthTray " + AppInfo.Version + "\nVPN connected") && tip.EndsWith("..."), "tooltip: shortened at the end");
        }
        static void TestNordResumes()
        {
            Settings s = new Settings { RestoreOnStartup = true, Client = "openvpn" };
            Check(ConnectionCoordinator.Unwanted(s, false, true, false), "Meshnet: NordVPN's own tunnel is not wanted with OpenVPN");
            Check(!ConnectionCoordinator.Unwanted(s, true, true, false) && !ConnectionCoordinator.Unwanted(s, false, false, false) && !ConnectionCoordinator.Unwanted(s, false, true, true), "Meshnet: a tunnel from before, none, or the app's window open");
            s.Client = "nordvpn"; Check(!ConnectionCoordinator.Unwanted(s, false, true, false), "Meshnet: NordVPN's tunnel is wanted");
            s.RestoreOnStartup = false; Check(ConnectionCoordinator.Unwanted(s, false, true, false), "Meshnet: NordVPN's tunnel after a disconnect by choice");
        }
        static void TestNordRepair()
        {
            NetState none = new NetState(), nord = new NetState { NordTunnelUp = true }, ovpn = new NetState { OpenVpnTunnelUp = true };
            Settings s = new Settings { RestoreOnStartup = true, Client = "nordvpn" };
            Check(Tray.RepairFor(s, none, false, "Connected", true, true) == Tray.Repair.Connect, "lost NordVPN tunnel: connected again");
            Check(Tray.RepairFor(s, none, false, "Connected", false, true) == Tray.Repair.Wait && Tray.RepairFor(s, none, false, "Connected", true, false) == Tray.Repair.Wait, "lost NordVPN tunnel: waits for the service and the network");
            Check(Tray.RepairFor(s, none, false, "Disconnected", true, true) == Tray.Repair.Drop && Tray.RepairFor(s, none, false, "", true, true) == Tray.Repair.Drop, "lost NordVPN tunnel: disconnected in the app, or not known");
            Check(Tray.RepairFor(s, none, true, "Connected", true, true) == Tray.Repair.Drop, "lost NordVPN tunnel: the app runs");
            Check(Tray.RepairFor(s, nord, false, "Connected", true, true) == Tray.Repair.Drop && Tray.RepairFor(s, ovpn, false, "Connected", true, true) == Tray.Repair.Drop, "lost NordVPN tunnel: a tunnel is there again");
            s.Client = "openvpn";
            Check(Tray.RepairFor(s, none, false, "Connected", true, true) == Tray.Repair.Drop, "lost NordVPN tunnel: OpenVPN chosen meanwhile");
            s.Client = "nordvpn"; s.RestoreOnStartup = false;
            Check(Tray.RepairFor(s, none, false, "Connected", true, true) == Tray.Repair.Drop, "lost NordVPN tunnel: disconnected by choice");
        }
        static void TestBlockChoice()
        {
            NetState none = new NetState(), nord = new NetState { NordTunnelUp = true }, ovpn = new NetState { OpenVpnTunnelUp = true };
            Settings s = new Settings { BlockInterrupted = true, RestoreOnStartup = true };
            s.Bypass = new List<RouteEntry> { new RouteEntry { Name = "a", BypassSelected = true, Networks = new List<string> { "203.0.113.0/24" } } };
            Check(!new Settings().BlockInterrupted && Tray.BlockFor(new Settings { RestoreOnStartup = true }, nord, false, false, "") == null, "block: off by default");
            Check(Tray.BlockFor(s, nord, false, false, "") == "all" && Tray.BlockFor(s, none, false, false, "") == "all", "block: NordVPN app, everything");
            s.Client = "openvpn";
            Check(Tray.BlockFor(s, none, false, false, "") == "all 203.0.113.0/24" && Tray.BlockFor(s, ovpn, false, true, "only 1.2.3.4/32 end") == "only 1.2.3.4/32" && Tray.BlockFor(s, nord, false, false, "") == "all", "block: what the tunnel has that is up");
            s.OnlyListed = true;
            Check(Tray.BlockFor(s, none, false, false, "") == null, "block: only, but nothing ticked");
            s.OnlyListed = false;
            Check(Tray.BlockFor(s, none, true, false, "") == null, "block: the user allowed traffic");
            s.RestoreOnStartup = false;
            Check(Tray.BlockFor(s, none, false, false, "") == null, "block: disconnected by choice");
            Check(Tray.MissingText(true, none, false, true).Contains("blocked") && Tray.MissingText(true, none, true, true).Contains("blocked") && !Tray.MissingText(true, none, false).Contains("blocked"), "block: the warning says so");
            TaskInfo t = new TaskInfo { Lookup = TaskLookup.Found, Parsed = true, Actions = 1, Execs = 1, Command = ResetPaths.AdminExe, Arguments = "--block $(Arg0)", UserId = "S-1-5-21-1-2-3-1002" };
            Check(BlockTask.OursIn(t) && !BlockTask.Usable(t) && ResetSetup.SharedWith("x", "S-1-5-21-1-2-3-1001", new string[0], new string[0], new TaskInfo(), new TaskInfo(), t).Count == 1, "block: task of another account");
        }
        sealed class FakeFilters : IFilterSet
        {
            public volatile List<FilterRule> Set; public volatile bool Gone, Refuse; public int Applied; public volatile int Takes;
            public void Apply(List<FilterRule> rules) { System.Threading.Thread.Sleep(Takes); if (Refuse) throw new IOException("refused by Windows"); Set = rules; Applied++; }
            public void Dispose() { Set = null; Gone = true; }
        }
        static bool Soon(Func<bool> what, int ms = 8000) { for (int t = 0; t < ms; t += 50) { if (what()) return true; System.Threading.Thread.Sleep(50); } return what(); }
        static void TestBlockPipe()
        {
            string name = "SouthTray-test-" + Guid.NewGuid().ToString("N");
            FakeFilters f = null; int started = 0, patience = 60, limit = 0; bool refuse = false; System.Threading.Thread helper = null;
            Func<string> start = delegate
            {
                started++; FakeFilters mine = f = new FakeFilters { Refuse = refuse }; int p = patience, l = limit;
                helper = new System.Threading.Thread(delegate() { try { BlockHolder.Serve(name, mine, delegate { return World(); }, l, p, delegate(string text) { }); } catch (Exception ex) { Console.WriteLine("helper: " + ex.Message); } });
                helper.IsBackground = true; helper.Start(); return "";
            };
            TrafficBlock b = new TrafficBlock(name, start);
            b.Want(null); Check(started == 0 && !b.On, "block: no helper without a wish");
            b.Want("all"); Check(Soon(delegate { return b.On; }) && started == 1 && !Passes(f.Set, FilterLayer.ConnectV4, "x", "1.1.1.1", 1), "block: on through the pipe");
            b.Want("only 1.2.3.4/32"); Check(Soon(delegate { return Passes(f.Set, FilterLayer.ConnectV4, "x", "1.1.1.1", 1) && !Passes(f.Set, FilterLayer.ConnectV4, "x", "1.2.3.4", 1); }) && started == 1, "block: other networks, same helper");
            b.Want(null); Check(Soon(delegate { return f.Gone && !b.On; }) && helper.Join(3000), "block: released, the helper ends");
            b.Want("all"); Check(Soon(delegate { return b.On; }) && started == 2, "block: on again");
            b.Stop(5000); Check(f.Gone && helper.Join(3000), "block: released when SouthTray ends");
            // the tray crashes: its pipe closes without a word
            patience = 2; start();
            using (var pipe = new System.IO.Pipes.NamedPipeClientStream(".", name, System.IO.Pipes.PipeDirection.InOut))
            {
                pipe.Connect(3000); StreamWriter w = new StreamWriter(pipe); w.AutoFlush = true; StreamReader r = new StreamReader(pipe);
                w.WriteLine("alive"); Check(r.ReadLine().StartsWith("failed"), "block: alive alone blocks nothing");
                w.WriteLine("scope all 1.2.3.4/0"); Check(r.ReadLine().StartsWith("failed") && f.Set == null, "block: a scope that is not understood sets nothing");
                w.WriteLine("scope all"); Check(r.ReadLine() == "on" && f.Set != null, "block: set");
            }
            Check(!f.Gone && Soon(delegate { return f.Gone; }) && helper.Join(3000), "block: released some time after a crash of SouthTray");
            // a restarted tray takes the block over
            patience = 6; start(); FakeFilters same = f; int before = started;
            using (var pipe = new System.IO.Pipes.NamedPipeClientStream(".", name, System.IO.Pipes.PipeDirection.InOut)) { pipe.Connect(3000); StreamWriter w = new StreamWriter(pipe); w.AutoFlush = true; w.WriteLine("scope all"); new StreamReader(pipe).ReadLine(); }
            b = new TrafficBlock(name, start); b.Want("all");
            Check(Soon(delegate { return b.On; }) && started == before && f == same && !f.Gone && f.Applied == 1, "block: taken over by a restarted SouthTray"); b.Stop(5000);
            // the helper ends (test time over): the tray notices and starts another one
            patience = 60; limit = 1; b = new TrafficBlock(name, delegate { string s = start(); limit = 0; return s; }); b.Want("all"); before = started;
            Check(Soon(delegate { return started == before + 2 || (started >= 2 && b.On && f.Set != null && limit == 0 && helper.IsAlive && !f.Gone && started > before + 1); }, 15000) && Soon(delegate { return b.On; }), "block: set again when the helper has gone"); b.Stop(5000);
            refuse = true; b = new TrafficBlock(name, start); b.Want("all");
            Check(Soon(delegate { return b.Problem.Contains("refused"); }) && !b.On, "block: Windows refuses, and it is said"); b.Stop(5000);
            b = new TrafficBlock(name + "-none", delegate { return "not there"; }); b.Want("all"); Check(Soon(delegate { return b.Problem == "not there"; }) && !b.On, "block: no task"); b.Stop(3000);
            // the helper is busy for seconds when the block is to go: it is not waited for
            refuse = false; name += "-busy"; int ended = 0; string cannot = "it still runs";
            b = new TrafficBlock(name, start, delegate { ended++; if (cannot.Length == 0) f.Dispose(); return cannot; }); b.Want("all");
            Check(Soon(delegate { return b.On; }), "block: on before the helper is busy");
            f.Takes = 6000; b.Want("only 1.2.3.4/32"); System.Threading.Thread.Sleep(300); b.Want(null);
            Check(Soon(delegate { return ended > 0; }, 2000) && b.On && !f.Gone, "block: a helper that cannot be ended is not taken for released");
            cannot = ""; Check(Soon(delegate { return !b.On && f.Gone; }, 2500), "block: a busy helper is ended"); b.Stop(3000);
        }
        static void TestSharedTasks()
        {
            const string me = "S-1-5-21-1-2-3-1001";
            string here = AppDomain.CurrentDomain.BaseDirectory, self = Path.Combine(here, "SouthTray.exe"), copy = Path.Combine(here, "copy.exe");
            File.WriteAllText(copy, "");
            TaskInfo none = new TaskInfo();
            Func<string, string, TaskInfo> task = delegate(string user, string what) { return new TaskInfo { Lookup = TaskLookup.Found, Parsed = true, Actions = 1, Execs = 1, Command = ResetPaths.AdminExe, Arguments = what + " $(Arg0)", UserId = user }; };
            TaskInfo reset = task(me, "--reset-service"), extras = task(me, "--extras");
            string[] nobody = new string[0];
            Check(ResetSetup.SharedWith(self, me, nobody, new string[] { self, "", Path.Combine(here, "gone.exe") }, reset, extras).Count == 0, "last copy removes the tasks");
            Check(ResetSetup.SharedWith(self, me, new string[] { copy }, new string[] { copy }, reset, extras).Count == 1, "another copy keeps the tasks");
            Check(ResetSetup.SharedWith(self, me, new string[] { "" }, nobody, reset, extras).Count == 1, "unknown running copy keeps the tasks");
            Check(ResetSetup.SharedWith(self, me, nobody, nobody, reset, task("S-1-5-21-1-2-3-1002", "--extras")).Count == 1
                && ResetSetup.SharedWith(self, me, nobody, nobody, task("S-1-5-21-1-2-3-1002", "--reset-service"), none).Count == 1, "tasks of another account stay");
            Check(ResetSetup.SharedWith(self, me, nobody, nobody, new TaskInfo { Lookup = TaskLookup.Inaccessible }, none).Count == 1, "unreadable task stays");
            TaskInfo foreign = task("S-1-5-21-1-2-3-1002", "--reset-service"); foreign.Command = copy;
            Check(ResetSetup.SharedWith(self, me, nobody, nobody, foreign, none).Count == 0, "a foreign task says nothing about SouthTray");
        }

        static void TestCommands()
        {
            Check(!CommandLine.Valid("connect:group:") && !CommandLine.Valid("connect:quick:extra")
                && !CommandLine.Valid("ovpn-only") && !CommandLine.Valid("mesh:maybe")
                && !CommandLine.Valid("ovpn-bypass:Office,,Home"), "invalid CLI grammar");
            List<string> names = CommandLine.RouteNames("A%2CB,%6Eone");
            Check(names.Count == 2 && names[0] == "A,B" && names[1] == "none"
                && CommandLine.RouteNames("none").Count == 0, "escaped route names");
            const string id = "0123abcd";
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
            Check(Tray.MissingText(true, state, false) == "" && Tray.MissingText(false, new NetState(), true) == "", "no warning with a tunnel, or when no VPN is wanted");
            Check(Tray.MissingText(true, new NetState(), true).StartsWith("VPN not connected yet\n") && Tray.MissingText(true, new NetState(), false).StartsWith("VPN not connected\n")
                && Tray.MissingText(true, new NetState { NordTunnelUp = true, Changing = true }, false).Contains("still working"), "warning while a wanted VPN is missing");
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
            Dictionary<string, byte[]> originals, after;
            var journal = new NordExtras.ProfileJournal();
            NordExtras.Edit(keys, none, "openvpn_tcp", journal, out originals, out after);
            Check(journal.Verify(none, false).Count == 0 && originals.Count == 3, "per-profile edit and verification");
            journal = new NordExtras.ProfileJournal();
            NordExtras.Edit(none, keys, "auto", journal, out originals, out after);
            Check(journal.Verify(keys, true).Count == 0 && File.ReadAllText(a) == first && File.ReadAllText(b) == second &&
                  File.ReadAllText(a + ".bak") == second && !new NordExtras.ProfileJournal().HasProtocol, "exact profile and backup restoration");
            journal = new NordExtras.ProfileJournal();
            NordExtras.Edit(keys, none, "openvpn_tcp", journal, out originals, out after);
            File.WriteAllText(b, File.ReadAllText(b).Replace("openvpn_Tcp_XorTcp", "manual"));
            journal = new NordExtras.ProfileJournal();
            NordExtras.Edit(none, keys, "auto", journal, out originals, out after);
            Check(journal.Verify(keys, true).Count > 0 && File.ReadAllText(b).Contains("manual"), "outside edits preserved");

            // one replacement fails: everything is as before; an undo that fails, too, names the file and keeps a copy
            foreach (string f in Directory.GetFiles(ResetPaths.Dir, "southtray-profiles*")) File.Delete(f);
            File.WriteAllText(a, first); File.WriteAllText(b, first); File.WriteAllText(a + ".bak", first);
            int calls = 0;
            NordExtras.FailReplace = delegate(string f) { return ++calls == 2; };
            string error = Error(delegate { NordExtras.Edit(new string[] { "CyberSec" }, none, null, new NordExtras.ProfileJournal(), out originals, out after); });
            Check(error.Contains("files from before are back") && File.ReadAllText(a) == first && File.ReadAllText(b) == first && File.ReadAllText(a + ".bak") == first, "failed edit restores every file");
            calls = 0;
            NordExtras.FailReplace = delegate(string f) { return ++calls >= 2; };
            error = Error(delegate { NordExtras.Edit(new string[] { "CyberSec" }, none, null, new NordExtras.ProfileJournal(), out originals, out after); });
            NordExtras.FailReplace = null;
            Check(error.Contains("NOT put back") && Directory.GetDirectories(ResetPaths.Dir, "nordvpn-settings-before-*").Length == 1, "failed undo reported, copy kept");
            // a layout that is not understood: nothing at all is changed
            foreach (string f in Directory.GetFiles(ResetPaths.Dir, "southtray-profiles*")) File.Delete(f);
            string odd = "{\"SettingsDto\":{\"LastRunAppVersion\":9,\"ConnectionProtocol\":42,\"VpnProtocol\":\"udp\"}}";
            File.WriteAllText(a, first); File.WriteAllText(b, odd); File.WriteAllText(a + ".bak", first);
            error = Error(delegate { NordExtras.Edit(none, none, "openvpn_tcp", new NordExtras.ProfileJournal(), out originals, out after); });
            Check(error.Contains("nothing changed") && File.ReadAllText(a) == first && File.ReadAllText(b) == odd, "incompatible profile changes nothing");
            Check(!NordExtras.ProtocolKnown && !NordExtras.ProtocolPending("openvpn_tcp"), "unknown protocol field is not a pending change");
            File.WriteAllText(b, "{\"SettingsDto\":{\"CyberSec\":true}}");
            Check(Error(delegate { NordExtras.Edit(none, none, "openvpn_tcp", new NordExtras.ProfileJournal(), out originals, out after); }).Contains("no ConnectionProtocol") && File.ReadAllText(a) == first, "missing protocol field changes nothing");
        }
        static string Error(Action work)
        {
            try { work(); } catch (Exception ex) { return ex.Message; }
            return "";
        }

        static void TestWishes()
        {
            Check(NordExtras.Wish.Parse("tp=1,tp=0") == null, "contradictory switches rejected");
            NordExtras.Wish w = NordExtras.Wish.Parse("ana=0,settings=0,id=0123abcd");
            Check(w != null && !w.AllowSettings && w.Off == Extra.Analytics && w.Id == "0123abcd", "service-only request scope");
            string text = NordExtras.Wishes(Extra.ThreatProtection | Extra.DarkWebMonitor, "openvpn_tcp", "0123abcd", true, Extra.DarkWebMonitor);
            w = NordExtras.Wish.Parse(text);
            Check(w != null && w.Skip == Extra.DarkWebMonitor && w.Off == (Extra.ThreatProtection | Extra.DarkWebMonitor) && w.On == (Extra.Updater | Extra.Analytics) && w.Protocol == "openvpn_tcp", "request with an extra left alone");
            foreach (string bad in new string[] { "", null, "tp=0\n", "tp=0,id=0123abcg", "tp=1,skip=tp", "tp=0,settings=0,vp=a", "tp=0;dwm=0" })
                Check(NordExtras.Wish.Parse(bad) == null, "request rejected: " + (bad ?? "null").Trim());
        }

        static string TaskXml(string settings, string triggers, string principal, string arguments)
        {
            return "<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers>" + triggers + "</Triggers><Principals><Principal>" + principal +
                   "</Principal></Principals><Settings>" + settings + "</Settings><Actions><Exec><Command>\"" + ResetPaths.AdminExe + "\"</Command><Arguments>" + arguments + "</Arguments></Exec></Actions></Task>";
        }
        static void TestTasks()
        {
            string me; using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent()) me = identity.User.Value;
            string mine = "<UserId>" + me + "</UserId><RunLevel>HighestAvailable</RunLevel><LogonType>InteractiveToken</LogonType>";
            Directory.CreateDirectory(ResetPaths.Dir);
            File.WriteAllText(ResetPaths.AdminExe, "not a helper");
            Func<string, TaskInfo> read = delegate(string xml) { TaskInfo i = new TaskInfo { Lookup = TaskLookup.Found }; TaskInfo.Read(i, xml); return i; };
            TaskInfo good = read(TaskXml("", "", mine, "--reset-service $(Arg0)"));
            Check(good.AsRegistered && good.ReadyForCurrentUser() && ResetTask.KindOf(good) == ResetKind.Admin && ResetTask.TakesId(good), "own reset task recognized");
            Check(!good.SafeHelper && !ResetTask.Usable(good), "reset refused with a helper of unknown level");
            Check(!read(TaskXml("<Enabled>false</Enabled>", "", mine, "--reset-service $(Arg0)")).AsRegistered, "disabled task refused");
            Check(!read(TaskXml("<AllowStartOnDemand>false</AllowStartOnDemand>", "", mine, "--reset-service $(Arg0)")).AsRegistered, "task without start on demand refused");
            Check(!read(TaskXml("", "<BootTrigger />", mine, "--reset-service $(Arg0)")).AsRegistered, "task with a trigger refused");
            Check(!read(TaskXml("", "", mine.Replace(me, "S-1-5-18"), "--reset-service $(Arg0)")).ReadyForCurrentUser(), "task of another account refused");
            File.Delete(ResetPaths.AdminExe);
            Check(HelperFile.LevelIn("1.16 helper-level 6") == 6 && HelperFile.LevelIn("1.16 helper-level 6 x") == 0 && HelperFile.LevelIn(null) == 0, "helper level text");
            Check(AppInfo.SafeLevel <= AppInfo.HelperLevel && HelperFile.LevelIn(AppInfo.HelperLevelText) == AppInfo.HelperLevel, "own helper is safe");
            string script = ResetPaths.LegacyScript;
            Check(ResetTask.RunsScript("-NoProfile -ExecutionPolicy Bypass -File \"" + script + "\"", script) && !ResetTask.RunsScript("-File \"C:\\other.ps1\" \"" + script + "\"", script)
                && !ResetTask.RunsScript("-File \"" + script + "\" -More", script), "legacy script task only with that script");
            Check(!RequestId.Valid("0123abcd\n") && RequestId.Valid(RequestId.New()), "request id");
        }

        sealed class FakeService : ServiceReset.ISteps
        {
            public string Fails = ""; public int Starts; public bool Up = true;
            bool Do(string step) { if (Fails == step + "!") throw new InvalidOperationException(step); return Fails != step; }
            public bool Stop() { bool ok = Do("stop"); if (ok) Up = false; return ok; }
            public bool Start() { Starts++; Up = Do("start"); return Up; }
            public bool Traffic() { return Do("traffic"); }
            public bool Running() { return Up && Fails != "crash"; }
            public void Say(string text) { }
        }
        static void TestResetCycle()
        {
            Check(ServiceReset.Cycle(new FakeService(), null).Ok, "reset succeeds");
            foreach (string f in new string[] { "stop", "stop!", "start", "start!", "traffic", "traffic!", "crash" })
            {
                FakeService s = new FakeService { Fails = f }; bool ran = false;
                ServiceReset.Result r = ServiceReset.Cycle(s, delegate { ran = true; });
                Check(!r.Ok && s.Starts == 1 && ran == !f.StartsWith("stop") && r.Changed == ran, "reset fails, start tried once: " + f);
            }
            FakeService changed = new FakeService();
            ServiceReset.Result c = ServiceReset.Cycle(changed, delegate { throw new IOException("disk"); });
            Check(c.ChangeFailed && c.Change == "disk" && c.Running && changed.Starts == 1, "failed change starts the service again");
            Check(!ServiceReset.Carries(false, false, false) && ServiceReset.Carries(false, null, false) && ServiceReset.Carries(false, false, null) && ServiceReset.Carries(true, false, false), "unreadable tunnel counts as connected");
        }

        static void TestTrust()
        {
            Check(Authenticode.Compare("AA", 0, "aa", Authenticode.UntrustedRoot, "x") == "" && Authenticode.Compare("AA", 0, "BB", 0, "x") != ""
                && Authenticode.Compare("AA", 0, "AA", 1, "x") != "" && Authenticode.Compare("", Authenticode.NoSignature, "", Authenticode.NoSignature, "x") == ""
                && Authenticode.Compare("", 5, "", Authenticode.NoSignature, "x") != "" && Authenticode.Compare("", Authenticode.NoSignature, "", 5, "x") != "", "pair decision");
            var s = new System.Security.AccessControl.DirectorySecurity();
            s.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICIIO;GA;;;CO)");
            Check(HelperFolder.Unsafe(FileAttributes.Directory, s) == "", "normal helper folder accepted");
            Check(HelperFolder.Unsafe(FileAttributes.Directory | FileAttributes.ReparsePoint, s) != "", "linked helper folder refused");
            s.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)");
            Check(HelperFolder.Unsafe(FileAttributes.Directory, s) != "", "helper folder others can change refused");
            s.SetSecurityDescriptorSddlForm("O:BUG:BAD:P(A;OICI;FA;;;SY)");
            Check(HelperFolder.Unsafe(FileAttributes.Directory, s) != "", "helper folder of another owner refused");
            const string pkg = "C:\\Apps\\Microsoft.DesktopAppInstaller_";
            Check(AdminSetup.NewestWinget(new string[] { pkg + "1.9.0.0_x64__8wekyb3d8bbwe", pkg + "1.30.1.0_x64__8wekyb3d8bbwe", pkg + "9.0.0.0_x64__other", pkg + "2.0.0.0_neutral_~_8wekyb3d8bbwe" }) == pkg + "1.30.1.0_x64__8wekyb3d8bbwe"
                && AdminSetup.NewestWinget(new string[0]) == "", "newest App Installer package");
        }

        static void TestRecords()
        {
            RequestResult.Write("0123abcd", "finished (id 0123abcd, ok): done\r\nmore");
            string line;
            Check(RequestResult.Read("0123abcd", out line) && Nord.ResetSucceeded(line, "0123abcd") && !RequestResult.Read("0123abce", out line) && !RequestResult.Read("..", out line), "result of one request");
            string log = Path.Combine(ResetPaths.Dir, "logs", "test.log");
            File.WriteAllText(log, new string('x', 99) + "\n" + string.Join("\n", new List<string>(System.Linq.Enumerable.Repeat(new string('y', 99), 3000)).ToArray()) + "\n");
            SmallLog.Append(log, "last line");
            string text = File.ReadAllText(log);
            Check(new FileInfo(log).Length < SmallLog.Limit && text.EndsWith("last line\r\n") && !text.Contains("x") && !File.Exists(log + ".new"), "log keeps its newer half");

            // both records at once: neither is trusted, neither is overwritten
            foreach (string f in new string[] { NordExtras.StateFile, OldNames.StateFile }) File.Delete(f);
            var state = new Dictionary<string, int>(); state["consent"] = 2;
            File.WriteAllText(OldNames.StateFile, "consent=1\n");
            AdminExtras.SaveForTest(state);
            Check(!File.Exists(OldNames.StateFile) && NordExtras.State(true)["consent"] == 2, "old record takes the new name");
            File.WriteAllText(OldNames.StateFile, "consent=1\n");
            Check(Error(delegate { NordExtras.State(true); }).Length > 0 && Error(delegate { AdminExtras.SaveForTest(state); }).Length > 0 && File.ReadAllText(OldNames.StateFile) == "consent=1\n", "two records are refused");
            foreach (string f in new string[] { NordExtras.StateFile, OldNames.StateFile }) File.Delete(f);

            Directory.CreateDirectory(ResetPaths.Updates);
            Check(PendingUpdate.Blocks() == "", "no update pending");
            string folder = Path.Combine(ResetPaths.Updates, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            using (var me = System.Diagnostics.Process.GetCurrentProcess())
            {
                PendingUpdate.Write(me, folder);
                Check(PendingUpdate.Blocks().Length > 0, "running installer blocks");
                string[] l = File.ReadAllLines(PendingUpdate.FilePath); l[1] = "1"; File.WriteAllLines(PendingUpdate.FilePath, l);
            }
            Check(PendingUpdate.Blocks() == "", "another process with the same id does not block");
            PendingUpdate.Clean();
            Check(!Directory.Exists(folder) && !File.Exists(PendingUpdate.FilePath), "ended update cleaned up");
            File.WriteAllText(PendingUpdate.FilePath, "?");
            Check(PendingUpdate.Blocks().Length > 0, "unreadable update record blocks");
            File.Delete(PendingUpdate.FilePath);
        }

        sealed class Drip : MemoryStream
        {
            public Drip(int n) : base(new byte[n]) { }
            public override int Read(byte[] b, int at, int n) { System.Threading.Thread.Sleep(20); return base.Read(b, at, 1); }
        }
        static void TestDownloads()
        {
            var sw = System.Diagnostics.Stopwatch.StartNew(); bool ended = false;
            try { SafeHttp.Copy(new Drip(1000), Stream.Null, 5000, sw, 200); } catch (TimeoutException) { ended = true; }
            Check(ended && sw.ElapsedMilliseconds < 5000, "slow download ends in time");
            Check(Error(delegate { SafeHttp.Copy(new MemoryStream(new byte[100]), Stream.Null, 50, System.Diagnostics.Stopwatch.StartNew(), 5000); }).Length > 0, "large download refused");
        }

        static void TestAppEvidence()
        {
            DateTime day = DateTime.Today.AddDays(-2), born = day.AddHours(10);
            Nord.AppEvent e = new Nord.AppEvent { When = born.AddSeconds(5), State = "Connected" };
            Check(Nord.Eligible(e, born, born.AddSeconds(10)) && !Nord.Eligible(e, born, born.AddSeconds(8)) && !Nord.Eligible(e, born.AddSeconds(6), born.AddSeconds(20))
                && !Nord.Eligible(null, born, born) && !Nord.Eligible(new Nord.AppEvent { When = born, State = "Connecting" }, born, born.AddMinutes(1)), "close evidence rule");
            string logs = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "applogs"), why;
            Directory.CreateDirectory(logs);
            Check(Nord.LastEvent(logs, out why) == null && why.Length > 0, "no app log is no evidence");
            string first = Path.Combine(logs, "app-" + day.ToString("yyyyMMdd") + ".log"), second = Path.Combine(logs, "app-" + day.ToString("yyyyMMdd") + "_001.log");
            const string connected = "[10:00:01.000]  VpnConnectionState change: Connected\n", connecting = "[10:00:01.000] VpnConnectionState change: Connecting\n";
            File.WriteAllText(first, connected);
            e = Nord.LastEvent(logs, out why);
            Check(e != null && e.State == "Connected" && e.When == day.AddHours(10).AddSeconds(1), "last app event");
            // the same number of bytes, another state: the polling cache would not notice
            File.WriteAllText(first, connecting);
            e = Nord.LastEvent(logs, out why);
            Check(e != null && e.State == "Connecting", "replaced log is read anew");
            File.WriteAllText(first, connected + "[10:00:02.000] VpnConnectionState change: Conn");
            Check(Nord.LastEvent(logs, out why) == null && why.Length > 0, "incomplete last line is no evidence");
            File.WriteAllText(first, "[23:59:59.000] VpnConnectionState change: Connecting\n[00:00:02.000] VpnConnectionState change: Disconnected\n");
            e = Nord.LastEvent(logs, out why);
            Check(e != null && e.State == "Disconnected" && e.When == day.AddDays(1).AddSeconds(2), "log across midnight");
            File.WriteAllText(second, "[11:00:00.000] nothing about the state\n");
            Check(Nord.LastEvent(logs, out why).State == "Disconnected", "new log without a state: the one before counts");
            File.WriteAllText(second, "[11:00:00.000] Changing UI state to: Connecting\n");
            Check(Nord.LastEvent(logs, out why).State == "Connecting", "new log counts first");
            NetState st = new NetState { NordTunnelUp = true, Route = RouteStatus.Tunnel, Changing = true };
            Check(!st.Verified && st.RouteWarning, "a tunnel in the making is not verified");
        }

        static string Pem(string name, byte[] bytes) { return "-----BEGIN " + name + "-----\n" + Convert.ToBase64String(bytes) + "\n-----END " + name + "-----"; }
        static void TestSessions()
        {
            string own = "southtray-" + Guid.NewGuid().ToString("N") + ".ovpn", cmd = "openvpn --config \"" + own + "\" --log \"x\" --management 127.0.0.1 1 stdin --management-hold --more";
            string[] old = { "1", "2", "pw", "3", "exe", "end", "udp" }, now = { "1", "2", "pw", "3", "exe", "end", "udp", "", "C:\\copy one", "4" };
            Func<string> says = delegate { return cmd; }, silent = delegate { return ""; }, other = delegate { return cmd.Replace(own, "southtray-" + Guid.NewGuid().ToString("N") + ".ovpn"); };
            Check(OpenVpn.Foreign(now, "c:\\Copy One\\", 4, own, says) == null && OpenVpn.Foreign(now, "C:\\copy one", 4, own, silent) == null, "own session accepted");
            Check(OpenVpn.Foreign(now, "C:\\copy two", 4, own, says) != null, "copied session record refused");
            Check(OpenVpn.Foreign(now, "C:\\copy one", 5, own, says) != null, "session of another sign-in refused");
            Check(OpenVpn.Foreign(now, "C:\\copy one", 4, own, other) != null, "session with another configuration refused");
            Check(OpenVpn.Foreign(old, "C:\\copy one", 4, own, says) == null && OpenVpn.Foreign(old, "C:\\copy one", 4, own, silent) != null, "older record needs the command line");

            Settings cfg = new Settings();
            RouteEntry e = new RouteEntry { Name = "Lab", BypassSelected = true, IncludeSelected = true }; e.Networks.Add("103.86.96.0/24"); cfg.Bypass.Add(e);
            Check(Error(delegate { OpenVpn.RequireUsableRoutes(cfg); }).Contains("Lab"), "direct route over NordVPN's DNS refused");
            cfg.OnlyListed = true; Check(Error(delegate { OpenVpn.RequireUsableRoutes(cfg); }) == "", "the same network into the tunnel is fine");
            cfg.OnlyListed = false; e.Networks[0] = "103.86.97.0/24"; Check(Error(delegate { OpenVpn.RequireUsableRoutes(cfg); }) == "", "neighbouring network accepted");

            // a route change is put together from the checked values only
            string ca;
            using (var key = System.Security.Cryptography.RSA.Create())
            {
                var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=test", (System.Security.Cryptography.RSA)key, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
                using (var cert = request.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(1))) ca = Pem("CERTIFICATE", cert.RawData);
            }
            string text = "client\nproto udp\nremote 192.0.2.7 1194\nremote evil.example 1\nverify-x509-name aa1.nordvpn.com name\nverb 4\nup \"cmd.exe\"\nsetenv marker 1\n# bypass: end\nkey-direction 1\n<ca>\n" + ca +
                "\n</ca>\n<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n" + new string('a', 512) + "\n-----END OpenVPN Static key V1-----\n</tls-auth>\n";
            string made = OpenVpn.RebuildForTest(text, cfg);
            Check(made != null && !made.Contains("cmd.exe") && !made.Contains("marker") && !made.Contains("evil") && made.Contains("remote 192.0.2.7 1194\n") && made.Contains("\nverb 2\n")
                && made.Contains("verify-x509-name aa1.nordvpn.com name\n") && OpenVpn.ConfigPolicy(made) == OpenVpn.BypassKey(cfg), "route change takes checked values only");
            Check(OpenVpn.RebuildForTest(text.Replace("aa1.nordvpn.com", "aa1.example.com"), cfg) == null, "config for another host refused");
            Check(OpenVpn.CountryIds("[]").Count == 0 && OpenVpn.CountryIds("[{\"id\":7,\"name\":\"Spain\"}]")["Spain"] == 7, "country ids");
        }

        static void TestMigration()
        {
            foreach (string f in new string[] { Paths.SettingsFile, RouteList.FilePath }) File.Delete(f);
            Directory.CreateDirectory(RouteList.FilePath);                 // a folder of that name: the list cannot be written
            File.WriteAllText(Paths.SettingsFile, "ovpn_bypass_custom=192.0.2.0/24\nlookup=1\n");
            Settings s = Settings.Load();
            Check(s.BypassProblem.Length > 0 && Error(s.RequireRoutes).Length > 0, "failed move of old routes is reported");
            s.Lookup = false; s.Save();
            Check(File.ReadAllText(Paths.SettingsFile).Contains("ovpn_bypass_custom=192.0.2.0/24"), "old routes stay until they are moved");
            Directory.Delete(RouteList.FilePath);
            Check(s.ReloadBypassIfChanged() && s.BypassProblem == "" && s.Bypass.Exists(delegate(RouteEntry e) { return e.BypassSelected && e.NetworksText == "192.0.2.0/24"; }), "old routes moved at the next try");
            s.Lookup = true; s.Save();
            Check(!File.ReadAllText(Paths.SettingsFile).Contains("ovpn_bypass_custom"), "old keys go afterwards");
            File.Delete(RouteList.FilePath);
            File.WriteAllText(Paths.SettingsFile, "ovpn_bypass_custom=nonsense\n");
            s = Settings.Load();
            Check(s.BypassProblem.Contains("nonsense") && !File.Exists(RouteList.FilePath), "invalid old route is said");
            File.Delete(Paths.SettingsFile);

            // one device is one line, whatever its name holds
            s = Settings.Load(); s.RestoreOnStartup = false;
            s.Peers = new List<Peer> { new Peer { Name = "pc", Ip = "100.64.0.1", Os = "linux\nwant_vpn=1" }, new Peer { Name = "a|b", Ip = "100.64.0.2", Os = "" }, new Peer { Name = "B\u00fcro", Ip = "100.64.0.3", Os = "windows" } };
            s.Self = "me\r\nwant_vpn=1"; s.Save();
            s = Settings.Load();
            Check(!s.RestoreOnStartup && s.Peers.Count == 1 && s.Peers[0].Name == "B\u00fcro", "device fields cannot add settings");
            s.Client = "nordvpn"; s.Trying = "openvpn"; s.Save();
            Check(s.OpenVpnMode && !Settings.Load().OpenVpnMode, "a client only tried is not saved");

            string from = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "old copy"), to = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "new copy");
            Directory.CreateDirectory(from); Directory.CreateDirectory(Path.Combine(to, "settings.txt.takeover"));
            File.WriteAllText(Path.Combine(from, "settings.txt"), "s"); File.WriteAllText(Path.Combine(from, "bypass-networks.txt"), "r");
            Check(Error(delegate { TakeOver.Copy(from, to); }).Length > 0 && !File.Exists(Path.Combine(to, "settings.txt")), "interrupted take-over leaves no settings");
            Directory.Delete(Path.Combine(to, "settings.txt.takeover"));
            TakeOver.Copy(from, to);
            Check(File.ReadAllText(Path.Combine(to, "settings.txt")) == "s" && File.ReadAllText(Path.Combine(to, "bypass-networks.txt")) == "r", "take-over finished at the next try");
        }

        static void TestRouteChoice()
        {
            for (int stop = 1; stop <= 3; stop++)
            {
                File.Delete(Settings.PendingFile);
                File.WriteAllText(RouteList.FilePath, "off | Office | 192.0.2.0/24\n");
                Settings s = Settings.Load(); s.OnlyListed = false; s.Save();
                s.Bypass[0].IncludeSelected = true;
                Settings.StopAt = stop;
                try { s.SaveRouteChoice(true); } catch (ApplicationException) { }
                Settings.StopAt = 0;
                Settings now = Settings.Load();
                Check(now.BypassProblem == "" && now.OnlyListed == (stop > 1) && now.Bypass[0].IncludeSelected == (stop > 1) && !File.Exists(Settings.PendingFile)
                    && Directory.GetFiles(Paths.DataDirectory, "bypass-networks.txt.*.bak").Length == 0, "interrupted route choice, point " + stop);
                Check(Settings.Load().OnlyListed == (stop > 1), "and again, point " + stop);
            }
            File.WriteAllLines(Settings.PendingFile, new string[] { "1", "00", RouteList.FilePath + ".missing.bak" });
            Settings odd = Settings.Load();
            Check(odd.BypassProblem.Length > 0 && Error(odd.RequireRoutes).Length > 0 && File.Exists(Settings.PendingFile), "unclear route choice blocks");
            File.Delete(Settings.PendingFile);
            // an edit that keeps the file's time
            Settings t = Settings.Load(); DateTime time = File.GetLastWriteTimeUtc(RouteList.FilePath);
            File.AppendAllText(RouteList.FilePath, "on | Home | 198.51.100.0/24\n"); File.SetLastWriteTimeUtc(RouteList.FilePath, time);
            Check(RouteList.ChangedOutside && Error(t.SaveBypass).Length > 0 && File.ReadAllText(RouteList.FilePath).Contains("Home"), "edit with an unchanged time is not overwritten");
        }

        static void TestReturnedSwitches()
        {
            DateTime now = new DateTime(2026, 12, 28, 12, 0, 0);
            Settings s = Settings.Load();
            s.AccountSwitches = new List<string>(); s.SwitchWatch = new List<string> { "DarkWebMonitor" }; s.ExtrasTried = "2026-12-27 12:00:00";
            var on = new List<string> { "CyberSec", "DarkWebMonitor" };
            List<string> back = ConnectionCoordinator.Returned(s, on, now);
            Check(back.Count == 1 && back[0] == "DarkWebMonitor", "only a switch seen off can come back");
            Check(ConnectionCoordinator.Returned(s, on, now.AddDays(4)).Count == 0, "days later it is a new choice");
            ConnectionCoordinator.LeaveReturned(s, back);
            s = Settings.Load();
            Check(s.AccountSwitches.Count == 1 && s.SwitchWatch.Count == 0, "returned switch is remembered");
        }

        static void TestAnalysis()
        {
            string half = 1.5.ToString("0.00"), one = 1.ToString("0.00");
            Check(AnalysisForm.Span(59.9) == "59 s" && AnalysisForm.Span(60) == "1 min" && AnalysisForm.Span(5400) == 1.5.ToString("0.0") + " h", "age by measured seconds");
            Check(AnalysisForm.PerHour(1572864, 3600) == " (+" + half + " MB / h)" && AnalysisForm.PerHour(-524288, 1800) == " (-" + one + " MB / h)" && AnalysisForm.PerHour(5, 0) == "" && AnalysisForm.PerHour(5, -3600) == "", "folder growth by measured seconds");
        }

        static void TestLeftOver()
        {
            string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "leftover");
            Directory.CreateDirectory(Path.Combine(dir, "openvpn"));
            File.WriteAllText(Path.Combine(dir, "settings.txt"), ""); File.WriteAllText(Path.Combine(dir, "openvpn\\owner.id"), "");
            Check(ResetSetup.LeftOver(dir).Contains("nothing else is in that folder"), "own folder can go");
            File.WriteAllText(Path.Combine(dir, "openvpn\\my own.ovpn"), "");
            Check(ResetSetup.LeftOver(dir).Contains("keep those"), "foreign file in the openvpn folder is kept");
            Check(ResetSetup.LeftOver(Path.Combine(dir, "missing")).Contains("could not be looked at"), "unreadable folder is never called empty");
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
