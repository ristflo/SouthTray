using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace SouthTray
{
    // Holds the filters as long as the tray wants them (task "SouthTray block"). The block must never outlive the one who can
    // release it: without a word from the tray for two minutes - it ended, crashed or hangs - the filters go. A tray that
    // starts again within that time takes the block over.
    static class BlockHolder
    {
        const int Patience = 120;
        static void Note(string text) { try { SmallLog.Append(ResetPaths.BlockLog, text); } catch { } }

        // "on"                  until the tray releases it
        // "on:<seconds>"        the same, but released after that time whatever the tray says (for a test)
        // "test:<ip>:<seconds>" blocks one address outside the tunnel for that time, without a tray (for a test)
        public static int Run(string what)
        {
            Match on = Regex.Match(what, @"\Aon(?::(\d{1,3}))?\z"), test = Regex.Match(what, @"\Atest:(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,3})\z");
            if (!on.Success && !test.Success) return 2;
            try
            {
                if (test.Success)
                {
                    BlockScope one = BlockScope.Parse("only " + test.Groups[1].Value + "/32");
                    int seconds = int.Parse(test.Groups[2].Value);
                    if (one == null || seconds < 1) return 2;
                    using (TrafficFilters f = new TrafficFilters())
                    {
                        List<FilterRule> rules = BlockRules.Make(one, BlockWorld.Look(""));
                        f.Apply(rules);
                        Note("test: " + test.Groups[1].Value + " is blocked outside the tunnel for " + seconds + " s; " + Summary(rules, f));
                        Thread.Sleep(seconds * 1000);
                    }
                    Note("test: ended, the filters are removed");
                    return 0;
                }
                string sid; using (WindowsIdentity me = WindowsIdentity.GetCurrent()) sid = me.User.Value;
                using (TrafficFilters f = new TrafficFilters())
                    return Serve(BlockPipe.Name(sid), f, BlockWorld.Look, on.Groups[1].Success ? int.Parse(on.Groups[1].Value) : 0, Patience, Note);
            }
            catch (Exception ex) { Note("FAILED, the filters are removed: " + ex.Message); return 1; }
        }
        static string Summary(List<FilterRule> rules, IFilterSet f)
        {
            int apps = 0, tunnels = 0;
            foreach (FilterRule r in rules) if (r.Layer == FilterLayer.ConnectV4) { apps += r.Apps.Count; tunnels += r.Interfaces.Count; }
            TrafficFilters real = f as TrafficFilters;
            return rules.Count + " filters, " + tunnels + " tunnel adapters, " + apps + " programs exempt" + (real != null && real.Unknown > 0 ? " (" + real.Unknown + " times one was not found)" : "");
        }

        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out int process);
        // the tray's file, to exempt it: it has to reach NordVPN's servers to connect again
        static string Client(NamedPipeServerStream pipe)
        {
            try
            {
                int id;
                if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out id)) return "";
                using (Process p = Process.GetProcessById(id)) { string f = p.MainModule.FileName; return Path.GetFileName(f).Equals("SouthTray.exe", StringComparison.OrdinalIgnoreCase) ? f : ""; }
            }
            catch { return ""; }
        }
        static NamedPipeServerStream Open(string name)
        {
            PipeSecurity s = new PipeSecurity();
            using (WindowsIdentity me = WindowsIdentity.GetCurrent()) s.AddAccessRule(new PipeAccessRule(me.User, PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance, AccessControlType.Allow));
            s.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
            return new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, s);
        }

        internal static int Serve(string name, IFilterSet filters, Func<string, BlockWorld> look, int limit, int patience, Action<string> note)
        {
            BlockScope scope = null;
            string client = "", applied = "";
            double started = BlockPipe.Awake(), heard = started, looked = 0;
            int moved = 0;
            NetworkAddressChangedEventHandler onMove = delegate { Interlocked.Exchange(ref moved, 1); };
            // sets the filters when they have to be other ones than those that are set
            Action refresh = delegate
            {
                looked = BlockPipe.Awake();
                List<FilterRule> rules = BlockRules.Make(scope, look(client));
                string now = string.Join("\n", rules.ConvertAll(delegate(FilterRule r) { return r.ToString(); }).ToArray());
                if (now == applied) return;
                filters.Apply(rules);
                applied = now;
                note("on: " + (scope.Only ? "only " + scope.Networks.Count + " networks" : "everything" + (scope.Networks.Count > 0 ? " except " + scope.Networks.Count + " networks" : "")) + " outside the tunnel is blocked; " + Summary(rules, filters));
            };
            // between two messages: why to end now, "" to go on
            Func<string> tick = delegate
            {
                double t = BlockPipe.Awake();
                if (limit > 0 && t - started >= limit) return "the test time of " + limit + " s is over";
                if (t - heard >= patience) return "SouthTray has not answered for " + patience + " s";
                if (scope != null && (Interlocked.Exchange(ref moved, 0) != 0 || t - looked > 30))
                    try { refresh(); } catch (Exception ex) { note("the filters stay as they were: " + ex.Message); }
                return "";
            };
            NetworkChange.NetworkAddressChanged += onMove;
            try
            {
                while (true)
                {
                    using (NamedPipeServerStream pipe = Open(name))
                    {
                        string end;
                        IAsyncResult waiting = pipe.BeginWaitForConnection(null, null);
                        while (!waiting.AsyncWaitHandle.WaitOne(1000))
                            if ((end = tick()).Length > 0) { filters.Dispose(); note("released: " + end); return 0; }
                        try
                        {
                            pipe.EndWaitForConnection(waiting);
                            client = Client(pipe);
                            StreamReader reader = new StreamReader(pipe, new UTF8Encoding(false));
                            StreamWriter writer = new StreamWriter(pipe, new UTF8Encoding(false)); writer.AutoFlush = true;
                            Task<string> line = reader.ReadLineAsync();
                            while (true)
                            {
                                if ((end = tick()).Length > 0) { filters.Dispose(); note("released: " + end); return 0; }
                                if (!line.Wait(1000)) continue;
                                string text = line.Result;
                                if (text == null) break;                      // the tray has gone
                                heard = BlockPipe.Awake();
                                if (text == "release") { filters.Dispose(); note("released by SouthTray"); writer.WriteLine("released"); return 0; }
                                string answer = "on";
                                if (text.StartsWith("scope ", StringComparison.Ordinal))
                                {
                                    BlockScope next = BlockScope.Parse(text.Substring(6)), before = scope;
                                    if (next == null) answer = "failed the networks are not understood";
                                    else
                                        try { scope = next; refresh(); }
                                        catch (Exception ex) { scope = before; answer = "failed " + ex.Message.Replace('\r', ' ').Replace('\n', ' '); note("NOT set: " + ex.Message); }
                                }
                                else if (text != "alive") answer = "failed not understood";
                                else if (scope == null) answer = "failed nothing is blocked yet";
                                writer.WriteLine(answer);
                                line = reader.ReadLineAsync();
                            }
                        }
                        catch (IOException) { }                            // the tray has gone
                        catch (AggregateException) { }
                    }
                }
            }
            finally { NetworkChange.NetworkAddressChanged -= onMove; }
        }
    }
}
