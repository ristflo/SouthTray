using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

namespace SouthTray
{
    // Each extra that SouthTray is to keep off (see src\SouthTray.Shared\NordExtras.cs):
    //   1. its service (Threat Protection, the updater): disabled first (so that nothing starts it again), then stopped;
    //      its process is ended only if it does not stop within 20 s. The start type before is remembered.
    //   2. its switches in NordVPN's settings (Threat Protection and its parts with CyberSec, Dark Web Monitor): set to
    //      off while nordvpn-service is stopped - the same restart as the reset -, each one that was on remembered. Not
    //      while NordVPN's tunnel is connected or its app runs (deferred: SouthTray asks again).
    // Each extra that may run again: its service gets its start type back and its switches are switched on again - only
    // what SouthTray had changed.
    // The last line in setup-southtray.log is "<date> <time>  extras finished (id <id>, <outcome>): ...", which SouthTray
    // waits for; it reads it from the request's own file (RequestResult).
    static class AdminExtras
    {
        public enum Outcome { Ok, Deferred, Partial, Failed }
        static void Note(string text) { AdminSetup.Note("extras: " + text); }
        static void Finish(string id, Outcome o, string text)
        {
            string line = "extras finished" + (id != null ? " (id " + id + ", " + o.ToString().ToLowerInvariant() + ")" : o == Outcome.Failed ? " with an error" : "") + ": " + text;
            RequestResult.Write(id, line);
            AdminSetup.Note(line);
        }
        static int Code(Outcome o) { return o == Outcome.Ok || o == Outcome.Deferred ? 0 : o == Outcome.Partial ? 3 : 1; }

        // --extras <wishes>: what the tray wants, e.g. "tp=0,dwm=0,upd=1,ana=0,vp=a,id=0123abcd"
        public static int Wishes(string text)
        {
            NordExtras.Wish w = NordExtras.Wish.Parse(text);
            if (w == null) { Finish(null, Outcome.Failed, "not understood: \"" + text.Replace('\r', ' ').Replace('\n', ' ') + "\""); return 2; }
            return Apply(w);
        }
        public static int Off() { return Apply(new NordExtras.Wish { Off = Extra.All }); }     // --extras-off (by hand)

        // SouthTray reads this text from the helper file of 1.7 (see HelperFile.Level): a helper with it recognizes
        // NordVPN's OpenVPN tunnel too (ServiceReset.TunnelConnected) and never restarts the service under a connected VPN
        const string TunnelCheckMarker = "tunnel check: NordLynx and OpenVPN adapters";
        static int Apply(NordExtras.Wish w)
        {
            Extra off = w.Off, on = w.On; string protocol = w.Protocol, id = w.Id;
            if (!ServiceLock.Take(4 * 60000)) { Finish(id, Outcome.Failed, "not started - another change of NordVPN's services has been running for 4 minutes"); return 1; }
            List<string> done = new List<string>();
            Outcome outcome = Outcome.Ok;
            try
            {
                // a request that waited while SouthTray was removed must not change anything again
                if (id != null && !ExtrasTask.Ours) { Finish(id, Outcome.Failed, "not started - SouthTray's task was removed meanwhile"); return 1; }
                string pending = PendingUpdate.Blocks();
                if (pending.Length > 0) { Finish(id, Outcome.Deferred, "left for later: " + pending); return Code(Outcome.Deferred); }
                PendingUpdate.Clean();
                Note("wanted off: " + (off == Extra.None ? "nothing" : NordExtras.Names(off)) + (on == Extra.None ? "" : "; may run: " + NordExtras.Names(on)) + "; protocol: " + (protocol == null ? "unchanged" : NordExtras.ProtocolName(protocol)) +
                     "; " + TunnelCheckMarker + ": " + (ServiceReset.TunnelConnected() ? "connected" : "not connected"));
                Step(done, ref outcome, delegate
                {
                    if ((off & Extra.ThreatProtection) != 0) { if (Stop(NordExtras.TpService)) done.Add("Threat Protection service off"); }
                    else if ((on & Extra.ThreatProtection) != 0 && RestoreService(NordExtras.TpService)) done.Add("Threat Protection service given back");
                });
                Step(done, ref outcome, delegate
                {
                    if ((off & Extra.Updater) != 0)
                    {
                        if (UpdateRunning()) { Note("a NordVPN update is being installed: the updater is left alone this time"); done.Add("updater left (an update runs)"); }
                        else if (Stop(NordExtras.Updater)) done.Add("NordVPN's updater off");
                    }
                    else if ((on & Extra.Updater) != 0 && RestoreService(NordExtras.Updater)) done.Add("NordVPN's updater given back");
                });
                // analytics: the data consent NordVPN's app and service read at their start
                Step(done, ref outcome, delegate
                {
                    int consent = NordExtras.ReadConsent();
                    if ((off & Extra.Analytics) != 0)
                    {
                        if (consent != NordExtras.EssentialOnly)
                        {
                            Remember(NordExtras.ConsentKey, consent);
                            NordExtras.SetConsent(NordExtras.EssentialOnly);
                            Note("data consent: essential only (was " + NordExtras.ConsentName(consent) + "); applies at NordVPN's next start");
                            done.Add("analytics: essential only");
                        }
                    }
                    else if ((on & Extra.Analytics) != 0 && RestoreConsent()) done.Add("analytics consent given back");
                });
                // NordVPN's settings file: switches off, switches given back, the protocol
                bool traffic = true;
                Outcome s = w.AllowSettings ? Settings(off & ~w.Skip & (Extra.ThreatProtection | Extra.DarkWebMonitor), on & (Extra.ThreatProtection | Extra.DarkWebMonitor), protocol, done, ref traffic) : Outcome.Ok;
                if (!traffic && s < Outcome.Partial) s = Outcome.Partial;            // the change itself is kept
                if (s > outcome) outcome = s;
                Finish(id, outcome, done.Count > 0 ? string.Join("; ", done.ToArray()) : "nothing to change");
                return Code(outcome);
            }
            catch (Exception ex) { Finish(id, Outcome.Failed, (done.Count > 0 ? string.Join("; ", done.ToArray()) + "; then " : "") + ex.Message); return 1; }
            finally { ServiceLock.Release(); }
        }
        // one step; a failure makes the whole a partial result (or failed, when nothing else worked) and the next step runs
        static void Step(List<string> done, ref Outcome outcome, Action step)
        {
            try { step(); }
            catch (Exception ex) { Note("FAILED: " + ex.Message); done.Add("FAILED: " + ex.Message); if (outcome < Outcome.Partial) outcome = Outcome.Partial; }
        }

        // The settings part, in one restart of nordvpn-service and one transaction (NordExtras.Edit). Deferred while
        // NordVPN's tunnel is connected, or when the settings cannot be read. Checked again with the service running:
        // what is not as asked makes the result partial. If the service does not run with the new settings, the files
        // from before are put back. traffic: false when nothing got through after the restart (which undoes nothing).
        static Outcome Settings(Extra off, Extra on, string protocol, List<string> done, ref bool traffic)
        {
            HelperFolder.Check();
            string problem;
            List<string> toFalse = NordExtras.SwitchesOn(off, out problem);
            List<string> toTrue = NordExtras.SwitchedOffBySouthTray(on);
            var journal = new NordExtras.ProfileJournal();
            Dictionary<string, int> legacy = NordExtras.State(true);
            // The old record has no profile identity. Never fan it out to unrelated files.
            foreach (string key in toTrue)
                if (legacy.ContainsKey(NordExtras.SwitchPrefix + key))
                    throw new InvalidDataException("Legacy switch " + key + " needs manual profile recovery. Keep " + NordExtras.StateFile);
            if (protocol != null && legacy.ContainsKey(NordExtras.ProtocolKey))
                throw new InvalidDataException("Legacy protocol needs manual profile recovery. Keep " + NordExtras.StateFile);
            bool giveBack = protocol == "auto";
            string target = protocol;
            bool protocolPending = protocol != null && NordExtras.ProtocolPending(protocol);
            if (toFalse.Count == 0 && toTrue.Count == 0 && !protocolPending && (problem.Length == 0 || off == Extra.None)) return Outcome.Ok;
            string what = (toFalse.Count > 0 ? "off: " + string.Join(", ", toFalse.ToArray()) : "") + (toTrue.Count > 0 ? (toFalse.Count > 0 ? "; " : "") + "on again: " + string.Join(", ", toTrue.ToArray()) : "") +
                          (protocolPending ? (toFalse.Count + toTrue.Count > 0 ? "; " : "") + "protocol " + NordExtras.ConnectionProtocol + " -> " + NordExtras.ProtocolName(target) + (giveBack ? " (as before SouthTray changed it)" : "") : "");
            if (problem.Length > 0) { Note("NordVPN's settings cannot be read or applied (" + problem + "): left as they are"); done.Add("settings left (cannot read them: " + problem + ")"); return Outcome.Deferred; }
            if (ServiceReset.TunnelConnected()) { Note("NordVPN's settings (" + what + ") left, because the VPN is connected"); done.Add("settings left (VPN connected)"); return Outcome.Deferred; }
            int changed = 0;
            Dictionary<string, byte[]> originals = null, after = null;
            ServiceReset.Result r = ServiceReset.Restart("extras", delegate { changed = NordExtras.Edit(toFalse, toTrue, protocolPending ? target : null, journal, out originals, out after); });
            if (r.Deferred) { Note("NordVPN's settings (" + what + ") left: " + r.Text); done.Add("settings left (" + r.Text + ")"); return Outcome.Deferred; }
            if (r.ChangeFailed)
            {
                Note("NordVPN's settings NOT changed: " + r.Change + "; " + r.Text);
                done.Add("settings NOT changed (" + r.Change + ")" + (r.Running ? "" : "; NordVPN's service does NOT run"));
                return Outcome.Failed;
            }
            if (!r.Running && originals != null && originals.Count > 0)
            {   // the service does not run with the changed settings: the files from before, and start it again
                Note("nordvpn-service does not run after the change - putting the settings from before back");
                List<string> notBack = null;                     // null: putting back never began
                ServiceReset.Result u = ServiceReset.Restart("extras undo", delegate { notBack = NordExtras.Restore(originals, after); if (notBack.Count == 0) journal.Undo(); }, true);
                string text;
                if (notBack != null && notBack.Count == 0) text = "the old ones are back" + (u.ChangeFailed ? ", but the record of changes is not (" + u.Change + ")" : "");
                else text = "the old ones could NOT be put back: " + (notBack == null ? u.Change + " " + u.Text : string.Join("; ", notBack.ToArray())) + " - a copy is in " + NordExtras.KeepBackup();
                if (!u.Running) text += "; NordVPN's service does NOT run";
                Note(text);
                done.Add("settings NOT changed (NordVPN's service did not run with them; " + text + ")");
                return Outcome.Failed;
            }
            if (!r.Running) { done.Add("Service restart failed: " + r.Text); return Outcome.Failed; }
            if (!r.Traffic) { traffic = false; done.Add("no traffic passes since the restart of NordVPN's service"); }
            List<string> wrong = NordExtras.NotAsWanted(toFalse, toTrue, protocolPending ? target : null);
            wrong.AddRange(journal.Verify(toTrue, protocolPending && giveBack));
            Note("NordVPN's settings: " + what + " (" + changed + " values); nordvpn-service restarted" + (r.Ok ? "" : " - see reset-nordvpn.log") + (wrong.Count > 0 ? "; NOT as asked: " + string.Join(", ", wrong.ToArray()) : ""));
            if (toFalse.Count > 0) done.Add(NordExtras.Names(NordExtras.Of(toFalse)) + " off in NordVPN's settings");
            if (toTrue.Count > 0) done.Add(NordExtras.Names(NordExtras.Of(toTrue)) + " switched on again in NordVPN's settings");
            if (protocolPending)
            {
                bool ok = wrong.Count == 0;
                done.Add(ok ? "protocol " + NordExtras.ProtocolName(target) + (giveBack ? " (as before)" : "") : "protocol NOT changed");
            }
            if (wrong.Count > 0) { done.Add("not as asked: " + string.Join(", ", wrong.ToArray())); return Outcome.Partial; }
            return Outcome.Ok;
        }

        static void Remember(string key, int before)
        {
            Dictionary<string, int> s = NordExtras.State(true);
            if (s.ContainsKey(key)) return;                     // the first one counts
            s[key] = before;
            Save(s);
        }
        static void Save(Dictionary<string, int> s)
        {
            NordExtras.OneRecordOnly();
            // the record under the old name, which s was read from, takes the new name first: there is never a second one
            if (NordExtras.Present(OldNames.StateFile)) File.Move(OldNames.StateFile, NordExtras.StateFile);
            if (s.Count == 0) { File.Delete(NordExtras.StateFile); return; }
            List<string> l = new List<string>();
            foreach (KeyValuePair<string, int> kv in s) l.Add(kv.Key + "=" + kv.Value);
            string tmp = NordExtras.StateFile + ".new";
            File.WriteAllLines(tmp, l.ToArray());
            if (File.Exists(NordExtras.StateFile)) File.Replace(tmp, NordExtras.StateFile, null, true); else File.Move(tmp, NordExtras.StateFile);
        }
#if OFFLINE_TESTS
        internal static void SaveForTest(Dictionary<string, int> s) { Save(s); }
#endif

        // a service SouthTray disabled gets its start type back (and is started if it started automatically)
        static bool RestoreService(string service)
        {
            Dictionary<string, int> s = NordExtras.State(true);
            int type;
            if (!s.TryGetValue(service, out type)) return false;
            if (!Exists(service)) throw new InvalidOperationException(service + " is unavailable. Keeping its recovery record.");
            using (var sc = new System.ServiceProcess.ServiceController(service))
            {
                if (sc.StartType == System.ServiceProcess.ServiceStartMode.Disabled) ServiceApi.SetStartType(service, type);
                sc.Refresh();
                if ((int)sc.StartType != type) throw new InvalidOperationException(service + " start mode changed. Review its recovery record.");
                if (type == ServiceApi.Automatic)
                {
                    if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Stopped) sc.Start();
                    sc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
                }
                Note(service + (type == ServiceApi.Automatic ? ": automatic start restored" : ": manual start restored"));
            }
            s.Remove(service);
            Save(s);
            return true;
        }

        // the data consent from before SouthTray set "essential only" - unless someone changed it meanwhile
        static bool RestoreConsent()
        {
            Dictionary<string, int> s = NordExtras.State(true);
            int before;
            if (!s.TryGetValue(NordExtras.ConsentKey, out before)) return false;
            if (NordExtras.ReadConsent() == NordExtras.EssentialOnly)
            {
                NordExtras.SetConsent(before);
                Note("data consent: " + NordExtras.ConsentName(before) + " again; applies at NordVPN's next start");
            }
            else Note("data consent changed meanwhile (" + NordExtras.ConsentName(NordExtras.Consent) + "): left as it is");
            s.Remove(NordExtras.ConsentKey);
            Save(s);
            return true;
        }

        // --extras-on, and removing SouthTray: everything SouthTray changed comes back - the services' start types (so that
        // NordVPN updates itself again), the data consent, the switches it switched off and the protocol from before.
        // The settings only while NordVPN's VPN is off and its app closed: otherwise Deferred, and the record stays for the
        // next try. No traffic afterwards does not count as a failure: everything is given back all the same.
        public static Outcome RestoreAll()
        {
            if (!ServiceLock.Take(4 * 60000)) { Note("on: another change of NordVPN's services has been running for 4 minutes - nothing given back"); return Outcome.Failed; }
            Outcome o = Outcome.Ok;
            try
            {
                string pending = PendingUpdate.Blocks();
                if (pending.Length > 0) { Note("on: left for later: " + pending); return Outcome.Deferred; }
                NordExtras.State(true); // refuse cleanup on unreadable state
                Dictionary<string, int> s = NordExtras.DisabledBySouthTray();
                if (s.Count == 0) Note("on: SouthTray had disabled no service");
                foreach (string service in new List<string>(s.Keys)) { try { RestoreService(service); } catch (Exception ex) { Note("on: " + service + " NOT given back: " + ex.Message); o = Outcome.Failed; } }
                try { RestoreConsent(); } catch (Exception ex) { Note("on: data consent NOT given back: " + ex.Message); o = Outcome.Failed; }
                // the protocol from before SouthTray's first change, if that was recorded (older versions did not)
                bool before = NordExtras.ProtocolPending("auto");
                List<string> done = new List<string>();
                bool traffic = true;
                Outcome set = Settings(Extra.None, Extra.ThreatProtection | Extra.DarkWebMonitor, before ? "auto" : null, done, ref traffic);
                if (done.Count > 0) Note("on: " + string.Join("; ", done.ToArray()));
                if (set > o) o = set;
                return o;
            }
            catch (Exception ex) { Note("on FAILED: " + ex.Message); return Outcome.Failed; }
            finally { ServiceLock.Release(); }
        }

        static bool Exists(string service)
        {
            try { using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(service)) { System.ServiceProcess.ServiceControllerStatus s = sc.Status; return true; } }
            catch (InvalidOperationException ex)
            {
                var error = ex.InnerException as System.ComponentModel.Win32Exception;
                if (error != null && error.NativeErrorCode == 1060) return false;
                throw;
            }
        }

        // disabled and stopped; true when anything had to be done. Throws when it still runs afterwards. Only the service
        // itself is stopped: a process that merely has the same name is not SouthTray's business
        static bool Stop(string service)
        {
            if (!Exists(service)) return false;
            bool changed = false;
            using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(service))
            {
                if (sc.StartType != System.ServiceProcess.ServiceStartMode.Disabled)
                {
                    Note(service + ": disabled (was " + sc.StartType.ToString().ToLowerInvariant() + " start)");
                    Remember(service, (int)sc.StartType == ServiceApi.Automatic ? ServiceApi.Automatic : ServiceApi.Manual);
                    ServiceApi.SetStartType(service, ServiceApi.Disabled);
                    changed = true;
                }
                sc.Refresh();
                if (sc.Status != System.ServiceProcess.ServiceControllerStatus.Stopped)
                {
                    if (!ServiceReset.StopService(sc, service, 20, Note)) throw new InvalidOperationException(service + " is disabled, but still runs until Windows restarts");
                    Note(service + ": stopped");
                    changed = true;
                }
            }
            return changed;
        }

        static bool UpdateRunning()
        {
            foreach (Process p in Process.GetProcesses())
            {
                try { if (p.ProcessName.StartsWith("NordVPNInstall", StringComparison.OrdinalIgnoreCase) || p.ProcessName.StartsWith("NordVPNSetup", StringComparison.OrdinalIgnoreCase) || p.ProcessName.StartsWith("NordUpdaterSetup", StringComparison.OrdinalIgnoreCase)) return true; }
                catch { }
                finally { p.Dispose(); }
            }
            return false;
        }
    }
}
