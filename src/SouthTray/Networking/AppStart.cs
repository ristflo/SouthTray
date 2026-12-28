using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace SouthTray
{
    // How the NordVPN app starts, where SouthTray changes that - and how it is given back. Two things:
    //  - the app's option "start minimized" (App:StartMinimized in its settings.db). Since NordVPN 8.18 it decides at every
    //    start whether the window opens: also for "--auto-start", and also when the user starts it. SouthTray starts the app
    //    without its window, the user opens it with its window: for a start that needs the other value, the option is
    //    changed just before, and changed back once that app is gone. A value SouthTray did not set is the user's.
    //  - NordVPN's own start at sign-in, the task "\NordVPN scheduled start" ("--scheduled-start --auto-start"). While
    //    SouthTray starts with Windows it does what that start is for (Meshnet, and the VPN as it was), so it disables the
    //    task, and enables it again when no SouthTray starts with Windows any more. A task that was disabled already stays
    //    so; one that somebody enabled again stays enabled.
    // What was there before is recorded first, in HKCU\Software\SouthTray: it belongs to the account like the two things
    // themselves, so any copy of SouthTray, also a "--do" run or a later start, can finish what another one began.
    // The callers hold Nord.TakeAppControl.
    static class AppStart
    {
        const string Before = "StartMinimizedBefore";        // the option's value, as NordVPN wrote it, before SouthTray changed it
        const string SignIn = "SignInTask";                  // "switching|" or "off|" and the task's identity; or Left
        const string Switching = "switching|", Off = "off|";
        const string Left = "left";                          // it is to stay as it is (also set by Install-SouthTrayDev.ps1 -KeepNordVpnAutostart)
        const string Key = "Software\\SouthTray";
        public const string TaskName = "NordVPN scheduled start";

        // what the rules below work on; the offline tests put their own in its place
        internal class World
        {
            public virtual string Get(string name)
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(Key)) return k == null ? null : k.GetValue(name) as string;
            }
            // null: removes it, and the key with the last one
            public virtual void Set(string name, string value)
            {
                bool empty;
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(Key))
                {
                    if (value != null) k.SetValue(name, value); else k.DeleteValue(name, false);
                    empty = k.ValueCount == 0 && k.SubKeyCount == 0;
                }
                if (empty) Registry.CurrentUser.DeleteSubKey(Key, false);
            }
            public virtual bool AppRunning() { return Nord.AppRunning(); }
            public virtual string Minimized() { return Nord.StartMinimizedValue(); }
            public virtual void SetMinimized(string from, string to) { Nord.SetStartMinimized(from, to); }
            public virtual OtherTask Task(out string identity)
            {
                identity = "";
                return Nord.Installed ? Tasks.Other("\\", TaskName, Paths.NordExe, "--scheduled-start", out identity) : OtherTask.Missing;
            }
            public virtual void SwitchTask(string identity, bool on) { Tasks.SwitchOther("\\", TaskName, Paths.NordExe, "--scheduled-start", identity, on); }
            public virtual bool ACopyStartsWithWindows() { return Autostart.AnyCopy; }
        }
        internal static World Now = new World();

        // Before the app is started: with its window (the user opens it) or without (SouthTray does). true: the option had to
        // be changed for this start. Nothing is done for an app that runs already: started again, it shows its window.
        public static bool Prepare(bool window)
        {
            if (Now.AppRunning()) return false;
            GiveBackMinimized();
            string v = Now.Minimized(); bool on;
            if (v == null) return false;                       // no such option (no settings yet, or an older version of the app)
            if (!bool.TryParse(v, out on)) throw new InvalidDataException("the option \"start minimized\" of the NordVPN app has a value SouthTray does not know");
            if (on != window) return false;
            Now.Set(Before, v);
            try { Now.SetMinimized(v, window ? "False" : "True"); }
            catch
            {   // not changed: nothing to give back
                try { if (Now.Minimized() == v) Now.Set(Before, null); } catch { }
                throw;
            }
            return true;
        }

        public static bool MinimizedPending { get { return Now.Get(Before) != null; } }
        // the option as it was, once no app runs; if somebody changed it meanwhile, it stays. true: changed back
        public static bool GiveBackMinimized()
        {
            string before = Now.Get(Before);
            if (before == null || Now.AppRunning()) return false;
            string v = Now.Minimized();
            bool was = false, on = false;
            bool ours = v != null && bool.TryParse(before, out was) && bool.TryParse(v, out on) && was != on;
            if (ours) Now.SetMinimized(v, before);
            Now.Set(Before, null);
            return ours;
        }

        // SouthTray starts with Windows. Returns what to log ("": nothing changed)
        public static string TakeSignIn()
        {
            string identity, record = Now.Get(SignIn) ?? "";
            OtherTask task = Now.Task(out identity);
            if (record == Left) return "";
            if (task == OtherTask.Missing) { if (record.Length > 0) Now.Set(SignIn, null); return ""; }
            if (task == OtherTask.Disabled && record == Switching + identity) Now.Set(SignIn, Off + identity);       // ended right after disabling it
            if (task != OtherTask.Enabled) return "";
            if (record == Off + identity)
            {
                Now.Set(SignIn, Left);
                return "NordVPN's own start at sign-in was enabled again (task \"" + TaskName + "\"): SouthTray leaves it on. Untick and tick \"Start with Windows\" to hand it to SouthTray again";
            }
            Now.Set(SignIn, Switching + identity);
            Now.SwitchTask(identity, false);
            Now.Set(SignIn, Off + identity);
            return "NordVPN's own start at sign-in disabled (task \"" + TaskName + "\"): SouthTray restores Meshnet and the VPN at sign-in";
        }

        // No SouthTray starts with Windows any more: the task again as it was, if it is still the one SouthTray disabled
        public static string GiveBackSignIn()
        {
            string record = Now.Get(SignIn);
            if (record == null) return "";
            string identity; bool ours = false;
            if (record != Left)
            {
                ours = Now.Task(out identity) == OtherTask.Disabled && (record == Off + identity || record == Switching + identity);
                if (ours) Now.SwitchTask(identity, true);
            }
            Now.Set(SignIn, null);
            return ours ? "NordVPN's own start at sign-in enabled again (task \"" + TaskName + "\"): SouthTray no longer starts with Windows" : "";
        }

        // When SouthTray is removed (its own entry for starting with Windows is gone by then). false: something is left, see done
        public static bool GiveBackAll(List<string> done)
        {
            bool complete = true;
            try
            {
                if (GiveBackMinimized()) done.Add("The NordVPN app's option \"start minimized\" is as it was before.");
                else if (MinimizedPending) { complete = false; done.Add("The NordVPN app still runs, so its option \"start minimized\" could not be given back. Exit the app and remove SouthTray again."); }
            }
            catch (Exception ex) { complete = false; done.Add("The NordVPN app's option \"start minimized\" was not given back: " + ex.Message); }
            try
            {
                // another copy that starts with Windows still does what the task is for
                string text = Now.ACopyStartsWithWindows() ? "" : GiveBackSignIn();
                if (text.Length > 0) done.Add(text + ".");
            }
            catch (Exception ex) { complete = false; done.Add("NordVPN's own start at sign-in was not given back: " + ex.Message); }
            return complete;
        }

        // Versions 1.14 and 1.15 changed both without a record. They switched every "start minimized" off that they saw, so
        // one that is on when the next version starts is theirs; and their log says that they disabled the task.
        // The last start in this copy's log tells: call it before this start is written there.
        public static void TakeOverFromLog()
        {
            try
            {
                if (!File.Exists(Paths.LogFile)) return;
                using (StreamReader r = new StreamReader(new FileStream(Paths.LogFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)))
                    TakeOverUnrecorded(r.ReadToEnd());
            }
            catch (Exception ex) { Log.Write("how the NordVPN app starts: what the older version changed was not taken over: " + ex.Message); }
        }
        internal static void TakeOverUnrecorded(string log)
        {
            MatchCollection starts = Regex.Matches(log, @"(?m)^[\d-]{10} [\d:]{8}  started (\d+(?:\.\d+)+) ");
            if (starts.Count == 0) return;
            string last = starts[starts.Count - 1].Groups[1].Value;
            if (last != "1.14" && last != "1.15") return;
            bool on;
            if (Now.Get(Before) == null && bool.TryParse(Now.Minimized(), out on) && on) Now.Set(Before, "False");
            string identity;
            if (Now.Get(SignIn) == null && log.Contains("NordVPN's own start at sign-in disabled (task") && Now.Task(out identity) == OtherTask.Disabled) Now.Set(SignIn, Off + identity);
        }
    }
}
