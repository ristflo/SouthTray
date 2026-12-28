using System;
using System.IO;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SouthTray
{
    static class Autostart
    {
        const string Key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run", Name = "SouthTray";
        const string Approved = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
        // the program Windows is told to start ("" for none)
        public static string Entry
        {
            get { using (RegistryKey k = Registry.CurrentUser.OpenSubKey(Key)) return ((k == null ? null : k.GetValue(Name) as string) ?? "").Trim().Trim('"'); }
        }
        // switched off in Task Manager > Startup apps: the entry stays, but Windows does not start it (first byte odd)
        static bool SwitchedOff
        {
            get { using (RegistryKey k = Registry.CurrentUser.OpenSubKey(Approved)) return OffIn(k == null ? null : k.GetValue(Name) as byte[]); }
        }
        internal static bool OffIn(byte[] state) { return state != null && state.Length > 0 && (state[0] & 1) != 0; }
        // whether Windows starts a SouthTray at sign-in, this copy or another one that is there
        public static bool AnyCopy { get { string e = Entry; return e.Length > 0 && File.Exists(e) && !SwitchedOff; } }
        public static bool Enabled
        {
            // only an entry for this very exe counts: a portable copy may have been moved, or another copy may have made it
            get { return string.Equals(Entry, Application.ExecutablePath, StringComparison.OrdinalIgnoreCase) && !SwitchedOff; }
            set
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(Key))
                {
                    if (value)
                    {
                        k.SetValue(Name, "\"" + Application.ExecutablePath + "\"");
                        if (SwitchedOff) using (RegistryKey a = Registry.CurrentUser.OpenSubKey(Approved, true)) a.DeleteValue(Name, false);
                        return;
                    }
                    // only this copy's own entry
                    if (string.Equals(Entry, Application.ExecutablePath, StringComparison.OrdinalIgnoreCase)) k.DeleteValue(Name, false);
                }
            }
        }
    }
}
