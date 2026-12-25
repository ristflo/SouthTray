using System;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SouthTray
{
    static class Autostart
    {
        const string Key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run", Name = "SouthTray";
        public static bool Enabled
        {
            // only an entry for this very exe counts: a portable copy may have been moved, or another copy may have made it
            get
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(Key))
                {
                    string v = k == null ? null : k.GetValue(Name) as string;
                    return v != null && string.Equals(v.Trim().Trim('"'), Application.ExecutablePath, StringComparison.OrdinalIgnoreCase);
                }
            }
            set
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(Key))
                {
                    if (value) k.SetValue(Name, "\"" + Application.ExecutablePath + "\"");
                    else k.DeleteValue(Name, false);
                }
            }
        }
    }
}
