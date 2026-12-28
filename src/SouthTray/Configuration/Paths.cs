using System;
using System.IO;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SouthTray
{
    static class Paths
    {
        static readonly string Local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        public static readonly string Self = Assembly.GetExecutingAssembly().Location;
        public static readonly string DevInstallDirectory = Path.Combine(Local, "WindowsOptimization\\SouthTray");
        // DevInstallDirectory (Install-SouthTrayDev.ps1): settings and log in %LOCALAPPDATA%\WindowsOptimization\SouthTray.
        // Portable (the exe anywhere else, e.g. copied to another PC): settings and log next to the exe, if that folder is writable.
        public static readonly bool Portable = !string.Equals(Path.GetDirectoryName(Self).TrimEnd('\\'), DevInstallDirectory, StringComparison.OrdinalIgnoreCase);
        public static readonly string DataDirectory = Portable && Writable(Path.GetDirectoryName(Self)) ? Path.GetDirectoryName(Self) : Portable ? Path.Combine(Local, "SouthTray") : DevInstallDirectory;
        static bool Writable(string dir)
        {
            try
            {
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\'), d = dir.TrimEnd('\\');
                if (string.Equals(d, pf, StringComparison.OrdinalIgnoreCase) || d.StartsWith(pf + "\\", StringComparison.OrdinalIgnoreCase)) return false;
                // a new file with a unique name, created only if it does not exist, and removed when closed
                string probe = Path.Combine(dir, "SouthTray-" + Guid.NewGuid().ToString("N") + ".write-test");
                using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) { }
                return true;
            }
            catch { return false; }
        }
        public static readonly string SettingsFile = Path.Combine(DataDirectory, "settings.txt");
        public static readonly string LogFile = Path.Combine(DataDirectory, "SouthTray.log");
        public static readonly string NordData = Path.Combine(Local, "NordVPN");
        public static readonly string NordLogs = Path.Combine(NordData, "logs");
        public static readonly string MeshDb = Path.Combine(NordData, "Settings\\meshnet.db");
        public static readonly string ServerFile = Path.Combine(NordData, "servers_v2.json");

        static string nordExe;
        public static string NordExe
        {
            get
            {
                if (nordExe != null) return nordExe;
                string found = null;
                try
                {   // the nordvpn:// link handler names the program
                    using (RegistryKey k = Registry.ClassesRoot.OpenSubKey("nordvpn\\shell\\open\\command"))
                    {
                        string cmd = k == null ? null : k.GetValue("") as string;
                        Match m = cmd == null ? Match.Empty : Regex.Match(cmd, "^\"([^\"]+)\"");
                        if (m.Success && File.Exists(m.Groups[1].Value)) found = m.Groups[1].Value;
                    }
                }
                catch { }
                if (found == null)
                {
                    string def = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NordVPN\\NordVPN.exe");
                    if (File.Exists(def)) found = def;
                }
                nordExe = found ?? "";
                return nordExe;
            }
        }
    }

    // The first start under the new name: settings, log and autostart entry of the copy that was called NordTray (up to 1.10).
    // A portable copy finds its settings in its own folder; otherwise they are copied from the old folder, which stays.
    static class TakeOver
    {
        // Why the old settings are not here yet ("" when there is nothing to take over). Until then nothing is written in
        // their place: a file with default settings would look like finished work at the next start.
        public static volatile string Unfinished = "";
        // Whole files or none, settings.txt last: when that is there, everything is.
        internal static void Copy(string old, string dir)
        {
            foreach (string f in new string[] { "bypass-networks.txt", "settings.txt" })
            {
                string from = Path.Combine(old, f), to = Path.Combine(dir, f), tmp = to + ".takeover";
                if (!File.Exists(from) || File.Exists(to)) continue;
                Directory.CreateDirectory(dir);
                File.Copy(from, tmp, true);
                File.Move(tmp, to);
            }
        }
        public static void Settings()
        {
            try
            {
                string oldLog = Path.Combine(Paths.DataDirectory, OldNames.App + ".log");
                if (File.Exists(oldLog) && !File.Exists(Paths.LogFile)) File.Move(oldLog, Paths.LogFile);
            }
            catch { }       // an old copy may still write to it
            try
            {
                if (File.Exists(Paths.SettingsFile)) return;
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                foreach (string old in new string[] { Path.Combine(local, "WindowsOptimization\\" + OldNames.App), Path.Combine(local, OldNames.App) })
                {
                    if (!File.Exists(Path.Combine(old, "settings.txt")) || Paths.Portable && Paths.DataDirectory == Path.GetDirectoryName(Paths.Self)) continue;
                    // Session files belong to the copy that launched OpenVPN.
                    Copy(old, Paths.DataDirectory);
                    Log.Write("settings taken over from " + old + " (the program was called " + OldNames.App + " before)");
                    return;
                }
            }
            catch (Exception ex) { Unfinished = "the settings of the old copy (" + OldNames.App + ") could not be taken over: " + ex.Message + " Start SouthTray again to retry"; Log.Write(Unfinished); }
        }
        // The old autostart entry becomes this copy's when it started a copy in this very folder, or one that is gone
        public static void Autostart()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Run", true))
                {
                    string v = k == null ? null : k.GetValue(OldNames.App) as string;
                    if (v == null) return;
                    string exe = v.Trim().Trim('"');
                    if (File.Exists(exe) && !ResetPaths.SamePath(Path.GetDirectoryName(exe), Path.GetDirectoryName(Paths.Self))) return;
                    if (k.GetValue("SouthTray") == null) k.SetValue("SouthTray", "\"" + Paths.Self + "\"");
                    k.DeleteValue(OldNames.App, false);
                    Log.Write("autostart entry taken over from " + OldNames.App);
                }
            }
            catch (Exception ex) { Log.Write("autostart entry of the old copy not taken over: " + ex.Message); }
        }
    }

    static class Log
    {
        static readonly object gate = new object();
        public static void Write(string text)
        {
            try { lock (gate) SmallLog.Append(Paths.LogFile, text); }       // keeps the newer half when it grows past 256 KB
            catch { }
        }
    }
}
