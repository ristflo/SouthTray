using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;

namespace SouthTray
{
    // A NordVPN installer that may still run: written by the helper when it starts one (updates\running.txt), removed when
    // it has ended. While it runs, SouthTray changes nothing about NordVPN's services by itself, whatever became of the
    // helper that started it. Never a reason to end the installer.
    static class PendingUpdate
    {
        internal static string FilePath { get { return Path.Combine(ResetPaths.Updates, "running.txt"); } }

        public static void Write(Process p, string folder)
        {
            File.WriteAllLines(FilePath, new string[] { p.Id.ToString(CultureInfo.InvariantCulture), p.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture), p.ProcessName, folder });
        }
        public static void Clear() { File.Delete(FilePath); }

        // why nothing may change NordVPN's services now; "" when no installer runs. A record that cannot be read blocks: it
        // is there because an installer was started.
        public static string Blocks()
        {
            string[] l;
            try { l = File.ReadAllLines(FilePath); }
            catch (FileNotFoundException) { return ""; }
            catch (DirectoryNotFoundException) { return ""; }
            catch (Exception ex) { return "whether a NordVPN update is still being installed cannot be read (" + ex.Message + ")"; }
            int pid; long started;
            if (l.Length < 4 || !int.TryParse(l[0], out pid) || !long.TryParse(l[1], out started)) return "the record of a NordVPN update cannot be read (" + FilePath + ")";
            return Alive(pid, started, l[2]) ? "a NordVPN update is still being installed (process " + pid + ")" : "";
        }
        static bool Alive(int pid, long started, string name)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    if (!string.Equals(p.ProcessName, name, StringComparison.OrdinalIgnoreCase)) return false;
                    // the start time tells it from a later process with the same id; the tray may not be allowed to read it
                    try { return !p.HasExited && Math.Abs(p.StartTime.ToUniversalTime().Ticks - started) < TimeSpan.TicksPerSecond; }
                    catch (System.ComponentModel.Win32Exception) { return true; }
                }
            }
            catch (ArgumentException) { return false; }         // no such process
            catch (InvalidOperationException) { return false; } // it ended just now
        }
        // the helper, with ServiceLock held: the installer of an earlier request has ended - its folder and record go
        public static void Clean()
        {
            if (!File.Exists(FilePath) || Blocks().Length > 0) return;
            string folder = File.ReadAllLines(FilePath)[3];
            Guid id;
            if (ResetPaths.SamePath(Path.GetDirectoryName(folder) ?? "", ResetPaths.Updates) && Guid.TryParseExact(Path.GetFileName(folder), "N", out id) && Directory.Exists(folder)) Directory.Delete(folder, true);
            Clear();
        }
    }
}
