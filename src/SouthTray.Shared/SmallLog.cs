using System;
using System.IO;
using System.Text;
using System.Threading;

namespace SouthTray
{
    // A log file that is shortened to its newer half when it grows past 256 KB. Several processes may write to one (the
    // tray and "--do", the two tasks): one at a time, and shortened by replacing the file, never by writing over it.
    static class SmallLog
    {
        internal const int Limit = 256 * 1024;
        public static void Append(string file, string text)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file));
            Mutex gate = null; bool mine = false;
            try
            {
                // without the lock (another account's, or held for 2 s) the line is written all the same, but nothing is shortened
                try { gate = new Mutex(false, "Global\\SouthTray-log-" + Name(file)); mine = gate.WaitOne(2000); }
                catch (AbandonedMutexException) { mine = true; }
                catch (UnauthorizedAccessException) { }
                FileInfo f = new FileInfo(file);
                if (mine && f.Exists && f.Length > Limit) { try { Shorten(file); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
                byte[] line = new UTF8Encoding(false).GetBytes(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture) + "  " + text + "\r\n");
                for (int i = 0; ; i++)
                {
                    try { using (FileStream s = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.Read)) s.Write(line, 0, line.Length); return; }
                    catch (IOException) { if (i >= 4) throw; Thread.Sleep(50); }      // someone reads or writes it right now
                }
            }
            finally { if (mine) gate.ReleaseMutex(); if (gate != null) gate.Dispose(); }
        }
        static void Shorten(string file)
        {
            string[] lines = File.ReadAllLines(file);
            string[] keep = new string[lines.Length / 2];
            Array.Copy(lines, lines.Length - keep.Length, keep, 0, keep.Length);
            string tmp = file + ".new";
            File.WriteAllLines(tmp, keep, new UTF8Encoding(false));
            File.Replace(tmp, file, null, true);
        }
        static string Name(string file)
        {
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(Path.GetFullPath(file).ToUpperInvariant())), 0, 8).Replace("-", "");
        }
    }

    // The last line of a request to the helper, in a file of its own (logs\result-<id>.txt): found whatever else is written
    // to the log meanwhile. Written whole or not at all; files older than a day are removed.
    static class RequestResult
    {
        static string FileOf(string id) { return Path.Combine(ResetPaths.Dir, "logs\\result-" + id + ".txt"); }
        public static void Write(string id, string line)
        {
            if (!RequestId.Valid(id)) return;
            try
            {
                string file = FileOf(id), tmp = file + ".new";
                Directory.CreateDirectory(Path.GetDirectoryName(file));
                foreach (string old in Directory.GetFiles(Path.GetDirectoryName(file), "result-*.txt"))
                    try { if (File.GetLastWriteTimeUtc(old) < DateTime.UtcNow.AddDays(-1)) File.Delete(old); } catch { }
                File.WriteAllText(tmp, line.Replace('\r', ' ').Replace('\n', ' ') + "\r\n", new UTF8Encoding(false));
                File.Delete(file); File.Move(tmp, file);
            }
            catch { }                                   // the log has the line, too
        }
        // false: there is none (yet), or it cannot be read
        public static bool Read(string id, out string line)
        {
            line = "";
            if (!RequestId.Valid(id)) return false;
            try { line = File.ReadAllText(FileOf(id)).Trim(); return line.Length > 0; }
            catch { return false; }
        }
    }
}
