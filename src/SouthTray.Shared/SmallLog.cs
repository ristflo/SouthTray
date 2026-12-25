using System;
using System.IO;
using System.Text;

namespace SouthTray
{
    // A log file that is shortened to its newer half when it grows past 256 KB
    static class SmallLog
    {
        public static void Append(string file, string text)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file));
            FileInfo f = new FileInfo(file);
            if (f.Exists && f.Length > 256 * 1024)
            {
                string[] lines = File.ReadAllLines(file);
                string[] keep = new string[lines.Length / 2];
                Array.Copy(lines, lines.Length - keep.Length, keep, 0, keep.Length);
                File.WriteAllLines(file, keep, new UTF8Encoding(false));
            }
            File.AppendAllText(file, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture) + "  " + text + "\r\n", new UTF8Encoding(false));
        }
    }
}
