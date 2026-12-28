using System;
using System.IO;
using System.Net;
using System.Text;

namespace SouthTray
{
    // Every address, the redirects included, must be https and pass the check; at most 5 redirects; the body may not be
    // larger than the limit, and the whole may not take longer than its time, however slowly the server sends.
    static class SafeHttp
    {
        // the time that is left; throws when there is none
        internal static int Left(System.Diagnostics.Stopwatch sw, int totalMs)
        {
            long left = totalMs - sw.ElapsedMilliseconds;
            if (left <= 0) throw new TimeoutException("the download took longer than " + (totalMs / 1000) + " s");
            return (int)left;
        }
        static HttpWebResponse Open(Uri start, Func<Uri, bool> allowed, int timeoutMs, System.Diagnostics.Stopwatch sw, int totalMs)
        {
            Uri u = start;
            for (int hop = 0; ; hop++)
            {
                if (u.Scheme != Uri.UriSchemeHttps || !allowed(u)) throw new Exception("address not allowed: " + u.GetLeftPart(UriPartial.Path));
                HttpWebRequest r = (HttpWebRequest)WebRequest.Create(u);
                r.AllowAutoRedirect = false; r.Timeout = Math.Min(timeoutMs, Left(sw, totalMs)); r.ReadWriteTimeout = r.Timeout; r.UserAgent = "SouthTray"; r.KeepAlive = false;
                HttpWebResponse resp;
                try { resp = (HttpWebResponse)r.GetResponse(); }
                catch (WebException ex)
                {
                    resp = ex.Response as HttpWebResponse;
                    if (resp == null) throw;
                    int c = (int)resp.StatusCode;
                    if (c < 300 || c >= 400) { resp.Close(); throw; }
                }
                int code = (int)resp.StatusCode;
                if (code >= 300 && code < 400)
                {
                    string loc = resp.Headers["Location"]; resp.Close();
                    if (hop >= 5 || string.IsNullOrEmpty(loc)) throw new Exception("too many redirects, or one without a target: " + u.GetLeftPart(UriPartial.Path));
                    u = new Uri(u, loc);
                    continue;
                }
                if (resp.ContentLength > 0 && resp.ContentLength > long.MaxValue / 2) { resp.Close(); throw new Exception("bad length"); }
                return resp;
            }
        }
        internal static void Copy(Stream src, Stream dst, long max, System.Diagnostics.Stopwatch sw, int totalMs)
        {
            byte[] b = new byte[81920]; long total = 0; int n;
            while ((n = src.Read(b, 0, b.Length)) > 0)
            {
                Left(sw, totalMs);
                total += n;
                if (total > max) throw new Exception("the download is larger than " + (max / 1024) + " KB");
                dst.Write(b, 0, n);
            }
        }
        public static string Text(string url, Func<Uri, bool> allowed, long maxBytes, int timeoutMs)
        {
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew(); int total = 3 * timeoutMs;
            using (HttpWebResponse resp = Open(new Uri(url), allowed, timeoutMs, sw, total))
            {
                if (resp.ContentLength > maxBytes) throw new Exception("the answer is larger than " + (maxBytes / 1024) + " KB");
                using (Stream s = resp.GetResponseStream())
                using (MemoryStream ms = new MemoryStream())
                {
                    Copy(s, ms, maxBytes, sw, total);
                    return new UTF8Encoding(false).GetString(ms.ToArray());
                }
            }
        }
        // into a file that must not exist yet (FileMode.CreateNew)
        public static void Download(string url, Func<Uri, bool> allowed, long maxBytes, string file, int timeoutMs, int totalMs)
        {
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            using (HttpWebResponse resp = Open(new Uri(url), allowed, timeoutMs, sw, totalMs))
            {
                if (resp.ContentLength > maxBytes) throw new Exception("the download is larger than " + (maxBytes / 1048576) + " MB");
                using (Stream s = resp.GetResponseStream())
                using (FileStream f = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None)) Copy(s, f, maxBytes, sw, totalMs);
            }
        }
        public static Func<Uri, bool> AllowedHosts(params string[] suffixes)
        {
            return delegate(Uri u)
            {
                foreach (string s in suffixes)
                    if (u.Host.Equals(s.TrimStart('.'), StringComparison.OrdinalIgnoreCase) ||
                        (s.StartsWith(".", StringComparison.Ordinal) && u.Host.EndsWith(s, StringComparison.OrdinalIgnoreCase))) return true;
                return false;
            };
        }
    }
}
