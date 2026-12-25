using System;
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;

namespace SouthTray
{
    // Only while NordVPN's own updater is kept off does SouthTray offer updates. This downloads the newest version from
    // NordVPN's own update feed (NordFeed in Shared.cs) and runs it only if:
    //   1. every address, the feed's and the installer's and every redirect, is https at ...nordcdn.com; at most 600 MB
    //   2. its SHA-256 is the one in the feed
    //   3. Windows confirms a valid signature (trusted root, not changed), and the signer is NordVPN: CN and O
    //      "nordvpn s.a.", C "PA" - and, when the installed NordVPN.exe is signed, the same subject as its signer.
    //      Publisher rollover: a renewed certificate keeps that subject; its thumbprint is not pinned.
    //   4. the arguments are exactly "/silent" (what the feed has always given)
    // It is downloaded to a new file in a new folder (only administrators can write in Program Files), run, and followed
    // until it ends (at most 30 minutes); then the installed version must be the one downloaded.
    static class AdminUpdate
    {
        static void Note(string text) { AdminSetup.Note("update: " + text); }
        static readonly string[] Arguments = { "/silent" };

        // the signer is NordVPN (see above); why not, otherwise
        static string Publisher(string file)
        {
            X509Certificate2Holder s = new X509Certificate2Holder(Authenticode.Signer(file));
            if (s.Cert == null) return "not signed";
            string cn = s.Part("CN"), o = s.Part("O"), c = s.Part("C");
            if (!string.Equals(cn, "nordvpn s.a.", StringComparison.OrdinalIgnoreCase) || !string.Equals(o, "nordvpn s.a.", StringComparison.OrdinalIgnoreCase) || c != "PA") return "signed by " + s.Cert.Subject;
            string app = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NordVPN\\NordVPN.exe");
            X509Certificate2Holder a = new X509Certificate2Holder(File.Exists(app) && Authenticode.Verify(app) == Authenticode.Valid ? Authenticode.Signer(app) : null);
            if (a.Cert != null && !string.Equals(a.Cert.Subject, s.Cert.Subject, StringComparison.Ordinal)) return "signed by " + s.Cert.Subject + ", not by the publisher of the installed NordVPN (" + a.Cert.Subject + ")";
            return "";
        }
        sealed class X509Certificate2Holder
        {
            public readonly System.Security.Cryptography.X509Certificates.X509Certificate2 Cert;
            public X509Certificate2Holder(System.Security.Cryptography.X509Certificates.X509Certificate2 c) { Cert = c; }
            // one part of the subject (RFC 4514 parsing by Windows)
            public string Part(string name)
            {
                if (Cert == null) return "";
                foreach (string p in Cert.SubjectName.Decode(System.Security.Cryptography.X509Certificates.X500DistinguishedNameFlags.UseNewLines).Split('\n'))
                {
                    int eq = p.IndexOf('=');
                    if (eq > 0 && p.Substring(0, eq).Trim() == name) return p.Substring(eq + 1).Trim().Trim('"');
                }
                return "";
            }
        }

        public static int Run()
        {
            if (!ServiceLock.Take(4 * 60000)) { Note("not started - another change of NordVPN's services has been running for 4 minutes"); return 1; }
            string folder = "", file = "";
            bool running = false;
            try
            {
                string installed;
                NordFeed.Release r = NordFeed.Newer(out installed);
                if (r == null) { Note("NordVPN " + installed + " is the newest version"); return 0; }
                Uri url;
                if (!Uri.TryCreate(r.Url, UriKind.Absolute, out url) || url.Scheme != "https" || !NordFeed.Hosts(url)) throw new Exception("installer not from https://...nordcdn.com: " + r.Url);
                if (!Regex.IsMatch(r.Hash, "^[0-9A-Fa-f]{64}$")) throw new Exception("the feed gives no SHA-256 for the installer");
                if (Array.IndexOf(Arguments, r.Arguments.Trim()) < 0) throw new Exception("unexpected installer arguments: \"" + r.Arguments + "\" (SouthTray runs it only with " + string.Join(" or ", Arguments) + ")");
                folder = Path.Combine(ResetPaths.Updates, Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(folder);
                file = Path.Combine(folder, "NordVPNInstall-" + r.Version + ".exe");
                Note("downloading NordVPN " + r.Version + " (installed: " + installed + ") from " + url.GetLeftPart(UriPartial.Path));
                SafeHttp.Download(url.AbsoluteUri, NordFeed.Hosts, 600L * 1048576, file, 60000);
                string hash;
                using (FileStream fs = File.OpenRead(file))
                using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create()) hash = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
                if (!string.Equals(hash, r.Hash, StringComparison.OrdinalIgnoreCase)) throw new Exception("the installer's SHA-256 is not the one in the feed");
                int trust = Authenticode.Verify(file);
                if (trust != Authenticode.Valid) throw new Exception("Windows does not confirm the installer's signature (0x" + trust.ToString("x8") + ")");
                string who = Publisher(file);
                if (who.Length > 0) throw new Exception("the installer is not NordVPN's: " + who);
                Note("checked: SHA-256 as in the feed, valid signature of nordvpn s.a.; running it " + r.Arguments.Trim());
                ProcessStartInfo si = new ProcessStartInfo(file, r.Arguments.Trim());
                si.UseShellExecute = false; si.WorkingDirectory = folder;
                int code;
                using (Process p = Process.Start(si))
                {
                    running = true;
                    if (!p.WaitForExit(30 * 60000)) { Note("the installer is still running after 30 minutes - its outcome is not known yet (installed now: " + NordFeed.Installed + ")"); return 8; }
                    running = false;
                    code = p.ExitCode;
                }
                string now = NordFeed.Installed;
                bool updated = now == r.Version;
                Note("NordVPN installer finished, exit code " + code + (code == 3010 ? " (Windows has to restart)" : "") + "; installed now: " + now + (updated ? "" : " - NOT " + r.Version));
                if (code != 0 && code != 3010) return 1;
                return updated ? (code == 3010 ? 7 : 0) : 3;
            }
            catch (Exception ex) { Note("FAILED: " + ex.Message); return running ? 8 : 1; }
            finally
            {
                if (!running) { try { if (folder.Length > 0 && Directory.Exists(folder)) Directory.Delete(folder, true); } catch { } }
                ServiceLock.Release();
            }
        }
    }
}
