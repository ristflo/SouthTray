using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace SouthTray
{
    // OpenVPN's management interface: state, credentials, stop. One connection; a reader thread handles what openvpn sends.
    // Commands go out strictly one at a time: each only after openvpn answered the one before (SUCCESS / ERROR / END), and
    // only after it accepted the management password. openvpn 2.7.9 misreads two commands that arrive in one packet (seen:
    // "username" and "password" sent together arrived as "username" twice, so openvpn waited for the password for ever).
    sealed class OpenVpnManagementConnection
    {
        public volatile string State = "", Detail = "", LocalIp = "", RemoteIp = "", Fatal = "";
        public volatile bool AuthFailed;
        public DateTime StateTime = DateTime.MinValue;
        public DateTime ConnectedAt = DateTime.MinValue;       // last time the state became CONNECTED
        readonly int port, owner; readonly string password; string user, pass;
        // changed or forgotten in the window: openvpn's next question gets the new ones (none: no answer)
        public void SetCredentials(string user, string pass) { lock (queue) { this.user = user; this.pass = pass; } }
        TcpClient tcp; NetworkStream ns; volatile bool open, closing, ready;
        readonly object wlock = new object();
        readonly Queue<string> queue = new Queue<string>();
        readonly AutoResetEvent queued = new AutoResetEvent(false), answered = new AutoResetEvent(false);
        readonly ManualResetEvent authenticated = new ManualResetEvent(false);
        int users = 1; // The owner and each started worker hold a reference.
        void ReleaseEvents()
        {
            if (Interlocked.Decrement(ref users) != 0) return;
            authenticated.Dispose(); queued.Dispose(); answered.Dispose();
        }

        void StartWorker(ThreadStart body, string name)
        {
            Thread worker = new Thread(delegate() { try { body(); } finally { ReleaseEvents(); } });
            worker.IsBackground = true;
            worker.Name = name;
            Interlocked.Increment(ref users);
            try { worker.Start(); } catch { ReleaseEvents(); throw; }
        }

        // owner: the process id of the openvpn SouthTray started; the connection is used only if its other end belongs to it
        public OpenVpnManagementConnection(int port, string password, string user, string pass, int owner) { this.port = port; this.password = password; this.user = user; this.pass = pass; this.owner = owner; }
        public bool IsOpen { get { return open && ready; } }

        // connects and waits until openvpn has accepted the management password
        public bool Open(int timeoutMs)
        {
            Interlocked.Increment(ref users);
            try { return Connect(timeoutMs); }
            finally { ReleaseEvents(); }
        }

        bool Connect(int timeoutMs)
        {
            Stopwatch elapsed = Stopwatch.StartNew();
            while (elapsed.ElapsedMilliseconds < timeoutMs)
            {
                TcpClient c = new TcpClient();
                try
                {
                    IAsyncResult ar = c.BeginConnect(IPAddress.Loopback, port, null, null);
                    using (WaitHandle connected = ar.AsyncWaitHandle)
                    if (connected.WaitOne(1000) && c.Connected)
                    {
                        c.EndConnect(ar);
                        // the port may have been taken by another program between SouthTray choosing it and openvpn listening:
                        // nothing - not the management password, not the credentials - goes out unless openvpn holds the other end
                        int other = TcpOwner.ServerOf((IPEndPoint)c.Client.LocalEndPoint, port);
                        if (other != owner)
                        {
                            c.Close();
                            Log.Write("OpenVPN management port " + port + " belongs to " + (other > 0 ? "process " + other : "no process that can be identified") + ", not to openvpn " + owner + " - nothing sent");
                            return false;
                        }
                        tcp = c;
                        c.SendTimeout = 3000;
                        ns = c.GetStream();
                        open = true;
                        StartWorker(Read, "OpenVPN management");
                        StartWorker(Write, "OpenVPN management commands");
                        int left = (int)Math.Max(0, timeoutMs - elapsed.ElapsedMilliseconds);
                        if (authenticated.WaitOne(left) && IsOpen) return true;
                        Close();                       // a late answer must not bring this connection to life again
                        return false;
                    }
                }
                catch (Exception ex) { if (tcp != null) { Debug(ex.Message); Close(); return false; } }
                finally { if (tcp != c) c.Close(); }
                Thread.Sleep(300);
            }
            return false;
        }

        // queues a command; it is sent when openvpn has answered the ones before
        public void Send(string line)
        {
            lock (queue)
            {
                if (closing) return;
                queue.Enqueue(line);
                queued.Set();
            }
        }
        // the dialogue with openvpn, while the file openvpn\debug exists (usernames and passwords are not written)
        static readonly bool debug = OpenVpn.Debugging;
        static void Debug(string what)
        {
            if (!debug) return;
            if (what.StartsWith("> username") || what.StartsWith("> password")) what = what.Substring(0, what.IndexOf('"') > 0 ? what.IndexOf('"') : what.Length) + "[...]";
            if (what.Length > 160) what = what.Substring(0, 160);
            Log.Write("mgmt " + what);
        }
        void Raw(string line)
        {
            if (line != password) Debug("> " + line); else Debug("> [management password]");
            lock (wlock)
            {
                if (!open) return;
                byte[] b = Encoding.UTF8.GetBytes(line + "\n");
                ns.Write(b, 0, b.Length);
            }
        }
        void Write()
        {
            try
            {
                authenticated.WaitOne();
                while (!closing && open)
                {
                    string next = null;
                    lock (queue) if (queue.Count > 0) next = queue.Dequeue();
                    if (next == null) { queued.WaitOne(1000); continue; }
                    answered.Reset();
                    if (closing) return;
                    Raw(next);
                    // no answer within 3 s (openvpn ending, for example): a late one would count for the next command. The
                    // connection is given up, not openvpn; the tray opens a new one (OpenVpn.Attach)
                    if (!answered.WaitOne(3000)) { Log.Write("OpenVPN management: no answer within 3 s - the connection is opened anew"); Close(); return; }
                }
            }
            catch (Exception ex) { Debug("writer ended: " + ex.Message); Close(); }
        }
        static string Q(string s) { return "\"" + (s ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"") + "\""; }

        void Read()
        {
            StringBuilder sb = new StringBuilder(); byte[] buf = new byte[4096];
            Decoder utf8 = new UTF8Encoding(false).GetDecoder();          // keeps a character that is split between two reads
            char[] chars = new char[Encoding.UTF8.GetMaxCharCount(buf.Length)];
            try
            {
                while (!closing)
                {
                    int n = ns.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    sb.Append(chars, 0, utf8.GetChars(buf, 0, n, chars, 0));
                    if (sb.Length > 65536) throw new IOException("Oversized management reply.");
                    string s = sb.ToString(); int nl;
                    while ((nl = s.IndexOf('\n')) >= 0) { Handle(s.Substring(0, nl).TrimEnd('\r')); s = s.Substring(nl + 1); }
                    if (s.StartsWith("ENTER PASSWORD:")) { Raw(password); s = s.Substring(15); }      // the only line sent outside the queue
                    sb.Length = 0; sb.Append(s);
                }
            }
            catch (Exception ex) { Debug("read ended: " + ex.Message); }
            Debug("connection closed" + (closing ? " (by SouthTray)" : " (by openvpn)"));
            Close();
        }

        void SetState(string csv)
        {
            string[] f = csv.Split(',');
            if (f.Length < 2) return;
            if (f[1] == "CONNECTED" && State != "CONNECTED") ConnectedAt = DateTime.Now;
            State = f[1]; Detail = f.Length > 2 ? f[2] : ""; LocalIp = f.Length > 3 ? f[3] : ""; RemoteIp = f.Length > 4 ? f[4] : "";
            StateTime = DateTime.Now;
        }

        void Handle(string line)
        {
            if (!line.StartsWith(">BYTECOUNT") && !line.StartsWith(">LOG")) Debug("< " + line);
            if (line.StartsWith("SUCCESS: password is correct")) { if (closing) return; ready = true; Send("state on"); Send("state"); Send("hold release"); authenticated.Set(); return; }
            if (line.StartsWith("ERROR: bad password")) { Log.Write("OpenVPN management: password not accepted"); Close(); return; }
            // the end of an answer: the next command may go out
            if (line.StartsWith("SUCCESS:") || line.StartsWith("ERROR:") || line == "END") answered.Set();
            if (line.StartsWith(">STATE:")) { SetState(line.Substring(7)); return; }
            if (line.StartsWith(">HOLD:")) { Send("hold release"); return; }
            if (line.StartsWith(">PASSWORD:Need 'Auth'"))
            {
                string u, p; lock (queue) { u = user; p = pass; }
                if (string.IsNullOrEmpty(u) || string.IsNullOrEmpty(p)) { Log.Write("OpenVPN asks for the service credentials, but none are saved"); return; }
                Send("username \"Auth\" " + Q(u)); Send("password \"Auth\" " + Q(p)); return;
            }
            if (line.StartsWith(">PASSWORD:Verification Failed")) { AuthFailed = true; return; }
            if (line.StartsWith(">FATAL:")) { Fatal = line.Substring(7); return; }
            // the answer to "state": "<time>,<STATE>,..." without a prefix
            if (Regex.IsMatch(line, "^\\d+,[A-Z_]+,")) SetState(line);
        }

        public void Close()
        {
            lock (queue)
            {
                if (closing) return;
                closing = true;
                open = false;
                try { if (tcp != null) tcp.Close(); } catch { }
                authenticated.Set(); queued.Set(); answered.Set();
                ReleaseEvents();
            }
        }

    }
}
