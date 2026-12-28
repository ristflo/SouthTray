using System;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SouthTray
{
    // The tray's side of "Block traffic while the VPN is interrupted". The window thread only says what it wants (Want) and
    // that it is alive (Beat); a thread of its own starts the helper's task, talks to it (BlockPipe) and keeps the block.
    // The helper releases the block when it hears nothing for two minutes, so nothing is said for a window that hangs.
    sealed class TrafficBlock
    {
        readonly AutoResetEvent wake = new AutoResetEvent(false);
        readonly string pipeName;
        readonly Func<string> start, end;                      // starts the helper, ends it by force; "" or why not
        const int Grace = 500;                                 // ms a busy helper gets to answer once the block is to go
        sealed class ReleaseNow : Exception { }
        Thread worker;
        volatile string wanted; volatile bool stopping, on, missing, again; volatile string problem = "";
        int beats;
        public Action Changed = delegate { };                  // On or Problem changed; called on the worker thread
        public bool On { get { return on; } }                  // the helper confirmed it
        public string Problem { get { return problem; } }      // why it is wanted but not on
        public bool NeedsSetup { get { return missing; } }     // ... because the task is missing or older

        public TrafficBlock() : this(null, null) { }
        internal TrafficBlock(string pipe, Func<string> starter, Func<string> ender = null)
        {
            if (pipe == null) using (WindowsIdentity me = WindowsIdentity.GetCurrent()) pipe = BlockPipe.Name(me.User.Value);
            pipeName = pipe; start = starter ?? StartTask; end = ender ?? BlockTask.End;
        }
        string StartTask()
        {
            missing = !BlockTask.Usable(BlockTask.Info);
            if (missing) return "its task is not set up";
            try { return BlockTask.Run("on") ? "" : "its task is missing"; }
            catch (Exception ex) { return (ex.InnerException ?? ex).Message; }
        }

        // scope: a BlockScope as text; null: no block
        public void Want(string scope)
        {
            if (scope == wanted || stopping) return;
            wanted = scope;
            if (worker == null && scope != null) { worker = new Thread(Work); worker.IsBackground = true; worker.Name = "traffic block"; worker.Start(); }
            wake.Set();
        }
        // its task was set up: tried at once, not at the next turn
        public void Again() { again = true; wake.Set(); }
        public void Beat() { Interlocked.Increment(ref beats); }
        // SouthTray ends: releases the block and waits for it
        public void Stop(int ms)
        {
            wanted = null; stopping = true; wake.Set();
            if (worker != null) worker.Join(ms);
        }

        void Set(bool nowOn, string nowProblem)
        {
            if (nowOn == on && nowProblem == problem) return;
            on = nowOn; problem = nowProblem;
            Changed();
        }
        void Work()
        {
            NamedPipeClientStream pipe = null; StreamReader reader = null; StreamWriter writer = null;
            string sent = null, stuck = ""; int lastBeats = 0, silent = 0, fails = 0;
            bool busy = false;                                 // the helper owes an answer, so it cannot be asked to release
            double retry = 0;
            Action close = delegate { if (pipe != null) pipe.Dispose(); pipe = null; sent = null; };
            Func<string, int, string> ask = delegate(string line, int ms)
            {
                writer.WriteLine(line);
                Task<string> answer = reader.ReadLineAsync();
                double asked = BlockPipe.Awake(), unwanted = 0;
                while (!answer.Wait(50))
                {   // the helper may work for seconds (it looks at the adapters and programs again): a release does not wait for that
                    double now = BlockPipe.Awake();
                    if (line != "release" && wanted == null) { if (unwanted == 0) unwanted = now; else if ((now - unwanted) * 1000 > Grace) throw new ReleaseNow(); }
                    if ((now - asked) * 1000 > ms) throw new IOException("the helper does not answer");
                }
                if (answer.Result == null) throw new IOException("the helper has ended");
                return answer.Result;
            };
            while (true)
            {
                string want = wanted;
                int wait = 5000;
                if (again) { again = false; retry = 0; fails = 0; }
                try
                {
                    if (want == null)
                    {
                        if (pipe != null)
                        {
                            bool told = false;
                            if (!busy) try { told = ask("release", Grace) == "released"; } catch (Exception) { }
                            if (!told)
                            {   // it is busy, or gone: ended, its filters go with it
                                busy = true;
                                string why = end();
                                if (why.Length > 0)
                                {   // the block may still be there: said, and tried again
                                    if (why != stuck) Log.Write("traffic block NOT released yet: " + why);
                                    stuck = why;
                                    if (stopping) return;
                                    wake.WaitOne(1000);
                                    continue;
                                }
                            }
                            close(); busy = false; stuck = "";
                            Log.Write("traffic block released" + (told ? "" : " (its helper did not answer and was ended)"));
                        }
                        Set(false, ""); missing = false; fails = 0; retry = 0;
                        if (stopping) return;
                        wait = Timeout.Infinite;
                    }
                    else if (pipe == null && BlockPipe.Awake() < retry) wait = 1000;
                    else
                    {
                        // wanted again before it could be released: with a new connection to the same helper
                        if (busy) { close(); busy = false; stuck = ""; }
                        if (pipe == null)
                        {
                            pipe = Connect();
                            reader = new StreamReader(pipe, new UTF8Encoding(false)); writer = new StreamWriter(pipe, new UTF8Encoding(false)); writer.AutoFlush = true;
                        }
                        string answer = null;
                        if (want != sent) answer = ask("scope " + want, 20000);
                        else
                        {
                            int b = Thread.VolatileRead(ref beats);
                            silent = b == lastBeats ? silent + 1 : 0; lastBeats = b;
                            if (silent < 12) answer = ask("alive", 10000);          // a minute without a beat: the window hangs
                        }
                        if (answer != null && answer != "on") throw new InvalidOperationException(answer.StartsWith("failed ", StringComparison.Ordinal) ? answer.Substring(7) : answer);
                        if (want != sent) { sent = want; Log.Write("traffic block on: " + (want == "all" ? "everything" : want) + " only through the tunnel"); }
                        fails = 0;
                        Set(true, "");
                    }
                }
                catch (ReleaseNow) { busy = true; continue; }
                catch (Exception ex)
                {
                    Exception e = ex is AggregateException && ex.InnerException != null ? ex.InnerException : ex;
                    close();
                    if (want == null) { Log.Write("traffic block: the helper ended before it was told to (" + e.Message + ")"); continue; }
                    // the first time again at once: the helper may just have ended
                    fails++; retry = BlockPipe.Awake() + (fails == 1 ? 1 : 30); wait = 1000;
                    if (e.Message != problem) Log.Write("traffic NOT blocked: " + e.Message);
                    Set(false, e.Message);
                }
                wake.WaitOne(wait);
            }
        }
        // the helper that already runs (SouthTray was restarted), or a new one
        NamedPipeClientStream Connect()
        {
            double begun = BlockPipe.Awake(), started = -100;
            while (true)
            {
                NamedPipeClientStream p = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
                try { p.Connect(200); return p; }
                catch (TimeoutException) { p.Dispose(); }
                catch { p.Dispose(); throw; }
                double now = BlockPipe.Awake();
                if (wanted == null || now - begun > 20) throw new IOException("its helper did not start");
                if (now - started > 6)
                {
                    string why = start();
                    if (why.Length > 0) throw new InvalidOperationException(why);
                    started = now;
                }
                Thread.Sleep(200);
            }
        }
    }
}
