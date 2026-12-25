using System;
using System.Threading;

namespace SouthTray
{
    // One change of NordVPN's services at a time, across the two tasks and every direct start of this helper: the reset,
    // the extras and an update each hold this lock while they work.
    static class ServiceLock
    {
        static readonly Mutex gate = new Mutex(false, OldNames.ServiceLock);
        public static bool Take(int timeoutMs)
        {
            try { return gate.WaitOne(timeoutMs); }
            catch (AbandonedMutexException) { return true; }
        }
        public static void Release() { try { gate.ReleaseMutex(); } catch { } }
    }
}
