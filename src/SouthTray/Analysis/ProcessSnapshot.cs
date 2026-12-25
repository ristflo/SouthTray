using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SouthTray
{
    // one process as the snapshot shows it
    sealed class ProcessSample
    {
        public int Pid, Parent; public string Name = ""; public long Create;     // creation time: a process id can be used again
        public long Cpu;                                                    // user + kernel time, 100 ns
        public long WorkingSet, Private; public int Handles, Threads;
        public long ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
    }

    static class ProcessSnapshot
    {
        [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int infoClass, IntPtr buffer, int size, out int needed);
        static IntPtr buffer = IntPtr.Zero;
        static int size;
        static readonly object gate = new object();     // the buffer is shared: one snapshot (call and parse) at a time

        // all processes, and the busy time of all processors together (100 ns)
        public static List<ProcessSample> Take(out long allCpu)
        {
            lock (gate) return TakeLocked(out allCpu);
        }
        static List<ProcessSample> TakeLocked(out long allCpu)
        {
            allCpu = 0;
            if (buffer == IntPtr.Zero) { size = 1 << 20; buffer = Marshal.AllocHGlobal(size); }
            int needed, rc;
            while ((rc = NtQuerySystemInformation(5, buffer, size, out needed)) == unchecked((int)0xC0000004))     // STATUS_INFO_LENGTH_MISMATCH
            {
                int larger = Math.Max(checked(size * 2), checked(needed + 65536));
                IntPtr allocated = Marshal.AllocHGlobal(larger);
                Marshal.FreeHGlobal(buffer);
                buffer = allocated;
                size = larger;
            }
            if (rc != 0) throw new Exception("process snapshot failed (0x" + rc.ToString("x8") + ")");
            // SYSTEM_PROCESS_INFORMATION; the offsets after ImageName depend on the pointer size
            bool x64 = IntPtr.Size == 8;
            int oName = 56, oPid = x64 ? 80 : 68, oParent = x64 ? 88 : 72, oHandles = x64 ? 96 : 76, oWs = x64 ? 144 : 104, oPrivate = x64 ? 200 : 132, oIo = x64 ? 208 : 136;
            if (needed <= 0 || needed > size) throw new InvalidDataException("Invalid process snapshot length.");
            List<ProcessSample> r = new List<ProcessSample>();
            long offset = 0;
            while (true)
            {
                if (needed - offset < oIo + 48) throw new InvalidDataException("Truncated process record.");
                IntPtr p = new IntPtr(buffer.ToInt64() + offset);
                int next = Marshal.ReadInt32(p, 0);
                if (next != 0 && (next < oIo + 48 || next > needed - offset))
                    throw new InvalidDataException("Invalid process record length.");
                ProcessSample s = new ProcessSample();
                s.Threads = Marshal.ReadInt32(p, 4);
                s.Create = Marshal.ReadInt64(p, 32);
                s.Cpu = Marshal.ReadInt64(p, 40) + Marshal.ReadInt64(p, 48);
                int nameLen = (ushort)Marshal.ReadInt16(p, oName);
                IntPtr namePtr = Marshal.ReadIntPtr(p, oName + (x64 ? 8 : 4));
                long nameOffset = namePtr.ToInt64() - buffer.ToInt64();
                if (nameLen > 0 && ((nameLen & 1) != 0 || nameOffset < 0 || nameOffset > needed - nameLen))
                    throw new InvalidDataException("Invalid process name range.");
                s.Name = nameLen > 0 && namePtr != IntPtr.Zero ? Marshal.PtrToStringUni(namePtr, nameLen / 2) : "";
                s.Pid = (int)Marshal.ReadIntPtr(p, oPid).ToInt64();
                s.Parent = (int)Marshal.ReadIntPtr(p, oParent).ToInt64();
                s.Handles = Marshal.ReadInt32(p, oHandles);
                s.WorkingSet = Marshal.ReadIntPtr(p, oWs).ToInt64();
                s.Private = Marshal.ReadIntPtr(p, oPrivate).ToInt64();
                s.ReadOps = Marshal.ReadInt64(p, oIo); s.WriteOps = Marshal.ReadInt64(p, oIo + 8); s.OtherOps = Marshal.ReadInt64(p, oIo + 16);
                s.ReadBytes = Marshal.ReadInt64(p, oIo + 24); s.WriteBytes = Marshal.ReadInt64(p, oIo + 32); s.OtherBytes = Marshal.ReadInt64(p, oIo + 40);
                if (s.Pid != 0) r.Add(s);
                if (next == 0) break;
                offset += next;
            }
            // the whole PC: busy time of all processors from Windows' own counter (kernel time includes idle time). Summing
            // the processes would lose the time of every process that ended between two samples.
            long idle, kernel, user;
            if (GetSystemTimes(out idle, out kernel, out user)) allCpu = kernel + user - idle;
            else throw new InvalidOperationException("Cannot read system CPU time.");
            return r;
        }
        [DllImport("kernel32.dll")] static extern bool GetSystemTimes(out long idle, out long kernel, out long user);
    }

    // one process over the measurement: its values when it was first seen, and now
    sealed class Measured
    {
        public string Key = "", Name = "", Service = "";
        public int Pid; public bool Ended;
        public DateTime FirstSeen, LastSeen;
        public ProcessSample First, Last;
        public double CpuNow;                                               // % of the whole PC in the last interval
    }
}
