using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace SouthTray
{
    interface IFilterSet : IDisposable
    {
        // replaces all filters at once; when it throws, those from before are still there
        void Apply(List<FilterRule> rules);
    }

    // Filters in the Windows Filtering Platform, below Windows Firewall and apart from its rules. The session is "dynamic":
    // Windows removes everything it added when it is closed or this process ends, however it ends. Nothing is
    // permanent, so a restart of the PC always clears it.
    sealed class TrafficFilters : IFilterSet
    {
        [StructLayout(LayoutKind.Sequential)] internal struct Blob { public int Size; public IntPtr Data; }
        [StructLayout(LayoutKind.Sequential)] internal struct Value { public int Type; public IntPtr Data; }
        [StructLayout(LayoutKind.Sequential)] internal struct Condition { public Guid Field; public int Match; public Value Value; }
        [StructLayout(LayoutKind.Sequential)] struct V4Mask { public uint Address, Mask; }
        [StructLayout(LayoutKind.Sequential)]
        internal struct Session
        {
            public Guid Key; public IntPtr Name, Description; public int Flags, TransactionTimeout, ProcessId;
            public IntPtr Sid, UserName; public int KernelMode;
        }
        [StructLayout(LayoutKind.Sequential)]
        internal struct SubLayer { public Guid Key; public IntPtr Name, Description; public int Flags; public IntPtr Provider; public Blob ProviderData; public ushort Weight; }
        [StructLayout(LayoutKind.Sequential)]
        internal struct Filter
        {
            public Guid Key; public IntPtr Name, Description; public int Flags; public IntPtr Provider; public Blob ProviderData;
            public Guid Layer, SubLayer; public Value Weight; public int Conditions; public IntPtr Condition;
            public uint Action; public Guid ActionFilter; public ulong Context1, Context2; public IntPtr Reserved; public ulong Id; public Value EffectiveWeight;
        }
        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] static extern int FwpmEngineOpen0(string server, int authentication, IntPtr identity, ref Session session, out IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern int FwpmEngineClose0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern int FwpmTransactionBegin0(IntPtr engine, int flags);
        [DllImport("fwpuclnt.dll")] static extern int FwpmTransactionCommit0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern int FwpmTransactionAbort0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern int FwpmSubLayerAdd0(IntPtr engine, ref SubLayer layer, IntPtr security);
        [DllImport("fwpuclnt.dll")] static extern int FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr security, out ulong id);
        [DllImport("fwpuclnt.dll")] static extern int FwpmFilterDeleteById0(IntPtr engine, ulong id);
        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] static extern int FwpmGetAppIdFromFileName0(string file, out IntPtr blob);
        [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr memory);

        // fwpmu.h, fwptypes.h
        static readonly Guid[] Layers = {
            new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"),       // FWPM_LAYER_ALE_AUTH_CONNECT_V4
            new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4") };     // FWPM_LAYER_ALE_AUTH_CONNECT_V6
        static readonly Guid RemoteAddress = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045"),
            RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b"), IpProtocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"),
            LocalInterface = new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4"),
            AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971"), Flags = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
        const int TypeUint8 = 1, TypeUint16 = 2, TypeUint32 = 3, TypeUint64 = 4, TypeBlob = 12, TypeV4Mask = 256, TypeV6Mask = 257, MatchEqual = 0, MatchAllSet = 6;
        const uint Block = 0x1001, Permit = 0x1002;

        readonly Guid layer = Guid.NewGuid();
        IntPtr engine;
        List<ulong> ids = new List<ulong>();
        readonly Dictionary<string, byte[]> appIds = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        public int Unknown;                                        // programs Windows gave no id for, at the last Apply

        static void Must(int code, string what) { if (code != 0) throw new Win32Exception(code, what + " failed (0x" + code.ToString("x8") + ")"); }
        void Open(Memory m)
        {
            if (engine != IntPtr.Zero) return;
            Session s = new Session(); s.Name = m.Text("SouthTray"); s.Flags = 1; s.TransactionTimeout = 10000;      // FWPM_SESSION_FLAG_DYNAMIC
            IntPtr e;
            Must(FwpmEngineOpen0(null, 10, IntPtr.Zero, ref s, out e), "opening the filter engine");
            SubLayer l = new SubLayer(); l.Key = layer; l.Name = m.Text("SouthTray"); l.Description = m.Text("Blocks traffic outside the VPN tunnel while SouthTray runs"); l.Weight = 0xFFFF;
            int code = FwpmSubLayerAdd0(e, ref l, IntPtr.Zero);
            if (code != 0) { FwpmEngineClose0(e); Must(code, "adding the filter layer"); }
            engine = e;
        }
        public void Apply(List<FilterRule> rules)
        {
            using (Memory m = new Memory())
            {
                Open(m);
                Unknown = 0;
                List<ulong> added = new List<ulong>();
                Must(FwpmTransactionBegin0(engine, 0), "changing the filters");
                try
                {
                    foreach (ulong id in ids) Must(FwpmFilterDeleteById0(engine, id), "removing a filter");
                    foreach (FilterRule r in rules)
                    {
                        List<Condition> c = Conditions(r, m);
                        if (c == null) continue;                      // a permit for programs that are not there
                        Filter f = new Filter();
                        f.Name = m.Text("SouthTray: " + r.Name); f.Layer = Layers[(int)r.Layer]; f.SubLayer = layer;
                        f.Weight = new Value { Type = TypeUint8, Data = (IntPtr)(r.Permit ? 12 : 2) };
                        f.Conditions = c.Count; f.Condition = m.Array(c); f.Action = r.Permit ? Permit : Block;
                        ulong id;
                        Must(FwpmFilterAdd0(engine, ref f, IntPtr.Zero, out id), "adding the filter \"" + r.Name + "\"");
                        added.Add(id);
                    }
                    Must(FwpmTransactionCommit0(engine), "changing the filters");
                }
                catch { FwpmTransactionAbort0(engine); throw; }
                ids = added;
            }
        }
        List<Condition> Conditions(FilterRule r, Memory m)
        {
            List<Condition> c = new List<Condition>();
            if (r.Loopback) c.Add(One(Flags, MatchAllSet, TypeUint32, (IntPtr)1));
            foreach (ulong luid in r.Interfaces) c.Add(One(LocalInterface, MatchEqual, TypeUint64, m.Struct(luid)));
            int before = c.Count;
            foreach (string app in r.Apps)
            {
                byte[] id = IdOf(app);
                if (id == null) { Unknown++; continue; }
                c.Add(One(AppId, MatchEqual, TypeBlob, m.Struct(new Blob { Size = id.Length, Data = m.Bytes(id) })));
            }
            // without its programs the rule would apply to all of them
            if (r.Apps.Count > 0 && c.Count == before) { if (r.Permit) return null; throw new InvalidOperationException("no program for the filter \"" + r.Name + "\""); }
            foreach (string n in r.Networks)
            {
                int slash = n.IndexOf('/'), prefix = int.Parse(n.Substring(slash + 1)); byte[] b = IPAddress.Parse(n.Substring(0, slash)).GetAddressBytes();
                IntPtr data; int type;
                if (b.Length == 4) { type = TypeV4Mask; data = m.Struct(new V4Mask { Address = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3], Mask = BlockScope.Mask(prefix) }); }
                else { type = TypeV6Mask; byte[] v = new byte[17]; b.CopyTo(v, 0); v[16] = (byte)prefix; data = m.Bytes(v); }
                c.Add(One(RemoteAddress, MatchEqual, type, data));
            }
            if (r.Protocol >= 0) c.Add(One(IpProtocol, MatchEqual, TypeUint8, (IntPtr)r.Protocol));
            if (r.Port >= 0) c.Add(One(RemotePort, MatchEqual, TypeUint16, (IntPtr)r.Port));
            return c;
        }
        static Condition One(Guid field, int match, int type, IntPtr data) { return new Condition { Field = field, Match = match, Value = new Value { Type = type, Data = data } }; }
        byte[] IdOf(string app)
        {
            byte[] id;
            if (appIds.TryGetValue(app, out id)) return id;
            if (app == BlockRules.Kernel) id = Encoding.Unicode.GetBytes(app + "\0");
            else
            {
                IntPtr p;
                if (FwpmGetAppIdFromFileName0(app, out p) != 0 || p == IntPtr.Zero) return null;
                try { Blob b = (Blob)Marshal.PtrToStructure(p, typeof(Blob)); id = new byte[b.Size]; Marshal.Copy(b.Data, id, 0, b.Size); }
                finally { FwpmFreeMemory0(ref p); }
            }
            appIds[app] = id;
            return id;
        }
        public void Dispose()
        {
            if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
            engine = IntPtr.Zero; ids.Clear();
        }

        // what one call to Windows needs, freed together
        sealed class Memory : IDisposable
        {
            readonly List<IntPtr> all = new List<IntPtr>();
            IntPtr Take(int size) { IntPtr p = Marshal.AllocHGlobal(Math.Max(1, size)); all.Add(p); return p; }
            public IntPtr Text(string s) { return Bytes(Encoding.Unicode.GetBytes(s + "\0")); }
            public IntPtr Bytes(byte[] b) { IntPtr p = Take(b.Length); Marshal.Copy(b, 0, p, b.Length); return p; }
            public IntPtr Struct<T>(T value) where T : struct { IntPtr p = Take(Marshal.SizeOf(typeof(T))); Marshal.StructureToPtr(value, p, false); return p; }
            public IntPtr Array(List<Condition> list)
            {
                if (list.Count == 0) return IntPtr.Zero;
                int size = Marshal.SizeOf(typeof(Condition)); IntPtr p = Take(size * list.Count);
                for (int i = 0; i < list.Count; i++) Marshal.StructureToPtr(list[i], IntPtr.Add(p, i * size), false);
                return p;
            }
            public void Dispose() { foreach (IntPtr p in all) Marshal.FreeHGlobal(p); all.Clear(); }
        }
    }
}
