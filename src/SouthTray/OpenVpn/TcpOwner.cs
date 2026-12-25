using System;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;

namespace SouthTray
{
    // Which process holds the other end of a local TCP connection (Windows' TCP table, with owning process ids)
    static class TcpOwner
    {
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);
        static int Port(int raw) { return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF); }
        // the process that accepted the connection from "client" to 127.0.0.1:port; 0 when not found
        public static int ServerOf(IPEndPoint client, int port)
        {
            for (int attempt = 0; attempt < 5; attempt++)
            {
                int size = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0);          // AF_INET, TCP_TABLE_OWNER_PID_ALL
                IntPtr buf = Marshal.AllocHGlobal(size + 4096);
                try
                {
                    size += 4096;
                    if (GetExtendedTcpTable(buf, ref size, false, 2, 5, 0) == 0)
                    {
                        int n = Marshal.ReadInt32(buf);
                        uint loop = BitConverter.ToUInt32(IPAddress.Loopback.GetAddressBytes(), 0), me = BitConverter.ToUInt32(client.Address.GetAddressBytes(), 0);
                        for (int i = 0; i < n; i++)
                        {
                            IntPtr row = IntPtr.Add(buf, 4 + i * 24);       // MIB_TCPROW_OWNER_PID: state, local addr, local port, remote addr, remote port, pid
                            if ((uint)Marshal.ReadInt32(row, 4) == loop && Port(Marshal.ReadInt32(row, 8)) == port &&
                                (uint)Marshal.ReadInt32(row, 12) == me && Port(Marshal.ReadInt32(row, 16)) == client.Port) return Marshal.ReadInt32(row, 20);
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
                Thread.Sleep(50);
            }
            return 0;
        }
    }
}
