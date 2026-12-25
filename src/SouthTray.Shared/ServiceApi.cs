using System;
using System.Runtime.InteropServices;

namespace SouthTray
{
    // Services, without sc.exe: the process id of a service needs only "query status" access, so it also works without
    // administrator rights (ServiceController.ServiceHandle would ask for full access).
    static class ServiceApi
    {
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenSCManager(string machine, string database, int access);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenService(IntPtr manager, string name, int access);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool QueryServiceStatusEx(IntPtr service, int level, byte[] buffer, int size, out int needed);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);

        // 0 when the service does not exist or does not run
        public static int ServicePid(string name)
        {
            IntPtr scm = OpenSCManager(null, null, 0x0001), svc = IntPtr.Zero;            // SC_MANAGER_CONNECT
            try
            {
                if (scm == IntPtr.Zero) return 0;
                svc = OpenService(scm, name, 0x0004);                                       // SERVICE_QUERY_STATUS
                byte[] b = new byte[36]; int needed;                                        // SERVICE_STATUS_PROCESS: 9 DWORDs
                if (svc == IntPtr.Zero || !QueryServiceStatusEx(svc, 0, b, b.Length, out needed)) return 0;     // SC_STATUS_PROCESS_INFO
                return BitConverter.ToInt32(b, 28);                                         // dwProcessId
            }
            finally
            {
                if (svc != IntPtr.Zero) CloseServiceHandle(svc);
                if (scm != IntPtr.Zero) CloseServiceHandle(scm);
            }
        }

        // the start type (2 automatic, 3 manual, 4 disabled); administrator rights. Throws when it fails.
        public const int Automatic = 2, Manual = 3, Disabled = 4;
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool ChangeServiceConfig(IntPtr service, uint type, uint start, uint error, string path, string group, IntPtr tag, string dependencies, string account, string password, string displayName);
        public static void SetStartType(string name, int startType)
        {
            IntPtr scm = OpenSCManager(null, null, 0x0001), svc = IntPtr.Zero;            // SC_MANAGER_CONNECT
            try
            {
                if (scm == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
                svc = OpenService(scm, name, 0x0002);                                       // SERVICE_CHANGE_CONFIG
                if (svc == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
                const uint NoChange = 0xFFFFFFFF;
                if (!ChangeServiceConfig(svc, NoChange, (uint)startType, NoChange, null, null, IntPtr.Zero, null, null, null, null)) throw new System.ComponentModel.Win32Exception();
            }
            finally
            {
                if (svc != IntPtr.Zero) CloseServiceHandle(svc);
                if (scm != IntPtr.Zero) CloseServiceHandle(scm);
            }
        }
    }
}
