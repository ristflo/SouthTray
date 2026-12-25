using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace SouthTray
{
    // OpenVPN community client: what is needed to find, check and install it
    static class OpenVpnSetup
    {
        public const string WingetId = "OpenVPNTechnologies.OpenVPN";
        public const string Features = "OpenVPN,OpenVPN.Service,Drivers,Drivers.TAPWindows6,OpenSSL";
        public const string ServiceName = "OpenVPNServiceInteractive";
        public const string AdminGroup = "OpenVPN Administrators";

        public static string Exe
        {
            get
            {
                try
                {
                    using (RegistryKey b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    using (RegistryKey k = b.OpenSubKey("SOFTWARE\\OpenVPN"))
                    {
                        string p = k == null ? null : k.GetValue("exe_path") as string;
                        if (!string.IsNullOrEmpty(p) && File.Exists(p)) return p;
                    }
                }
                catch { }
                return "";
            }
        }
        public static string Version
        {
            get { try { FileVersionInfo v = FileVersionInfo.GetVersionInfo(Exe); return v.ProductVersion ?? v.FileVersion ?? ""; } catch { return ""; } }
        }

        // What SouthTray needs of OpenVPN, checked in one place (the tray before it connects, the helper after it installs):
        // the program in a supported version (2.6 or newer), the Interactive Service (not disabled), a TAP-Windows6
        // adapter (SouthTray runs openvpn without DCO), and the account's right to use a config outside OpenVPN's own
        // folder: a member of Administrators or of "OpenVPN Administrators" - in the current sign-in (a membership added
        // just now counts only after signing out and in again: NeedsSignIn).
        public sealed class Readiness
        {
            public bool Exe, Supported, Service, Adapter, Authorized, NeedsSignIn;
            public string Version = "";
            public bool Ready { get { return Exe && Supported && Service && Adapter && Authorized; } }
            public bool Installed { get { return Exe && Supported && Service && Adapter; } }
            public string Missing
            {
                get
                {
                    List<string> m = new List<string>();
                    if (!Exe) m.Add("the program"); else if (!Supported) m.Add("a supported version (2.6 or newer; installed: " + Version + ")");
                    if (!Service) m.Add("its Interactive Service");
                    if (!Adapter) m.Add("a TAP-Windows6 adapter");
                    if (!Authorized) m.Add(NeedsSignIn ? "a new sign-in (the membership in \"" + AdminGroup + "\" counts only after signing out and in again)" : "membership in \"" + AdminGroup + "\"");
                    return string.Join(", ", m.ToArray());
                }
            }
        }
        // admin: the account is a member of Administrators (then no group membership is needed). inToken: whether the
        // group is in the token of the current sign-in (the tray); the helper passes null and checks the membership itself.
        public static Readiness Check(string sid, bool admin, bool? inToken)
        {
            Readiness r = new Readiness();
            r.Exe = Exe.Length > 0;
            r.Version = r.Exe ? Version : "";
            Match m = Regex.Match(r.Version, "^(\\d+)\\.(\\d+)");
            r.Supported = m.Success && (int.Parse(m.Groups[1].Value) > 2 || (int.Parse(m.Groups[1].Value) == 2 && int.Parse(m.Groups[2].Value) >= 6));
            try
            {
                using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController(ServiceName))
                    r.Service = sc.StartType != System.ServiceProcess.ServiceStartMode.Disabled;
            }
            catch { r.Service = false; }
            try
            {
                foreach (System.Net.NetworkInformation.NetworkInterface n in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                    if ((n.Description ?? "").IndexOf("TAP-Windows Adapter", StringComparison.OrdinalIgnoreCase) >= 0 && (n.Description ?? "").IndexOf("NordVPN", StringComparison.OrdinalIgnoreCase) < 0) r.Adapter = true;
            }
            catch { }
            bool member = admin || GroupHas(sid);
            r.Authorized = admin || (inToken.HasValue ? inToken.Value : member);
            r.NeedsSignIn = !r.Authorized && member;
            return r;
        }
        // the group's account id, or null when the group does not exist (OpenVPN's installer creates it)
        public static System.Security.Principal.SecurityIdentifier GroupSid()
        {
            try { return (System.Security.Principal.SecurityIdentifier)new System.Security.Principal.NTAccount(AdminGroup).Translate(typeof(System.Security.Principal.SecurityIdentifier)); }
            catch { return null; }
        }
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)] static extern int NetLocalGroupGetMembers(string server, string group, int level, out IntPtr buffer, int max, out int read, out int total, IntPtr resume);
        [DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr buffer);
        // whether the account is a direct member of "OpenVPN Administrators" (false when that cannot be read)
        public static bool GroupHas(string sid)
        {
            IntPtr buf = IntPtr.Zero;
            try
            {
                int read, total;
                if (NetLocalGroupGetMembers(null, AdminGroup, 0, out buf, -1, out read, out total, IntPtr.Zero) != 0) return false;
                for (int i = 0; i < read; i++)
                {
                    IntPtr p = Marshal.ReadIntPtr(buf, i * IntPtr.Size);            // LOCALGROUP_MEMBERS_INFO_0: one SID pointer each
                    if (string.Equals(new System.Security.Principal.SecurityIdentifier(p).Value, sid, StringComparison.OrdinalIgnoreCase)) return true;
                }
                return false;
            }
            catch { return false; }
            finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
        }
    }
}
