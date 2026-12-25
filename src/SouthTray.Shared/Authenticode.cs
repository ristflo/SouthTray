using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace SouthTray
{
    static class Authenticode
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WinTrustFileInfo { public int Size; public string Path; public IntPtr File; public IntPtr KnownSubject; }
        [StructLayout(LayoutKind.Sequential)]
        struct WinTrustData
        {
            public int Size; public IntPtr PolicyCallbackData, SipClientData; public int UiChoice, RevocationChecks, UnionChoice;
            public IntPtr FileInfo; public int StateAction; public IntPtr StateData, UrlReference; public int ProvFlags, UiContext; public IntPtr SignatureSettings;
        }
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] static extern int WinVerifyTrust(IntPtr window, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref WinTrustData data);
        public const int Valid = 0, UntrustedRoot = unchecked((int)0x800B0109);

        // WinVerifyTrust's answer (WINTRUST_ACTION_GENERIC_VERIFY_V2, no UI): 0 valid and trusted here; 0x800B0109 the
        // signature is intact but its root certificate is not trusted on this PC; anything else: unsigned, changed or invalid
        public static int Verify(string file)
        {
            WinTrustFileInfo fi = new WinTrustFileInfo(); fi.Size = Marshal.SizeOf(typeof(WinTrustFileInfo)); fi.Path = file;
            IntPtr pfi = Marshal.AllocHGlobal(fi.Size);
            try
            {
                Marshal.StructureToPtr(fi, pfi, false);
                WinTrustData d = new WinTrustData();
                d.Size = Marshal.SizeOf(typeof(WinTrustData)); d.UiChoice = 2; d.RevocationChecks = 0; d.UnionChoice = 1; d.FileInfo = pfi;
                return WinVerifyTrust(IntPtr.Zero, new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"), ref d);
            }
            finally { Marshal.DestroyStructure(pfi, typeof(WinTrustFileInfo)); Marshal.FreeHGlobal(pfi); }
        }
        public static X509Certificate2 Signer(string file)
        {
            try { return new X509Certificate2(X509Certificate.CreateFromSignedFile(file)); } catch { return null; }
        }
        // The helper next to the tray, before it is run with administrator rights: signed by the very certificate this
        // exe is signed with, intact (the root may be untrusted on this PC: SouthTray's certificate is self-signed), and of
        // the same version. An unsigned tray (a developer build) accepts only an unsigned helper of the same version.
        public static bool SamePublisher(string self, string other, out string why)
        {
            why = "";
            try
            {
                string v1 = FileVersionInfo.GetVersionInfo(self).FileVersion ?? "", v2 = FileVersionInfo.GetVersionInfo(other).FileVersion ?? "";
                if (v1 != v2) { why = Path.GetFileName(other) + " is version " + v2 + ", not " + v1; return false; }
                X509Certificate2 mine = Signer(self), its = Signer(other);
                if (mine == null) { if (its == null) return true; why = "this SouthTray is not signed, but " + Path.GetFileName(other) + " is"; return false; }
                if (its == null) { why = Path.GetFileName(other) + " is not signed"; return false; }
                if (!string.Equals(mine.Thumbprint, its.Thumbprint, StringComparison.OrdinalIgnoreCase)) { why = Path.GetFileName(other) + " is signed by another certificate (" + its.Subject + ")"; return false; }
                int code = Verify(other);
                if (code != Valid && code != UntrustedRoot) { why = "the signature of " + Path.GetFileName(other) + " is not intact (0x" + code.ToString("x8") + ")"; return false; }
                return true;
            }
            catch (Exception ex) { why = ex.Message; return false; }
        }
    }
}
