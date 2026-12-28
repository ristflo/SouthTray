using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace SouthTray
{
    // The helper's folder in Program Files. The tasks run what lies there with administrator rights, so only administrators
    // may be able to change it. That is what Windows sets for a new folder there; an existing one is looked at before
    // anything is put into it. Its rights are never changed: other tools keep files there, too.
    static class HelperFolder
    {
        const string Installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";      // NT SERVICE\TrustedInstaller
        const FileSystemRights Changes = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        const int GenericWriteOrAll = 0x50000000;

        static bool Trusted(IdentityReference who)
        {
            string s = who == null ? "" : who.Value;
            return s == "S-1-5-18" || s == "S-1-5-32-544" || s == Installer;                              // SYSTEM, Administrators
        }
        // why others than administrators could change this folder or what is put into it; "" when they cannot
        internal static string Unsafe(FileAttributes attributes, DirectorySecurity security)
        {
            if ((attributes & FileAttributes.ReparsePoint) != 0) return "it is a link to another place";
            IdentityReference owner = security.GetOwner(typeof(SecurityIdentifier));
            if (!Trusted(owner)) return "it belongs to " + (owner == null ? "nobody" : owner.Value);
            foreach (FileSystemAccessRule r in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (r.AccessControlType != AccessControlType.Allow || Trusted(r.IdentityReference)) continue;
                if (r.IdentityReference.Value == "S-1-3-0" && (r.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;      // the creator of a file in it: an administrator
                if ((r.FileSystemRights & Changes) != 0 || ((int)r.FileSystemRights & GenericWriteOrAll) != 0) return r.IdentityReference.Value + " may change it";
            }
            return "";
        }
        // throws when the folder, or one of those SouthTray uses in it, is not safe; what does not exist yet is
        public static void Check()
        {
            foreach (string d in new string[] { ResetPaths.Dir, Path.GetDirectoryName(ResetPaths.ResetLog), ResetPaths.Updates, ResetPaths.SettingsBackup })
            {
                if (!Directory.Exists(d)) continue;
                string why = Unsafe(File.GetAttributes(d), Directory.GetAccessControl(d, AccessControlSections.Access | AccessControlSections.Owner));
                if (why.Length > 0) throw new UnauthorizedAccessException("The folder " + d + " is not safe for SouthTray's helper: " + why + ". Nothing was changed; correct its rights, or remove it if it is not needed.");
            }
        }
        // a folder only administrators and SYSTEM can read (NordVPN's settings files from before a change)
        public static void CreatePrivate(string dir)
        {
#if OFFLINE_TESTS
            Directory.CreateDirectory(dir);
#else
            DirectorySecurity s = new DirectorySecurity();
            s.SetAccessRuleProtection(true, false);
            foreach (string sid in new string[] { "S-1-5-18", "S-1-5-32-544" })
                s.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            if (Directory.Exists(dir)) Directory.SetAccessControl(dir, s); else Directory.CreateDirectory(dir, s);
#endif
        }
    }
}
