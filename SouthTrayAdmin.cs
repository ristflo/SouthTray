// SouthTray-admin.exe - the part of SouthTray that runs with administrator rights, and nothing else: no window, no
// credentials. SouthTray.exe starts it (one UAC prompt) for set-up, and two scheduled tasks run it on demand: one
// restarts NordVPN's service when the VPN is stuck, the other keeps the NordVPN extras the user unticked off.
//
//   --reset-service [<id>]       restart NordVPN's service (task "Reset NordVPN connection")
//   --extras <wishes>            keep NordVPN's extras off or let them run, e.g. "tp=0,dwm=0,upd=1,ana=0,id=0123abcd"
//                                (task "SouthTray extras"; see src/SouthTray.Shared/NordExtras.cs)
//   --extras-off                 all of them off (by hand only; no installer does this since 1.8)
//   --extras-on                  give back everything SouthTray changed (also part of --remove-reset)
//   --setup-reset <sid>          copy this exe to C:\Program Files\WindowsOptimization and register the reset task for that account
//   --setup-reset <sid> --with-extras   both tasks (the tray brings an existing extras task up to date with the reset task)
//   --setup-extras <sid>         the same copy, and the extras task for that account (asked for when an extra is first unticked)
//   --remove-reset               give back what SouthTray changed, remove the tasks and the files again
//   --install-openvpn <sid> <0|1>   install or repair OpenVPN through winget; 0: also put the account into "OpenVPN Administrators"
//   --update-nordvpn             install the newest NordVPN from NordVPN's update feed (checked: hosts, size, hash, signature)
//
// Exit codes: 0 done (or nothing to do, or left for later and said so in the log), 1 failed, 2 not understood,
// 3 partly done, 4 OpenVPN not usable, 5 a reset task of someone else, 6 an extras task of someone else (or a failed
// group membership), 7 done, but something waits (a new sign-in, or NordVPN's settings while the VPN is connected).
// Every request of the tray carries an id; its last log line ends with "(id <id>, <outcome>)".
//
// Built together with SouthTray.exe by Build-SouthTrayPortable.ps1 (Shared.cs + this file).
using System;
using System.Reflection;

[assembly: AssemblyTitle("SouthTray-admin")]
[assembly: AssemblyDescription("SouthTray helper with administrator rights: restarts the NordVPN service, sets up its tasks, installs OpenVPN")]
// read by the tray (ResetSetup.HelperLevel) without starting this exe
[assembly: AssemblyInformationalVersion(SouthTray.AppInfo.FileVersion + " " + SouthTray.AppInfo.HelperLevelText)]

namespace SouthTray
{
    static class AdminProgram
    {
        static int Main(string[] args)
        {
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e) { AdminSetup.Note("unexpected error: " + e.ExceptionObject); };
            if (args.Length == 0) return 2;
            switch (args[0])
            {
                case "--reset-service":
                    if (args.Length == 1) return ServiceReset.Run(null);
                    if (args.Length == 2 && RequestId.Valid(args[1])) return ServiceReset.Run(args[1]);
                    break;
                case "--setup-reset":
                    if (args.Length == 2 || (args.Length == 3 && args[2] == "--with-extras"))
                        return AdminSetup.Install(args[1], true, args.Length == 3);
                    break;
                case "--setup-extras":
                    if (args.Length == 2) return AdminSetup.Install(args[1], false, true);
                    break;
                case "--install-openvpn":
                    if (args.Length == 3 && (args[2] == "0" || args[2] == "1"))
                        return AdminSetup.InstallOpenVpn(args[1], args[2] == "1");
                    break;
                case "--extras": return args.Length == 2 ? AdminExtras.Wishes(args[1]) : 2;
                case "--extras-off": return args.Length == 1 ? AdminExtras.Off() : 2;
                case "--extras-on": return args.Length != 1 ? 2 : AdminExtras.RestoreAll() == AdminExtras.Outcome.Ok ? 0 : 7;
                case "--remove-reset": return args.Length == 1 ? AdminSetup.Remove() : 2;
                case "--update-nordvpn": return args.Length == 1 ? AdminUpdate.Run() : 2;
            }
            return 2;
        }
    }
}
