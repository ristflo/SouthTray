// Shared by SouthTray.exe (the tray, normal rights) and SouthTray-admin.exe (the helper that runs with administrator rights):
// version and metadata, where the tasks and their files live, and small Windows API helpers that replace sc.exe,
// schtasks.exe and the like. Nothing here needs Windows Forms.
using System;
using System.IO;
using System.Reflection;

[assembly: AssemblyCompany("SouthTray project")]
[assembly: AssemblyProduct("SouthTray")]
[assembly: AssemblyCopyright("Copyright (c) 2026 SouthTray project. Not affiliated with Nord Security.")]
[assembly: AssemblyVersion(SouthTray.AppInfo.FileVersion)]
[assembly: AssemblyFileVersion(SouthTray.AppInfo.FileVersion)]
// Without this attribute .NET 4.8 runs the program with .NET 4.0 compatibility settings (old TLS defaults among them)
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]

namespace SouthTray
{
    // major.minor, shown in the window title and the log. History: 1.0 first version; 1.1 NordVPN's logo hidden;
    // 1.2 portable copy with its own reset task; 1.3 OpenVPN as second client; 1.4 bypass options change while connected;
    // 1.5 own networks that bypass the OpenVPN tunnel; 1.6 fixes: one lock for
    // controlling the NordVPN app, log lines dated by their file, SouthTray-admin.exe for everything that needs
    // administrator rights, no more sc/schtasks/net/whoami, version and icon metadata; 1.7 NordVPN's extras switchable
    // (Threat Protection, Dark Web Monitor, its updater, analytics), NordVPN updates checked and installed by SouthTray,
    // an analysis window for the load of NordVPN's processes; 1.8 fixes: extras left
    // alone until the user unticks one, the reset task set up on its own, task identity read from the task definition,
    // NordVPN's settings changed only at known keys and as one transaction, requests with an id and a result, the
    // OpenVPN management connection checked against its process, signed release catalog; the networks that bypass
    // the OpenVPN tunnel from bypass-networks.txt (added and removed in the window) instead of fixed tick boxes;
    // 1.9 default entries for a new list from bypass-networks-default.txt in the release; NordVPN's updater
    // and analytics kept off by default, the installers set up the extras task with the reset task.
    // 1.10 OpenVPN: only the listed networks through the tunnel, as the second way to route; openvpn processes are
    // recognised again (1.8 and 1.9 left them behind, see OpenVpn.OpenForQuery), and leftover ones can be ended.
    // Notifications show the connection while the window is closed; the window leaves the front with the focus.
    // 1.11 renamed: the program was called NordTray up to 1.10 (see OldNames).
    // 1.12 OpenVPN, everything except the ticked networks: private networks always outside the tunnel, all names by
    //      NordVPN's DNS (an NRPT rule for every name, the network's own domain excepted); changes while connected restart
    //      openvpn instead of SIGHUP.
    // 1.13 new icon: the Southern Cross on a shield (icons\); the tray icon follows a light or dark taskbar.
    // 1.14 the NordVPN app opens its window again when started by hand (its "start minimized" is on only while SouthTray
    //      starts it in the background); NordVPN's own start at sign-in is disabled while SouthTray starts with Windows.
    // 1.15 a switch the NordVPN app takes back from the Nord account (Dark Web Monitor) is noticed right after SouthTray
    //      switched it off: SouthTray leaves it and says to switch it off in the app, instead of restarting the service daily.
    // 1.16.0 first version with three numbers. Fixes from a review: the helper never ends the NordVPN app and reports a reset as
    //      done only when the service
    //      stopped, runs again and traffic passes; tasks of older helpers are renewed before they are used; NordVPN's
    //      settings, routes and OpenVPN sessions are checked more strictly before they are changed or taken over. The NordVPN
    //      app's "start minimized" and its start at sign-in are given back (AppStart); removing one copy leaves the shared
    //      tasks to the others. A notification warns while a VPN that was connected by choice is not there yet;
    //      on request, traffic that belongs into the tunnel is blocked meanwhile.
    // Keep SouthTray.manifest and SouthTray-admin.manifest in step (Build-SouthTrayPortable.ps1 checks it).
    static class AppInfo
    {
        public const string Version = "1.16.0";          // major.minor.patch, see RELEASING.md
        public const string FileVersion = Version + ".0";      // Windows wants four numbers
        // What the helper (SouthTray-admin.exe) can do, as a number in its product version ("helper-level 5"), so that the
        // tray can tell without starting it. 1 extras with analytics, 2 NordVPN's protocol, 3 the tunnel check for
        // NordVPN's OpenVPN adapter, 4 request ids with a result, "--setup-extras", NordVPN's settings at known keys only,
        // switches given back, one service change at a time. 5 records changes per profile and supports service-only work.
        // 6 never ends the NordVPN app, starts the service again whatever goes wrong, leaves out the switches it is told to
        // ("skip="), and writes each result into a file of its own.
        // 7 blocks traffic outside the tunnel ("--block").
        public const int HelperLevel = 7;
        public const string HelperLevelText = "helper-level 7";
        // the lowest level whose reset and extras may be started at all: older ones can end the app while it connects
        public const int SafeLevel = 6;
    }

    // The program's names up to 1.10, when it was called NordTray. An installation from then is taken over: its settings, log and
    // autostart entry at the first start (TakeOver in Paths.cs), its tasks and helper by the next setup.
    // Profile changes without per-file history require review before recovery.
    static class OldNames
    {
        public const string App = "NordTray", ExtrasTask = "NordTray extras", Config = "nordtray.ovpn";
        public static readonly string AdminExe = Path.Combine(ResetPaths.Dir, "NordTray-admin.exe");
        public static readonly string SetupLog = Path.Combine(ResetPaths.Dir, "logs\\setup-nordtray.log");
        public static readonly string StateFile = Path.Combine(ResetPaths.Dir, "nordtray-extras.txt");
        // Part of the encryption of the stored OpenVPN credentials: with another text the saved ones could not be read any more
        public const string CredentialKey = "NordTray OpenVPN";
        // The locks keep their old names on purpose: an old copy and this one then never run, or work on NordVPN, at the same time
        public const string InstanceLock = "Local\\NordTray-single-instance", ShowEvent = "Local\\NordTray-show-window",
                            SettingsLock = "Local\\NordTray-settings", AppLock = "Local\\NordTray-app-control", ServiceLock = "Global\\NordTray-service-changes";
    }
}
