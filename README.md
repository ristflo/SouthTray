# SouthTray

SouthTray is a small tray tool for Windows that controls NordVPN without keeping NordVPN's window app
running, and that can connect with the OpenVPN community client instead. An independent tool, not made by,
endorsed by or affiliated with Nord Security; NordVPN is their trademark.

## Quick start

**Needs.** Windows 10 or 11 with .NET Framework 4.8 (part of Windows) and the NordVPN app for Windows,
installed and signed in. For the reset task (see below) a Windows account with administrator rights.

**Tested** on Windows 11 x64 with NordVPN 8.16.1.0 and OpenVPN 2.7.9. The exes are built AnyCPU
and run as 64-bit processes; Windows on ARM64 and Windows 10 have not been tested. Not tested with
NordVPN's own Kill Switch, its split tunnelling, or IPv6-only networks.

**Get and check a release.** A release is three files: `SouthTray-<version>.zip`, `Install-SouthTray.ps1`
(signed) and `SouthTray-<version>.sha256.txt` with the full SHA-256 of both and the source commit. The exes,
the installer and `SouthTray.cat` (Windows' signed list of the hashes of every file in the zip) are signed
with SouthTray's own self-signed certificate, thumbprint `1D8A831147458D1D44F0F8A7726526E79EDA1354`
(`SouthTray-codesign.cer`). Check both hashes against the `.sha256.txt` (`Get-FileHash <file>`), unpack the zip into
a new folder next to the installer, and paste this into a PowerShell in that folder. It starts none of the files:

```powershell
$pin = '1D8A831147458D1D44F0F8A7726526E79EDA1354'
$untrusted = ([ComponentModel.Win32Exception]::new(-2146762487)).Message.TrimEnd('. ')
foreach ($f in '.\SouthTray.exe', '.\SouthTray-admin.exe', '.\SouthTray.cat', '..\Install-SouthTray.ps1') {
    $s = Get-AuthenticodeSignature $f; $c = $s.SignerCertificate
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    if ($c) { [void]$chain.Build($c) }
    $rootOnly = $s.Status -in 'UnknownError', 'NotTrusted' -and "$($s.StatusMessage)".TrimEnd('. ') -eq $untrusted -and
        $c.Subject -eq $c.Issuer -and $chain.ChainElements.Count -eq 1 -and "$($chain.ChainStatus.Status)" -eq 'UntrustedRoot'
    $ok = $c -and $c.Thumbprint -eq $pin -and ($s.Status -eq 'Valid' -or $rootOnly)
    [pscustomobject]@{ File = $f; Result = $(if ($ok) { 'ok' } else { 'STOP' }); Status = $s.Status; Message = $s.StatusMessage; Signer = $c.Thumbprint } | Format-List
}
Test-FileCatalog -Path . -CatalogFilePath .\SouthTray.cat -FilesToSkip SouthTray.cat
```

Go on only if every file says `ok` and the last line says `Valid`; at `STOP`, or in doubt, do not run anything and ask
the publisher. (The installer's line matters only if you use it.) `ok` means the same as in the installer's own check:
the signer is the certificate above, and Windows either trusts it on this PC (`Valid`), or finds nothing wrong except
that this self-signed certificate is not a trusted root here (`UnknownError` with exactly that message). Any other
answer is a `STOP`, also another `UnknownError`. There is no need to add the certificate to a trust store, and the
installer does not do it.

**Start - portable.** Unpack the zip into a folder of its own (not Program Files), keep `SouthTray-admin.exe`
next to `SouthTray.exe`, and start `SouthTray.exe`. Click the shield once, press **Set up reset** and allow
the administrator prompt. Tick **Start with Windows** if wanted.

**Start - into Program Files.** In a PowerShell started as administrator, in the folder with the zip and the
installer: `powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1`. It checks the zip (catalog,
both signatures by the pinned certificate, versions) in a new folder before it changes anything, installs
into `C:\Program Files\SouthTray`, and sets up the tasks, autostart and a Start menu entry. It never interrupts a
SouthTray that is working on the VPN: it waits, or stops without a change. Exit code 0: all done; 3: installed, but a
later step is left (it names it; run the installer again); 1: nothing installed.
The installer leaves Defender settings and existing exclusions alone.

**When Windows asks for administrator rights.** Only `SouthTray-admin.exe` ever runs with them, and SouthTray
checks its signature (same certificate and version as SouthTray itself) before it asks:

| When | What the helper does |
| --- | --- |
| **Set up reset** (once) | copies itself to `C:\Program Files\WindowsOptimization` and registers the task **Reset NordVPN connection** for your account |
| The first time an extra is unticked, or a NordVPN protocol is chosen | registers the task **SouthTray extras** |
| **Block traffic while the VPN is interrupted** is ticked for the first time | registers the task **SouthTray block** |
| **Install OpenVPN** / **Repair OpenVPN** | installs OpenVPN through winget; an account without administrator rights goes into "OpenVPN Administrators" |
| **Update NordVPN** (only while NordVPN's updater is unticked) | downloads, checks and installs NordVPN's update |
| `SouthTray.exe --uninstall` | gives back what SouthTray changed in NordVPN, removes the tasks (they stay while another copy may use them, see **Remove**) and lists files for manual cleanup after success |

The tasks have no trigger; SouthTray starts them, and they run without a prompt.

**Where SouthTray keeps its data.**

| Copy | Settings (`settings.txt`, `bypass-networks.txt`), log (`SouthTray.log`), `openvpn\`, analysis reports |
| --- | --- |
| Portable, in a folder the account can write | next to `SouthTray.exe` |
| Portable, in a folder it cannot write | `%LOCALAPPDATA%\SouthTray` |
| Installed by `Install-SouthTray.ps1` (Program Files) | `%LOCALAPPDATA%\SouthTray` of each user |
| Installed by `Install-SouthTrayDev.ps1` (for a build of your own) | `%LOCALAPPDATA%\WindowsOptimization\SouthTray` |
| All copies: the tasks' helper, their logs (`reset-nordvpn.log`, `setup-southtray.log`, `block-southtray.log`), the record of what SouthTray changed in NordVPN (`southtray-extras.txt`, `southtray-profiles-v1.txt`), NordVPN's settings files before SouthTray's last change (`nordvpn-settings-before\`) | `C:\Program Files\WindowsOptimization` |
| All copies of an account: how the NordVPN app started before SouthTray changed that (only while something is changed) | registry, `HKCU\Software\SouthTray` |

**Remove.**

| Copy | How | What stays |
| --- | --- | --- |
| Portable | `SouthTray.exe --uninstall`, then delete the files it lists | OpenVPN, if SouthTray installed it |
| Program Files | `Install-SouthTray.ps1 -Uninstall` (administrator) | settings and log in `%LOCALAPPDATA%\SouthTray`; files in its folder it did not put there |
| `Install-SouthTrayDev.ps1` | `Install-SouthTrayDev.ps1 -Uninstall` (`-RemoveData`: settings, log, reports and OpenVPN files too) | files in its folder that are not SouthTray's |

Each gives back what SouthTray changed in NordVPN - the services it disabled, the data consent, the switches it
switched off and the protocol it set - and removes the tasks and the helper. NordVPN's settings change only while
its VPN is off: if it is connected, the removal says so, keeps the helper and its record, and ends with an
error; run it again after disconnecting. Removing again is always safe. The two install scripts also stop while an
OpenVPN connection of that copy runs (disconnect it first), and use only a helper of version 1.16 or newer: with an
older one, install the current release once, then remove it.

The tasks and the helper are shared by all copies on the PC. If the removal finds another copy (one that runs, one
that starts with Windows, or one that an install script put in place), or if the tasks were set up for another Windows
account, it removes only its own copy and names who may still use them: the tasks, the helper and what the helper
keeps changed in NordVPN then stay, and go with the last copy. To remove them anyway: `SouthTray.exe --uninstall --all`,
or `-Uninstall -All` with the two scripts. A portable copy that is not running and does not start with Windows cannot
be found: it loses the tasks and offers **Set up reset** again.

NordVPN's own start at sign-in and the app's option "start minimized" are given back too, for the account that runs
the removal. If the NordVPN app runs at that moment, the removal may ask you to exit it and to try again.

## What SouthTray does in the background

All of this is visible in the window or its log, and each item says how to change it.

- **It closes the NordVPN app** (**Close the NordVPN app automatically**, on by default): whenever the app runs
  without an open window, SouthTray ends it - but only after the app has reported a settled state (connected or
  disconnected, unchanged for some seconds) and traffic passes. Its window open, it is left alone, and so it is when
  its log cannot be read to the end. If traffic stops after the app was closed, SouthTray resets the connection once
  and does not close the app again for an hour. Untick the option to keep the app running.
- **It hides NordVPN's logo.** Every start of the NordVPN app puts its logo in the middle of the screen for about
  7.5 seconds; NordVPN has no switch against it. SouthTray watches for that window (every 5 ms, for at most 20
  seconds after it started the app) and asks it to hide, so a blink of about 0.1 s remains. Nothing else of the
  app is touched.
- **It changes how the NordVPN app starts, and gives that back.** Since NordVPN 8.18 the app's option "start minimized"
  applies to every start, also when you start it yourself. SouthTray switches it on only for its own starts in the
  background, and back once that app is gone. If you switched the option on yourself, it stays on: the app then only
  goes to the notification area when you start it from the Start menu, and the option above ends it there. **Open
  NordVPN** in SouthTray opens the window all the same: the option is off for that start, and on again once the app
  is gone.
- **It starts Meshnet and the VPN at sign-in instead of NordVPN**, while SouthTray starts with Windows. For that it
  disables NordVPN's own start at sign-in (the task "NordVPN scheduled start", not deleted). Untick **Start with
  Windows**, switch SouthTray off in Task Manager or remove it, and the task is enabled again - if SouthTray disabled
  it, and it is still the same task. If you enable the task yourself, SouthTray leaves it on, until you untick and
  tick **Start with Windows** again.
- **It watches the tunnel**, every 30 seconds while connected. If nothing gets through for about 40 seconds
  although the local network answers, it restarts NordVPN's service through the reset task (or reconnects
  OpenVPN) and connects again once - at most every 10 minutes - and says so in a red notification. If the state could
  not be read for more than a minute, the window and the tray icon say since when, instead of showing the old one.
- **It connects again when the tunnel is gone**, for example because NordVPN's service was restarted or crashed: with
  OpenVPN at the next look, with the NordVPN app after 10 to 15 seconds, once the network is there. It does so
  once, at most every 10 minutes, and not after **Disconnect** or **Reset connection**. While the NordVPN app runs, it
  is left to the app; if the app last reported "Disconnected" (you disconnected there), SouthTray leaves it at that.
- **It keeps unticked NordVPN extras off** - by default NordVPN's updater and its analytics (telemetry); Threat
  Protection and Dark Web Monitor are ticked and left alone. See [NordVPN's extras](#nordvpns-extras-each-one-left-alone-or-kept-off).
- **It looks for NordVPN updates** only while NordVPN's own updater is unticked: once a day, sooner again after
  a failed check (30 minutes, 1 hour, 2 hours ... up to a day). Three failures in a row are shown in the window.
- **It brings back the VPN after a restart** if it was connected by choice (`want_vpn=1` in `settings.txt`, set by
  Connect, cleared by Disconnect), with the same client and location, and Meshnet as it was. When the NordVPN app is
  started for Meshnet, it may resume a connection of its own that was lost before; with OpenVPN chosen, or after
  Disconnect, SouthTray disconnects that again.

**Network use.**

| What | Where to | When |
| --- | --- | --- |
| Traffic check | `www.microsoft.com`, `api.nordvpn.com` or `www.cloudflare.com`, TCP port 443, a connection only (nothing sent) | every 30 s while connected, after actions |
| Where the connection ends | `https://api.nordvpn.com/v1/helpers/ips/insights` | after a change of the connection; `lookup=0` in `settings.txt` switches it off |
| OpenVPN servers and configs | `api.nordvpn.com` (recommendations, countries), `downloads.nordcdn.com` (configs) | when connecting with OpenVPN |
| NordVPN updates | NordVPN's own feed and installers at `*.nordcdn.com` | only while NordVPN's updater is unticked |
| Installing OpenVPN | winget's catalogue | when you press Install / Repair OpenVPN |

Every download is limited in size and must be https on those hosts, redirects included.

**Diagnostics.** `SouthTray.exe --dump <file>` writes what SouthTray sees, for sharing: device names and addresses,
the user's and the PC's name and the profile folder left out, and no location lookup when `lookup=0`
(`--dump <file> --full` includes local details). Failed checks return a nonzero exit code.
**Save for sharing** in Analysis omits machine identity, paths, events and service labels.

## Using SouthTray

The star in the tray shield turns green when the tunnel is up and Windows confirms the sampled IPv4
route through the expected interface. Amber indicates work in progress, an unverified route or traffic
routed outside the tunnel. Grey means disconnected. Red means traffic checks are failing. The blue dot
indicates Meshnet. A route sample cannot establish the path of every application or IPv6 destination.

| Action | Result |
| --- | --- |
| Double-click | Connects to the location used last, or disconnects. |
| Mouse over it | Shows the version of SouthTray and the state of the connection. |
| Click (left or right) | Opens the window: state, protocol, location, Meshnet with its devices, options. |
| Starting it again (a shortcut) | Starts SouthTray, or opens the window if it is already running. |

The badge under the connection state names the client and protocol: green for what is connected, grey for what
the next connection will use, amber while OpenVPN is still connecting or the route goes past the tunnel, red
when nothing gets through. "Connected" means the tunnel is up and Windows' route to the internet goes into it;
the traffic check says only whether the internet answers. With only the ticked networks in the OpenVPN tunnel, both
are checked with NordVPN's DNS server inside the tunnel instead.

**When you have to do something**, the window says so in a box under the status line, with its own button:
amber when only you can do it - **Set up reset** (no reset task yet), a task of that name that SouthTray did not
set up (**Details**: SouthTray leaves it alone), **Reset connection now** when nothing gets through, **End now**
when openvpn processes of earlier attempts still run without SouthTray's control. In grey:
**Renew tasks** when the tasks were set up by an older version. Tasks with a helper from before 1.16 are not started
any more, because those helpers could end the NordVPN app while it connects: until they are renewed, the window asks
for **Set up reset**. In grey also
**Set up (administrator)** when unticked extras wait for SouthTray's extras task, **Apply now** for NordVPN
settings that wait for the VPN to be off, **Update NordVPN**, and a reset to clear NordVPN's leftover
connections. The **Reset connection** button at the bottom is for a VPN that is stuck: with the NordVPN app it
restarts NordVPN's service and leaves the VPN disconnected; with the OpenVPN client it ends openvpn and connects
it again, without touching NordVPN's service or Meshnet; the button is then called **Reconnect OpenVPN**. The reset
counts as done only when the service was seen stopped and running again and traffic passes. It never ends the NordVPN app.

When a switch fails after the VPN was disconnected for it (Meshnet, the protocol, "Apply now", another client),
SouthTray connects the VPN again as it was before, and its message says whether that worked.

The window keeps the same size and layout whatever you change: texts that change have room reserved, and a text
that doesn't fit ends in "..." and shows in full as a tool tip. On a screen too low for it (e.g. 1366 x 768) it
is as high as the screen allows and scrolls. It closes when you go to another program, with Esc, and by itself
after 10 seconds without use (no click or key, mouse not over it; not while a list is open or a new entry is being
typed) - also while SouthTray is working. With a question open (a message, the credentials) it can't close: then
window and question go behind the other program, and a click on the shield brings them back.

**Notifications** at the bottom right show the connection while the window is closed. They never take the focus.

| Colour | When | Closes |
| --- | --- | --- |
| Yellow | SouthTray is connecting, and no VPN was wanted before. A click opens the window. | When that is done, or when the window opens. |
| Orange, with a warning sign | You count on a VPN, but it is not there: it was connected by your choice and is not back yet after a start of the PC or of SouthTray, SouthTray sets it up again or switches it, or it stayed off, for example after a reset. Until it is connected, traffic may go out without the VPN, unless it is blocked (see [below](#blocking-traffic-while-the-vpn-is-interrupted)): then the notification says so and has the button **Allow traffic now**. A click elsewhere opens the window. | When the VPN is connected. Once you have seen that it stays off (a click, or the window open), it does not come back until the VPN was connected again. |
| Green | Connected. A click opens the window. | After 2 seconds. |
| Red | The connection broke or was interrupted, or could not be made. Not after a disconnect you asked for. | Only when you click it. |

A red one stays when the connection comes back; it then gets a line with the time. While the window is open no
notification is shown: a red one waits until the window closes. After **Disconnect** nothing warns: then you do not
expect a VPN (`want_vpn=0`).

How it works, and what follows from that:

- **It drives the NordVPN app, it does not replace it.** Connect and disconnect go through NordVPN's own command
  line, which only works while the app runs. So every action starts the app hidden, waits
  until the app itself reports that it is done, checks that traffic passes, and then ends the app again (if
  "Close the NordVPN app automatically" is on). An action takes 30 to 40 seconds.
- **Never end the NordVPN app yourself while it is connecting.** While it connects, NordVPN blocks all other
  traffic, and the timeout that ends a failed attempt lives in the app. Ended in that moment, the PC stays
  offline, and a newly started app cannot repair it because it needs the network to sign in. SouthTray checks for
  this; Task Manager does not. "Quit" in the app's tray menu switches Meshnet off on purpose; ended, the VPN and
  Meshnet stay as they are.
- **Locations: the fastest server, or a country.** NordVPN then picks the server. Cities and single servers are
  deliberately not offered: servers that look idle in NordVPN's list can be dead, and NordVPN then retries
  without end while it blocks all traffic.
- **Meshnet** is switched by changing the app's own setting while the app is closed and letting the app apply it
  (about 20 s). With the VPN connected, SouthTray disconnects first and connects again afterwards. The device list
  comes from the app's log; names and the online state are looked up live.
- **Only one thing at a time works on the app**: an action (from the window or `--do`) and the closing check
  share one lock, and the check looks at the app once more right before it ends it.
- **The app's log is read with the right date** (it holds only the time; the day comes from the file name).

**Command line** (`SouthTray.exe --do <command>`, one action, then it ends; exit code 0 done, 1 failed, 2 not
understood; it waits for an action of the tray to finish):

| Command | Client | Remembered |
| --- | --- | --- |
| `connect`, `connect:quick`, `connect:group:<country>` | NordVPN app | location; `want_vpn=1` |
| `disconnect` | NordVPN app | `want_vpn=0` |
| `ovpn-connect[:quick \| :group:<country>]`, `ovpn-disconnect` | OpenVPN | as above |
| `mesh:on`, `mesh:off` | NordVPN app | - |
| `reset` | NordVPN's service (the reset task) | - |
| `ovpn-bypass:<names>` (entry names from `bypass-networks.txt`, separated by commas, e.g. `"ovpn-bypass:Local networks,Office"`; or `none`) | OpenVPN, while the tray does not run: everything through the tunnel except these | the choice, and which entries are ticked for it |
| `ovpn-only:<names>` (the same names; or `none`) | OpenVPN, while the tray does not run: only these through the tunnel | the choice, and which entries are ticked for it |
| `ovpn-config[:...]` | writes `openvpn\preview.ovpn` for the first recommended server without replacing the live configuration | - |

Use `none` to clear all selections. A literal entry named `none` is written as `%6Eone`.
Encode commas in names as `%2C` and percent signs as `%25`. A missing list, empty country or extra
argument returns exit code 2. Exit the tray before changing a running OpenVPN session from the command line: while it
runs, `connect`, `ovpn-connect` and `ovpn-disconnect` are refused then (exit code 1), and the two route commands always.

## Blocking traffic while the VPN is interrupted

**Block traffic while the VPN is interrupted** (off by default) holds back what belongs into the tunnel whenever the
tunnel is not there: after a break, while SouthTray connects again or switches the server, and after a restart of the PC
from the moment SouthTray runs. It works with the NordVPN app and with OpenVPN. The first time it asks for administrator
rights once, for the task **SouthTray block**.

It cannot really pause traffic. In a short gap most programs wait and try again; after a longer one they report an error,
and connections that were open usually have to be made again.

| | |
| --- | --- |
| When | From the moment you connect until you press **Disconnect**. The filters are also set while the VPN is connected - they let its traffic use the tunnel only - so nothing gets out in the moment the tunnel goes. |
| What is blocked | Everything the tunnel would carry. With OpenVPN and "Everything, except", the ticked networks stay reachable; with "Only these", only the ticked networks are blocked. Public IPv6 is blocked too, except with "Only these", also while the VPN is connected: neither tunnel carries it. |
| What always passes | This PC's own networks, private networks, Meshnet; NordVPN's and OpenVPN's programs and SouthTray; name lookups and DHCP of Windows; TCP and UDP of Windows' kernel; the programs of common security and management tools (CrowdStrike, Tenable, Microsoft Defender, Configuration Manager, ServiceNow and others), so that they are never cut off. |
| How it ends | The VPN connects again; or you press **Allow traffic now** (in the notification or the window: until the VPN is connected again), **Disconnect** or **Reset connection** with the NordVPN app; or SouthTray exits. It is released within about a second; a helper that is busy then is ended, and the filters go with it. If SouthTray crashes or hangs, the block ends after two minutes. A restart of the PC always clears it. |

SouthTray connects again by itself, at most once every 10 minutes (with the NordVPN app: unless that app runs or you
disconnected in it). If the VPN cannot be set up again, the PC stays offline until you end the block: that is what it is for. A network
that wants a sign-in on a web page first (hotels, trains) needs **Allow traffic now**, too.

**WSL and virtual machines are not covered.** WSL 2 and Hyper-V machines behind Windows' address translation go out
directly while the VPN is interrupted: their packets do not pass the filters of the host. Other VPN clients have the same
gap. Stop WSL (`wsl --shutdown`) if that matters. Programs that answer connections from outside are not blocked either.

What else it does not cover: the time after a restart until you have signed in to Windows and SouthTray runs; names that Windows
looks up while the VPN is being set up again, which the DNS server of the network can see; and everything while SouthTray
is not running.

The filters are SouthTray's own in the Windows Filtering Platform, not rules of Windows Firewall. They are not stored:
Windows removes them when the helper ends. `block-southtray.log` says when they were set and released. To end the block
by hand, end the task **SouthTray block** in Task Scheduler. Security software may report that a program sets network filters.

## NordVPN's extras: each one left alone or kept off

The window has a tick box for each extra NordVPN adds besides the VPN and Meshnet, under **NordVPN extras
(unticked: kept off)**. **By default NordVPN's updater and Analytics are unticked (kept off); Threat
Protection and Dark Web Monitor are ticked (left as NordVPN has them)** (`allow_threat_protection=`,
`allow_dark_web_monitor=`, `allow_nordvpn_updater=`, `allow_analytics=` in `settings.txt`; `0` = kept off; a
saved value always wins over the default). Keeping an extra off needs the task **SouthTray extras**: the installers
set it up together with the reset task (one administrator prompt), and so does **Set up reset** in the window while
an extra is unticked; otherwise the first untick asks for it. Declined, the choice stays saved and the window offers
it again.

| Tick box | What it is on Windows | Unticked: SouthTray ... | Ticked again: SouthTray ... |
| --- | --- | --- | --- |
| Threat Protection (with CyberSec): web protection with all its categories, file and download protection, the scanners, email protection, ad and tracker blocking | the service `nordsec-threatprotection-service` and its child process; switches in NordVPN's settings | disables and stops the service (ends its processes if it does not stop within 20 s); sets the switches to off | gives the service its start type back and switches on again the switches it switched off |
| Dark Web Monitor (and "Pro") | a switch in NordVPN's settings; no process of its own. It follows your Nord account: the NordVPN app sets the switch from the account at each start | sets the switch to off; if the NordVPN app switches it on again from the account right afterwards, SouthTray leaves it and the window says to switch it off in the NordVPN app (its settings open Nord's account page) | switches it on again, if SouthTray switched it off |
| NordVPN's updater | the service `NordUpdaterService` | disables and stops it; NordVPN then gets no updates while SouthTray is closed (while it runs, SouthTray looks for them, see below) | gives the service back (automatic start, started) |
| Analytics (telemetry beyond the essential) | the data consent the app and the service read at their start: `HKLM\SOFTWARE\NordSec\InstalledProducts\NordVPN\DataConsentV2`, value `Consent` (Undefined 0, EssentialOnly 1, All 2, Analytics 3, Advertising 4) | sets it to EssentialOnly - what the most restrictive choice in the app stores; applies at NordVPN's next start | gives back the value from before, unless it was changed meanwhile |

### Restoring a previous setting

- The helper records service start modes and the presence and value of consent in
  `C:\Program Files\WindowsOptimization\southtray-extras.txt`. It leaves NordVPN's timestamp alone.
  `southtray-profiles-v1.txt` records each changed JSON field separately for each profile and backup.
  The helper keeps conflicting values and reports incomplete recovery. Preserve both records and the
  `nordvpn-settings-before` folder until recovery succeeds.
- **When upgrading from an older helper**, preserve any existing recovery records first. Earlier
  records may lack profile identity. The new helper refuses to guess. For a legacy conflict, compare
  each profile and backup with a known original, restore the intended choices in NordVPN, and keep the
  records for review before retiring any obsolete entry. A failed removal leaves the helper available
  for a retry.
- **NordVPN's settings, at known keys only, as one transaction.** The switches live in
  `C:\ProgramData\NordVPN\settings\<8 hex digits>.json` (and its `.bak`), which `nordvpn-service` writes and keeps
  in memory. The helper reads each file as JSON and changes only true/false members of the object `SettingsDto`
  with these names: `ThreatProtection...Enabled`, `FileProtectionEnabled`, `FilesDeepScanEnabled`,
  `WebProtection...Enabled`, `EmailProtection...CategoryEnabled`, `CyberSec` (Threat Protection) and
  `...DarkWebMonitor...Enabled` (Dark Web Monitor), plus the protocol (below). A file of another layout, from
  another NordVPN major version, or one that cannot be read: nothing is changed, and the window says "cannot be
  read". Every file is checked and its new text checked again before any is replaced; the files from before are
  saved to `nordvpn-settings-before\`; if one replacement fails, the others get their old bytes back; if the
  service does not run with the new settings, the files from before are put back. If that fails for a file, the
  result names it, and the files from before stay in `nordvpn-settings-before-<time>\`. Afterwards the values are read
  again: what NordVPN did not take is reported as "partly done".
- **Only while NordVPN's VPN is off.** The change needs a restart of `nordvpn-service`, which disconnects the VPN
  and switches Meshnet off. While connected, the window offers **Apply now** (disconnect, change, connect
  again); otherwise SouthTray waits and brings Meshnet back afterwards.
- **One service change at a time.** The reset, the extras and an update hold one lock in the helper; a request
  that finds it taken waits up to 4 minutes, then reports that it did nothing.
- **Each request has an id.** SouthTray starts the task with its wishes, e.g. `tp=0,dwm=1,upd=1,ana=1,id=0123abcd`
  (service-only maintenance adds `settings=0` before the id), and reads the result for that id. The outcomes are ok, deferred,
  partly done, or failed. The result also lies in `logs\result-<id>.txt` for a while, so a trimmed log loses none.
  SouthTray acts at once after a change in the window, and otherwise checks a minute after
  its start, every 10 minutes and after each action. It changes NordVPN's settings by itself at most once a day:
  if NordVPN keeps switching something back on, the window says so instead of restarting the service over and
  over. After it switched something off, SouthTray looks again while the NordVPN app runs (it starts the app to
  bring Meshnet back): a switch that was seen off in all profiles and that the app set on again within 3 days, probably
  from the Nord account, is left alone from then on
  (`extras_from_account=` in `settings.txt`) and shown in the window, until it is off or its extra is ticked.
- **The tasks are recognised by their definition**, not their name: SouthTray starts a task only if it runs
  exactly SouthTray's helper in `C:\Program Files\WindowsOptimization` with its switch. A task of that name that
  runs anything else is left alone and shown as a conflict; one that cannot be read counts as "not readable", not
  as missing.
- **Helper level 6** (version 1.16) is the oldest that SouthTray starts. Renew an older one through setup before a
  reset, or before changing extras or protocol. Tasks must also match the current user, interactive logon and elevated
  run level, be enabled, start on demand and have no trigger. The helper sets nothing up in a folder that others than
  administrators can change.

**NordVPN updates** (only while the updater is unticked): SouthTray reads NordVPN's own update feed (named in
`HKLM\SOFTWARE\NordSec\InstalledProducts\NordVPN`). A newer version is announced once and offered as **Update
NordVPN to x.y**. `SouthTray-admin.exe --update-nordvpn` downloads the installer into a new folder in
`C:\Program Files\WindowsOptimization\updates` and runs it only if every address (redirects included) is https
at `*.nordcdn.com`, it is at most 600 MB, its SHA-256 is the one in the feed, Windows confirms a valid signature
whose subject is NordVPN's (`CN` and `O` "nordvpn s.a.", `C` "PA", and the same subject as the signer of the
installed NordVPN.exe - a renewed certificate keeps it; its thumbprint is not pinned), and the feed's arguments
are exactly `/silent`. The installer is followed until it ends (at most 30 minutes). If it still runs then, SouthTray
says that the outcome is open and starts no other update or change of NordVPN's settings until it has ended; a reset by
hand stays possible. Afterwards the installed
version must be the new one. NordVPN's VPN is disconnected for the update and connected again; the unticked
extras are switched off again. Log: `setup-southtray.log`.

## Protocol

**Protocol** under "Connect with" chooses how the VPN connects.

- **NordVPN app**: **Automatic (NordVPN's choice)** (the default: SouthTray leaves NordVPN's setting alone),
  **NordLynx**, **OpenVPN UDP** or **OpenVPN TCP**. NordVPN's command line has no switch for it, so SouthTray's
  helper writes it into NordVPN's settings - `SettingsDto.ConnectionProtocol` (`nordlynx_Udp`,
  `openvpn_Udp_XorUdp`, `openvpn_Tcp_XorTcp`, `auto`), `SettingsDto.VpnProtocol` and
  `SettingsDto.ConnectionQuery.Protocol` (`nordLynxUdp`, `udp`, `tcp`) - with the same restart and transaction as
  the extras. While connected, SouthTray disconnects, changes the settings and connects again. Back to Automatic
  puts back the protocol NordVPN had before SouthTray's first change.
- **OpenVPN**: **UDP** (faster) or **TCP** (gets through stricter firewalls).

**Switching while connected:** a change of client, protocol or location switches the connection by itself, 1.5
seconds after the last change. Without a connection, the choice is kept for the next one. **Reconnect** connects
anew to the same choice.

## OpenVPN instead of the NordVPN app

**Connect with: OpenVPN** connects with the OpenVPN community client and NordVPN's *service credentials* (Nord
Account > NordVPN > Set up NordVPN manually > Service credentials; not the e-mail address and password). SouthTray
asks for them in its own window ("SouthTray - NordVPN service credentials"), stores them in `settings.txt`
encrypted for the Windows account (DPAPI), and gives them only to the openvpn it started. **Forget saved
credentials** in that window deletes them.

**Through the tunnel (only with OpenVPN)** chooses which traffic the tunnel carries:

| Choice | Through the tunnel | Directly | Names (DNS) |
| --- | --- | --- | --- |
| **Everything, except the networks ticked here** (default) | all other traffic | the ticked networks, and always the private networks `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | NordVPN's DNS, through the tunnel; names under the current network's own DNS domain by its DNS servers |
| **Only the networks ticked here** | the ticked networks | all other traffic, with the PC's own address | the current network's DNS servers, outside the tunnel |

**Everything, except** keeps two things out of the tunnel that would only break in it, and keeps the current
network from seeing the names you look up:

- **Private networks always go out directly**, ticked or not: NordVPN's servers cannot reach them, so a campus
  network, a file server or the LAN would stop answering inside the tunnel. The tunnel's own subnet stays in it, and
  Meshnet (`100.64.0.0/10`) stays on NordLynx.
- **All names go to NordVPN's DNS** through an NRPT rule for every name (`.`), which OpenVPN's Interactive Service
  sets: Windows then asks no other adapter's DNS servers. Without it, Windows also asks the DNS servers of the
  network you are on - private addresses outside the tunnel - and that network sees every name. The service adds an
  exception for each connected adapter's own DNS domain (at a campus, its domain), answered by that adapter's DNS
  servers, so that internal names keep resolving. For this the config sets the adapter's address through the
  service (`ip-win32 netsh`); in the TAP driver's DHCP mode, openvpn sets no NRPT rules at all.
- Connections that were open before the tunnel came up keep their way out until they end.

Both use the same list of networks, but **each choice keeps its own ticks**: a network that stays out of the tunnel
(the campus, the LAN) is rarely one to send into it. At first nothing is ticked for "Only". The choice is
`ovpn_only_listed=1` in `settings.txt`.

Know before using **Only the networks ticked here**:

- The entries are IPv4. A site that also has an IPv6 address may be reached directly over IPv6.
- A network is addresses, not a website: a site behind a content network can answer from other addresses.
- NordVPN cannot reach private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`): ticked
  here, they do not answer while connected. The window says so.
- NordVPN's DNS servers (103.86.96.100, 103.86.99.100) always go through the tunnel: SouthTray checks the tunnel with
  them. With "Everything, except", a ticked network that contains one of them is refused. The current network's DNS servers and the VPN server itself never do, even inside a ticked network.

SouthTray has no networks built in: the list is the file `bypass-networks.txt` next to `settings.txt`, and the window
makes one tick box of each entry.

```text
on     | Campus         | 10.0.0.0/8                      | campus.example.org
off/on | Office         | 198.51.100.0/24, 203.0.113.7
on     | Local networks | 192.168.0.0/16
```

| Column | Meaning |
| --- | --- |
| `on` / `off` | the tick for "Everything, except": `on` = these networks bypass the tunnel. A second one after a slash is the tick for "Only": `off/on` = not ticked for the first, ticked for the second. Without it: not ticked for "Only". |
| name | shown in the window; unique (case does not matter), at most 40 characters, no `\|` |
| networks | IPv4 addresses or networks, `a.b.c.d` or `a.b.c.d/n`, separated by commas. Host bits are cleared, duplicates dropped; `/0` and `/1` are refused. |
| DNS domains (optional) | kept in the file, but without effect since 1.12: OpenVPN on Windows applies only one DNS server, so entries cannot add rules of their own. Names under the current network's own DNS domain go to its DNS servers anyway (see above). |

- **Add**: a name and the networks (domain names among them are kept as the DNS domains), then Add or Enter. The entry
  joins the list, ticked for the current choice; the name of an existing entry changes that entry. Without a name, the first network is
  the name.
- **Remove ...** lists the entries; the ticked ones are removed. **Edit the file** there opens it in Notepad: the
  window reads hand edits the next time it opens. A line it does not understand is reported and kept in the file
  as a comment (`# not understood: ...`).
- While OpenVPN is connected, every change applies at once (openvpn restarts on the same server, see below).
- With **Connect with: NordVPN app** the tick boxes are unticked and grey (the app sends everything through the
  tunnel); the choice stays saved and comes back with OpenVPN.
- **Default entries:** a new list starts with the entries of `bypass-networks-default.txt`, which comes with the
  release next to `SouthTray.exe` (in its signed catalog); it may have none.
  SouthTray reads it only when it creates an account's `bypass-networks.txt`: an entry removed or unticked later
  does not come back, and a list that exists already does not get new default entries.

How it works:

- **Ready to use** means: the program in version 2.6 or newer, its Interactive Service, a TAP-Windows6 adapter,
  and an account that is in Administrators or in "OpenVPN Administrators" in the current sign-in (a membership
  added just now counts after signing out and in). The window says what is missing and offers **Install OpenVPN**
  or **Repair OpenVPN** through winget (one administrator prompt; winget checks the installer's hash; it installs
  the version its catalogue offers). It installs only `ADDLOCAL=OpenVPN,OpenVPN.Service,Drivers,Drivers.TAPWindows6,OpenSSL`:
  not OpenVPN's DCO driver, because NordVPN uses the same driver (`ovpn-dco`) and must keep its version, and not
  OpenVPN GUI. openvpn runs with `--disable-dco` on the TAP-Windows6 adapter.
- **Connecting:** NordVPN's API recommends three OpenVPN servers for the location. From NordVPN's config file for
  the first, SouthTray takes only the server addresses (IPv4 with a port 1-65535), the CA certificate and the
  tls-auth key, each checked and written anew; every other line of its config (`openvpn\southtray-<owner>.ovpn`) is fixed
  in SouthTray, and the file is written whole or not at all. OpenVPN's Interactive Service starts openvpn.exe for
  the user (SouthTray checks that the service pipe belongs to that service) and sets routes and DNS.
- **The management connection** (127.0.0.1, a random port and password) is used only after Windows' TCP table
  shows that its other end belongs to the very openvpn SouthTray started; otherwise nothing - not the management
  password, not the credentials - is sent. SouthTray recognises its openvpn later by process id, program path and
  start time (`openvpn\session.dat`), never by the process id alone; if it cannot be ended, the session record stays.
- **OpenVPN ownership.** Each data folder has a unique `openvpn\owner.id`. The process uses a
  configuration with that identifier in its name. Cleanup checks the executable, sign-in, command
  line, process start and owner. An ambiguous process or a second copy can block a new connection. `session.dat` also
  names the folder and the sign-in it was made in: copied to another folder, it is not taken for that copy's session.
  Disconnect it from the copy that started it. Preserve the original folder for recovery.
- **Exit** waits for the current action to finish. If OpenVPN is still running, you can disconnect
  or leave the session for this copy to pick up on its next start. A legacy session without recorded
  routing information stays unverified until reconnected.
- **Where leftovers came from (1.8 and 1.9):** OpenVPN's service starts openvpn with access rights that refuse one of
  the questions Windows programs usually ask about a process (PROCESS_QUERY_LIMITED_INFORMATION). SouthTray 1.8 began to
  check the program path that way, got no answer and took its own openvpn for ended: it gave up after a second, tried
  the next of three servers, and left all three running. They connected, and later, when the connection broke, waited
  for a SouthTray that no longer knew them. PowerShell's `Stop-Process` cannot end such a process and reports no error,
  for the same reason; `taskkill /f /pid <id>` works.
- **Only the ticked networks:** the config refuses the default route and the DNS servers that NordVPN's server sends
  (`pull-filter ignore`) and sets a route into the tunnel for each ticked network.
- **Changing the options while connected** applies them right away: SouthTray rewrites the bypass block of the
  config from the server, certificate and key it checked before, ends openvpn and starts it again on the same server. About 10 s; traffic goes out directly meanwhile, unless it is blocked.
  Not a restart in place (`signal SIGHUP`): with the address set through the service, openvpn 2.7.10 then skips
  deleting its routes into the tunnel, and the old ones stay; and 2.7.9 hung in about half of those restarts. When
  openvpn ends, the service removes its routes and DNS rules.
- **Management commands go out one at a time**: openvpn 2.7.9 misread two commands arriving in one packet.
  openvpn logs at `verb 2`; `verb 3` would put the username into `openvpn.log`, so only a test build can log more.
- **Safety:** OpenVPN itself blocks nothing (SouthTray does [if you want it](#blocking-traffic-while-the-vpn-is-interrupted)), and the config has no `persist-tun`, so routes disappear while openvpn
  reconnects: a dead server cannot leave the PC offline.
- **Alongside the NordVPN app:** NordVPN's support article says its app keeps the TAP adapter from starting for
  other programs, so OpenVPN would be an alternative to the app, not an addition. On the
  maintainer's PC it works alongside NordVPN 8.16.1.0 with OpenVPN 2.7.9's own TAP-Windows6 adapter and `--disable-dco`
  (tested with versions before 1.8: real connections, and every bypass option changed while connected; not yet with 1.10 or later). If a connection stays without traffic, that is the first suspect.

## Analysis: what NordVPN costs

**Analysis** (next to the extras in the window) measures NordVPN's and OpenVPN's processes and services (by
their names: NordVPN's app and service, Threat Protection, the updater, openvpn), SouthTray itself for comparison,
and the processes these start ("started by ..."). Per process: processor (as % of the whole PC: all logical
processors), memory, handles, I/O operations per hour, and data read, written and otherwise transferred per hour.
Below the table: how NordVPN's data and log folders and SouthTray's own files grow (per hour over the time between
the first and the last scan of each folder; "partial" when a folder could not be read).

- **A sample every 10 s**, in the background. **10 minutes by default**; a timed measurement saves its report
  (`nordvpn-load-<date>.txt` next to `settings.txt`). **Save for sharing** leaves out the PC's and the user's name
  and the profile folder.
- **What may skew the result** is in the report: the whole PC busy (50 % of all processors or more, NordVPN's own
  processes included), running on battery, Windows started less than 10 minutes ago, SouthTray actions, the VPN or
  Meshnet changing, NordVPN's service restarting, and measurements shorter than 5 minutes.

The numbers come from one system snapshot (`NtQuerySystemInformation`, what Task Manager uses) and Windows'
`GetSystemTimes`; I/O counts everything a process reads and writes - files, pipes, network, devices.

## Observations on the maintainer's PC

Measured on one PC (Windows 11 x64), with the NordVPN version named. They describe what
was seen, not causes, and depend on the workload.

| Date, NordVPN | Measurement | Seen |
| --- | --- | --- |
| 2026-11-28, 8.16.1.0 | NordVPN app idle in the tray, 3 hours, Task Manager | app 550-665 MB working set; 6.6 % of one core on average, 17 % of one core in its first minute; about 1,900 log lines and 16.5 MB of log a day. SouthTray: 45-50 MB, 0.7 % of one core |
| 2026-11-28, 8.16.1.0 | the same, with the Threat Protection service disabled | the app tried to start that service every 5 seconds: about 10,900 log lines an hour |
| before 2026-12-01, 8.16.1.0 | pipe connections of `nordvpn-service` (`\\.\pipe\nord-security\v1\...`) | 13 right after a restart of the service, about 11 more after each forced end of the app |
| 2026-12-01/02, 8.16.1.0 | SouthTray's analysis window, 4 to 24 minutes each | app open: NordVPN about one processor core and 1.2 GB; its service reads about 600 MB an hour. App closed: 320-430 MB, no measurable processor time. `nordvpn-service`: 1.1-1.35 million I/O operations an hour (about 10 MB) in every configuration, also right after a restart of the service |

The pipe count and the I/O of the service were both high right after a restart, so the I/O cannot be put down to
leftover pipes; the window mentions leftover connections only from 80 on, and offers a reset then.

## Building

```text
SouthTray.cs                   tray and CLI entry point
SouthTrayAdmin.cs              helper entry point
Shared.cs                      version, assembly metadata and compatibility names
Analysis.cs                    Analysis window and reporting
src\SouthTray\                 connection coordinator, configuration, networking, OpenVPN, UI and analysis
src\SouthTray.Shared\          task definitions, recovery, service APIs, signature and download checks
src\SouthTray.Admin\           setup, service reset, extras and update operations
tests\Run-Tests.ps1            isolated regression suite
tools\BuildInputs.ps1          developer build inputs, fingerprints and staging
SouthTray.rsp, SouthTray-admin.rsp  compiler options of the two exes
SouthTray.manifest, SouthTray-admin.manifest  their manifests;  SouthTray.ico  their icon
icons\                         the icon as SVG: app-icon.svg (from 64 px), app-icon-small.svg (16 to 48 px), tray.svg
tools\Build-SouthTrayIcon.ps1           draws SouthTray.ico from the SVG files (the tray icon is drawn by Tray.cs)
Build-SouthTrayPortable.ps1    builds and signs: a developer build, or a release (-Release); see RELEASING.md
New-SouthTraySigningCert.ps1   creates the self-signed code signing certificate (once; key in your certificate store)
SouthTray-codesign.cer         its public part (pinned in Install-SouthTray.ps1)
Install-SouthTray.ps1          installs a release into C:\Program Files\SouthTray (administrator)
Install-SouthTrayDev.ps1       installs a build into %LOCALAPPDATA%\WindowsOptimization\SouthTray
Start-SouthTrayDev.ps1         runs the developer copy from run\ (-Build builds first)
Reset-NordVpnService.ps1       the service reset as a script, by hand only (the task runs the helper)
bypass-networks-default.txt    the entries a new list of networks starts with
LICENSE                        the MIT License
RELEASING.md                   how a release is built, checked and published; what to do about a false positive
dist\, run\, logs\             build output, the developer copy with its settings, old installer logs (not in git)
```

Compiler: `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` (C# 5, part of Windows, .NET Framework 4,
declared as 4.8; warnings are errors). Nothing else is needed. The analysis window reads native structures whose
layout differs between 32- and 64-bit; it is tested as a 64-bit process only. The scripts run in Windows
PowerShell 5.1. They are ASCII with LF line ends.

The scheduled tasks and the helper use the folder name `WindowsOptimization` (in Task Scheduler and in Program
Files). It is older than SouthTray and stays, so that existing installations keep working.

A build of your own needs your own certificate: run `New-SouthTraySigningCert.ps1`, and put its thumbprint into
`Install-SouthTray.ps1` (`$Publisher`). Without it, the developer build still works, unsigned.

```powershell
.\tests\Run-Tests.ps1                    # offline tests, including installer rollback
.\Build-SouthTrayPortable.ps1 -NoSign    # unsigned development build for local tests
.\Build-SouthTrayPortable.ps1 -Release   # a release (committed sources, signed with time stamp, catalog, hashes)
.\Start-SouthTrayDev.ps1 -Build          # build and run the developer copy from run\
```

The developer scripts rebuild if the input or output hashes differ, including the routing defaults.
`-Release` refuses sources with a block marked as private or with networks in `bypass-networks-default.txt`.
A release goes into `dist\v<version>\`. Use a fresh version for each release. The release installer
requires a signed catalog and rejects an unsigned developer archive.

## Antivirus

SouthTray uses Windows APIs for process and scheduled task control. Test switches are compiled only
with `-TestHooks`. If antivirus flags a release, follow the [verification steps](RELEASING.md#a-false-positive).
The installer leaves protection settings unchanged during installation, validation and removal.
The legacy `-NoDefender` parameter remains accepted for compatibility.

## License

[MIT](LICENSE). SouthTray contains no code of NordVPN or OpenVPN; both are installed separately, under their own
terms.
