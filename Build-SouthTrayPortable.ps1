<#
.SYNOPSIS
    Builds SouthTray: SouthTray.exe and SouthTray-admin.exe, signed, with a signed catalog - for this PC (developer build)
    or as a release (-Release).

.DESCRIPTION
    This is the one place where SouthTray is compiled. Install-SouthTrayDev.ps1 and Start-SouthTrayDev.ps1 copy the files
    built here, and a release carries the same files to other PCs, so every copy of a release is the same file with
    the same hash.

    Compiler: the C# 5 compiler that is part of Windows (.NET Framework 4, 64-bit csc.exe), with the options in
    SouthTray.rsp and SouthTray-admin.rsp; warnings count as errors.

    Signing: with the certificate whose public part is SouthTray-codesign.cer next to this script - found in your store
    (Cert:\CurrentUser\My) by that exact thumbprint, not by its name. New-SouthTraySigningCert.ps1 creates it. Both exes
    and SouthTray.cat, the catalog of the release files (Windows' own signed list of their hashes), are signed (SHA-256,
    with a time stamp from timestamp.digicert.com, which gets only the hash). The public certificate in the output is
    exported from the certificate that signed.

    Two modes:
      developer build (default)   dist\SouthTray-<version>\ and dist\SouthTray-<version>-dev.zip. Without the
                                  certificate or the time stamp server it still builds (unsigned, or without time
    stamp) and says so. An unsigned archive is for manual development testing only.
      -Release                    every check must pass, otherwise nothing is published:
                                    - the sources are committed (no change to a tracked file), the commit is recorded
                                    - they are the published ones: nothing marked as private, no default networks
                                    - signed by exactly that certificate, with a time stamp, signatures intact
                                    - the file versions of both exes and the manifests say <version>
                                    - the catalog is valid for the release files
    - a release folder is immutable, even with -Force. Raise AppInfo.Version before rebuilding.
    Output under dist\v<version> includes the portable folder, ZIP, signed installer and hashes.
    -TestHooks builds a test copy instead, with the switches only needed for testing (--render, --idle-test,
    --do cancel-test | start-app | ovpn-authtest), into dist\SouthTray-<version>-test\ - not signed, no zip.

    Nothing on this PC is changed by this script.

.EXAMPLE
    .\Build-SouthTrayPortable.ps1
    .\Build-SouthTrayPortable.ps1 -Release
    .\Build-SouthTrayPortable.ps1 -TestHooks
#>
[CmdletBinding()]
param([string]$OutputFolder, [switch]$Release, [switch]$TestHooks, [switch]$NoSign, [switch]$Force)
$ErrorActionPreference = 'Stop'
if ($Release -and ($TestHooks -or $NoSign)) { throw '-Release cannot be combined with -TestHooks or -NoSign.' }
if (-not $OutputFolder) { $OutputFolder = Join-Path $PSScriptRoot 'dist' }
$OutputFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFolder)
. (Join-Path $PSScriptRoot 'tools\BuildInputs.ps1')
. (Get-SouthTraySignatureCheck $PSScriptRoot)
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { throw ('The C# compiler of Windows was not found: ' + $csc) }

# the manifests carry the version too: they must say the same as Shared.cs
$version = [regex]::Match((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Shared.cs') -Raw), 'const string Version = "(\d+\.\d+\.\d+)"').Groups[1].Value
if (-not $version) { throw 'AppInfo.Version not found in Shared.cs' }
foreach ($m in 'SouthTray.manifest', 'SouthTray-admin.manifest') {
    if ((Get-Content -LiteralPath (Join-Path $PSScriptRoot $m) -Raw) -notmatch ('assemblyIdentity version="' + [regex]::Escape($version) + '\.0"')) {
        throw ($m + ': the version in assemblyIdentity is not ' + $version + '.0 (AppInfo.Version in Shared.cs)')
    }
}

# the intended signer: the certificate of SouthTray-codesign.cer (also pinned in Install-SouthTray.ps1)
$cerFile = Join-Path $PSScriptRoot 'SouthTray-codesign.cer'
$pinned = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cerFile).Thumbprint
$installerSource = Join-Path $PSScriptRoot 'Install-SouthTray.ps1'
if ((Get-Content -LiteralPath $installerSource -Raw) -notmatch ("\`$Publisher\s*=\s*'" + $pinned + "'")) { throw ('Install-SouthTray.ps1 does not pin the certificate of SouthTray-codesign.cer (' + $pinned + ').') }

# a release is built from committed sources only
$commit = ''
if ($Release) {
    $git = Get-Command git -ErrorAction SilentlyContinue
    if (-not $git) { throw 'A release needs git (the commit it is built from is recorded).' }
    Push-Location -LiteralPath $PSScriptRoot
    try {
        $dirty = @(& git status --porcelain --untracked-files=all)
        if ($LASTEXITCODE) { throw 'Cannot verify source tree status.' }
        $commit = & git rev-parse --verify HEAD
        if ($LASTEXITCODE) { throw 'Cannot identify the build commit.' }
        foreach ($inputFile in Get-SouthTrayInputs $PSScriptRoot) {
            & git ls-files --error-unmatch -- $inputFile | Out-Null
            if ($LASTEXITCODE) { throw ('Untracked build input: ' + $inputFile) }
        }
    } finally { Pop-Location }
    if ($dirty.Count) { throw ('A release is built from committed sources only; changed: ' + (($dirty | ForEach-Object { $_.Substring(3) }) -join ', ')) }
    if (-not $commit) { throw 'The commit could not be read.' }
    Assert-PublicSources $PSScriptRoot
}

$outputName = 'SouthTray-' + $version + $(if ($TestHooks) { '-test' } else { '' })
$destination = Join-Path $OutputFolder $outputName
$releaseFolder = Join-Path $OutputFolder ('v' + $version)
if ($Release -and (Test-Path -LiteralPath $releaseFolder)) { throw ('Release already exists: ' + $releaseFolder) }

function Assert-BuildDestination([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $folder = Get-Item -LiteralPath $Path -Force
    if (-not $folder.PSIsContainer -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw ('Unexpected build path: ' + $Path) }
    $known = 'SouthTray.exe', 'SouthTray-admin.exe', 'bypass-networks-default.txt', 'LICENSE.txt', 'README.txt', 'SouthTray-codesign.cer', 'SouthTray.cat'
    foreach ($entry in Get-ChildItem -LiteralPath $Path -Force) {
        if ($entry.Name -notin $known -or $entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw ('Build folder contains other data. Move it first: ' + $entry.FullName)
        }
    }
}

function Complete-DeveloperBuild {
    Assert-BuildDestination $destination
    $old = Join-Path $stage 'previous'
    if (Test-Path -LiteralPath $destination) { [IO.Directory]::Move($destination, $old) }
    try { [IO.Directory]::Move($dir, $destination) }
    catch {
        if (Test-Path -LiteralPath $old) { [IO.Directory]::Move($old, $destination) }
        throw
    }
    if (Test-Path -LiteralPath $old) {
        Assert-BuildDestination $old
        foreach ($f in Get-ChildItem -LiteralPath $old -Force) { [IO.File]::Delete($f.FullName) }
        [IO.Directory]::Delete($old)
    }
    if (-not $TestHooks) {
        $outputZip = Join-Path $OutputFolder (Split-Path -Leaf $zip)
        if (Test-Path -LiteralPath $outputZip) { [IO.File]::Replace($zip, $outputZip, ($zip + '.old')); [IO.File]::Delete($zip + '.old') }
        else { [IO.File]::Move($zip, $outputZip) }
        [IO.File]::WriteAllLines(($destination + '.inputs'), [string[]](Get-SouthTrayFingerprint $PSScriptRoot $destination))
    }
    [IO.Directory]::Delete($stage)
    Write-Host ('Built in ' + $destination)
}

if (-not $Release) { Assert-BuildDestination $destination }
$stage = Join-Path $OutputFolder ('.build-' + [guid]::NewGuid().ToString('N'))
$dir = Join-Path $stage $outputName
$zip = Join-Path $stage ('SouthTray-' + $version + $(if ($Release) { '' } else { '-dev' }) + '.zip')
[void][IO.Directory]::CreateDirectory($dir)
$exe = Join-Path $dir 'SouthTray.exe'
$admin = Join-Path $dir 'SouthTray-admin.exe'
# /noconfig and /out go on the command line, before the response file (csc ignores /noconfig in one)
function Invoke-Csc([string]$out, [string]$rsp, [string[]]$more) {
    Push-Location -LiteralPath $PSScriptRoot
    try { $text = & $csc /noconfig ('/out:' + $out) $more ('@' + $rsp) 2>&1; $rc = $LASTEXITCODE } finally { Pop-Location }
    if ($rc -ne 0 -or -not (Test-Path -LiteralPath $out)) { throw ((Split-Path -Leaf $out) + ' could not be built: ' + (($text | ForEach-Object { "$_" }) -join ' ')) }
}
Invoke-Csc $exe 'SouthTray.rsp' $(if ($TestHooks) { @('/define:TESTHOOKS') } else { @() })
Invoke-Csc $admin 'SouthTray-admin.rsp' @()
foreach ($f in $exe, $admin) {
    Write-Host ('built  ' + $f + '   (' + [math]::Round((Get-Item -LiteralPath $f).Length / 1KB) + ' KB)')
}
# the default bypass networks of a new list (data, not signed itself: the catalog covers it)
$defaults = Join-Path $PSScriptRoot 'bypass-networks-default.txt'
if (-not (Test-Path -LiteralPath $defaults)) { throw ('Missing: ' + $defaults) }
Copy-Item -LiteralPath $defaults -Destination $dir
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'LICENSE') -Destination (Join-Path $dir 'LICENSE.txt')

# the versions inside the exes
foreach ($f in $exe, $admin) {
    $v = (Get-Item -LiteralPath $f).VersionInfo
    if ($v.FileVersion -ne ($version + '.0')) { throw ((Split-Path -Leaf $f) + ': file version ' + $v.FileVersion + ', not ' + $version + '.0') }
}
$helperLevel = [regex]::Match([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Shared.cs')), 'const int HelperLevel = (\d+);').Groups[1].Value
if (-not $helperLevel -or (Get-Item -LiteralPath $admin).VersionInfo.ProductVersion -ne ($version + '.0 helper-level ' + $helperLevel)) {
    throw 'SouthTray-admin.exe product version disagrees with AppInfo.HelperLevel.'
}
if ($TestHooks) { Complete-DeveloperBuild; Write-Host 'Test build: for this PC only, not signed.'; return }

# ---- signing
$cert = $null
if (-not $NoSign) {
    $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Thumbprint -eq $pinned -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } | Select-Object -First 1
    if (-not $cert) {
        if ($Release) { throw ('The signing certificate ' + $pinned + ' (SouthTray-codesign.cer) with its private key is not in Cert:\CurrentUser\My.') }
        Write-Host ('NOT signed: the certificate ' + $pinned + ' of SouthTray-codesign.cer is not in your store (New-SouthTraySigningCert.ps1)') -ForegroundColor Yellow
    }
}
function Set-Signature([string]$file) {
    $r = $null
    try { $r = Set-AuthenticodeSignature -FilePath $file -Certificate $cert -HashAlgorithm SHA256 -TimestampServer 'http://timestamp.digicert.com' -ErrorAction Stop } catch { $r = $null }
    if (-not $r -or -not (Get-AuthenticodeSignature -FilePath $file).TimeStamperCertificate) {
        if ($Release) { throw ((Split-Path -Leaf $file) + ': the time stamp server was not reached - a release needs a time stamp.') }
        Write-Host ((Split-Path -Leaf $file) + ': time stamp server not reached - signed WITHOUT time stamp (developer build only)') -ForegroundColor Yellow
        [void](Set-AuthenticodeSignature -FilePath $file -Certificate $cert -HashAlgorithm SHA256)
    }
    # the rule of the installer (Test-PinnedSignature in Install-SouthTray.ps1): valid, or intact with only the
    # self-signed root untrusted on this PC
    $why = Test-PinnedSignature $file $pinned
    if ($why) { throw ('Not signed as intended: ' + $why) }
    $s = Get-AuthenticodeSignature -LiteralPath $file
    if ($Release -and -not $s.TimeStamperCertificate) { throw ((Split-Path -Leaf $file) + ' has no time stamp - a release needs one.') }
    Write-Host ('signed ' + (Split-Path -Leaf $file) + ': ' + $(if ($s.Status -eq 'Valid') { 'valid, trusted on this PC' } else { 'intact; the certificate is not trusted on this PC' }) + $(if ($s.TimeStamperCertificate) { ', time stamped' } else { ', NO time stamp' }))
}
if ($cert) {
    foreach ($f in $exe, $admin) { Set-Signature $f }
    # the public part of the certificate that signed
    [IO.File]::WriteAllBytes((Join-Path $dir 'SouthTray-codesign.cer'), $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
}

$guide = @'
SouthTray - a small tray tool for NordVPN
========================================

It shows the VPN state as a coloured star on the shield in the notification area and connects, disconnects,
switches the country and turns Meshnet on and off - without keeping the big NordVPN app running.
An independent tool, not made by or affiliated with Nord Security. MIT License (LICENSE.txt).

Needs
  - Windows 10 or 11 (tested: Windows 11 x64 with .NET Framework 4.8, which Windows includes)
  - the NordVPN app for Windows, installed and signed in (tested with version 8.16)
  - for the reset task: a Windows account with administrator rights

Check the files before you start
  This release is signed with SouthTray's own (self-signed) certificate; SouthTray.cat lists the
  hashes of all files in this folder and is signed too. Paste this into a PowerShell in this
  folder (unpacked next to Install-SouthTray.ps1); it starts none of the files:

      $pin = '__THUMBPRINT__'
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

  Go on only if every file says "ok" and the last line says "Valid". At "STOP", or in doubt, do not
  run anything. (The installer's line matters only if you use it.) "ok" means: signed by the
  certificate __THUMBPRINT__, and Windows either trusts it on this PC
  ("Valid") or finds nothing wrong except that this self-signed certificate is not a trusted root
  here ("UnknownError" with exactly that message). You need not add it to a trust store.
  The SHA-256 of the zip is published with the release
  (SouthTray-<version>.sha256.txt). If anything differs, do not run it.

Start
  1. Put this folder where it can stay, e.g. C:\Tools\SouthTray (not in Program Files: SouthTray
     keeps its settings and its log next to SouthTray.exe). Keep SouthTray-admin.exe next to
     SouthTray.exe: it does what needs administrator rights, and SouthTray checks its signature
     before it asks Windows for those rights.
  2. Double-click SouthTray.exe. Windows may warn about an unknown publisher (SmartScreen, or the
     administrator prompt): the certificate is SouthTray's own, not one Windows knows. Run it only
     after the check above.
  3. Click the shield once to open the window. Click "Set up reset" there and allow the
     administrator prompt. Do not skip this: see "Why the reset task" below.
  4. Tick "Start with Windows" if you want it at every sign-in.

Or install it into Program Files
  Install-SouthTray.ps1, which comes next to this zip (not in it), checks the zip (the catalog
  and both signatures, by the certificate above), installs it into C:\Program Files\SouthTray
and sets up reset, autostart and a Start menu entry. It leaves Defender settings alone.
In an administrator PowerShell in the folder containing both files, run
      powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1
  Remove it all again with -Uninstall. Settings and log are then in %LOCALAPPDATA%\SouthTray.

Use
  - Double-click the shield: connect to the location used last, or disconnect.
  - Click it once (or right-click): the window, with location, Meshnet and the Meshnet devices.
  - Colours: green connected, grey not connected, amber working (or the tunnel is up but traffic
    is routed past it), red connected but no traffic.
  - "Close the NordVPN app automatically" (on by default) ends the NordVPN app whenever it runs
    without a window, after checking that the VPN is settled and traffic passes. Every command
    starts it in the background for a moment (30 to 40 seconds per action); NordVPN's own option
    "start minimized" is on for that time, and then as it was.
  - "Start with Windows": SouthTray brings Meshnet and the VPN back at sign-in. Meanwhile it keeps
    NordVPN's own start at sign-in off, and gives it back when you untick this or remove SouthTray.
  - NordVPN shows its logo at every start of its app; SouthTray hides that window right away.
  - "NordVPN extras": a tick box each for Threat Protection (with CyberSec), Dark Web Monitor,
    NordVPN's updater and Analytics. Ticked, SouthTray leaves it as NordVPN has it; by default
    the updater and Analytics are unticked, the other two ticked. Unticked, SouthTray keeps it off - disables its service, ends its processes, switches it off in
NordVPN's settings (only while the VPN is off). Setup requests the extras task for the
default choices. Ticked again: what SouthTray changed
    comes back. With the updater unticked, NordVPN gets no updates while SouthTray is closed;
    while it runs, SouthTray looks for them once a day and offers "Update NordVPN".
  - "Protocol": for the NordVPN app Automatic (NordVPN's choice), NordLynx, OpenVPN UDP or TCP;
    for OpenVPN, UDP or TCP.
  - "Analysis" measures what NordVPN's processes cost (processor, memory, I/O per hour) and saves
    a report; "Save for sharing" leaves out the PC's and your name and your profile folder.
  - The window closes when you go to another program, and by itself after 10 seconds without use
    (no click, mouse not over it) - also while SouthTray is working.
  - While it is closed, notifications at the bottom right show the connection: yellow while
    connecting, green for 2 seconds once connected, red when the connection broke or could not be
    made. The red one stays until you click it. Orange warns while a VPN you had connected is not
    there yet, for example after a restart: until then traffic may go out without the VPN.
  - "Block traffic while the VPN is interrupted" (off by default): from Connect to Disconnect, what
    belongs into the tunnel may leave the PC only through it. If the VPN breaks or is being restored,
    the PC is offline until it is back, or until you press "Allow traffic now" (notification or
    window), "Disconnect", or exit SouthTray. Local and excluded networks, Meshnet and common
    security tools stay reachable. Not covered: WSL and Hyper-V machines, the time after a restart
    until SouthTray runs, and some name lookups. Needs one administrator prompt the first time (task "SouthTray block").
    If SouthTray crashes, the block ends after two minutes; a restart of the PC always ends it.
  - A VPN connected by choice is connected again after a restart, with the same client and location.
    If the connection is lost meanwhile, SouthTray sets it up again, at most once every 10 minutes. It leaves
    that to the NordVPN app while the app runs, and does nothing if you disconnected in the app.

Network use
  SouthTray checks whether traffic passes by opening a connection to www.microsoft.com,
  api.nordvpn.com or www.cloudflare.com (port 443, nothing sent). After a change it asks NordVPN's
  api.nordvpn.com where the connection ends (settings.txt: lookup=0 switches that off). For
  OpenVPN it reads NordVPN's server list and config files; with NordVPN's updater unticked it
  reads NordVPN's update feed at nordcdn.com.

OpenVPN instead of the NordVPN app ("Connect with: OpenVPN")
  - Connects with the OpenVPN community client and the "service credentials" of the Nord account
    (Nord Account > NordVPN > Set up NordVPN manually > Service credentials - not the e-mail address
    and password). They are stored encrypted for your Windows account ("Forget saved credentials"
    in their window deletes them).
  - If OpenVPN is missing or incomplete, SouthTray installs or repairs it through winget (one
    administrator prompt): the program, its services and the TAP-Windows6 driver, not its DCO
    driver and not OpenVPN GUI. An account without administrator rights is put into "OpenVPN
    Administrators"; that counts after signing out and in again.
  - "Through the tunnel" chooses the traffic: everything except the ticked networks (default), or only
    the ticked networks, while everything else goes out directly with your own address. Each choice has
    its own ticks. "Add" puts a network into the list: a name, then IPv4 addresses or networks, e.g.
    "198.51.100.7, 203.0.113.0/24"; "Remove ..." takes entries out.
  - With "only": names are looked up outside the tunnel, IPv6 is not covered, and private networks
    (10.x, 172.16-31.x, 192.168.x) cannot be reached through NordVPN.
  - OpenVPN blocks nothing: if the server stops answering, traffic goes out directly until SouthTray
    has connected again, unless "Block traffic while the VPN is interrupted" is ticked.

Why the reset task
  While NordVPN connects, it blocks all other traffic. If a connection attempt gets stuck, the PC is
  offline, and the NordVPN app cannot repair that because it needs the network to sign in. Only a
  restart of NordVPN's service helps, and that needs administrator rights. "Set up reset" copies
  SouthTray-admin.exe to C:\Program Files\WindowsOptimization and registers the scheduled task
  "\WindowsOptimization\Reset NordVPN connection", which SouthTray starts when nothing gets
  through for about 40 seconds (or when you click "Reset connection"). Its log:
  C:\Program Files\WindowsOptimization\logs\reset-nordvpn.log
The default choices also request "\WindowsOptimization\SouthTray extras".
Its log is setup-southtray.log in the same folder.

Never end NordVPN.exe yourself (Task Manager) while it connects - that is exactly how the PC ends up
offline. SouthTray only ends it in a settled state.

Remove
  SouthTray.exe --uninstall    (from a command prompt in this folder) gives back what SouthTray
                              changed in NordVPN, removes the autostart entry, its tasks and the
                              helper in Program Files, and says which files of SouthTray are left
                              in this folder. If NordVPN's settings cannot be given back while the
                              VPN is connected, it says so: disconnect and run it again.
                              If another copy of SouthTray or another Windows account may still use
                              the tasks, they and the helper stay, and it says for whom;
                              SouthTray.exe --uninstall --all removes them anyway.
                              OpenVPN, if SouthTray installed it, stays installed.
  Installed into Program Files: Install-SouthTray.ps1 -Uninstall instead.

A warning from Windows Defender or SmartScreen
  Note which program warned (Defender antivirus, attack surface reduction, SmartScreen, or the
  administrator prompt), the exact name of the detection and the file. Check the file as above.
  If the signature and the hash match the release, report the detection to the publisher of
  SouthTray with that information; never send your settings.txt, logs or credentials.

Files in this folder after the first start
  settings.txt   options, client, last location, Meshnet device list, encrypted OpenVPN credentials
  bypass-networks.txt  the networks with their own route under OpenVPN (editable); a new one
                 starts with the entries of bypass-networks-default.txt, if it has any
  SouthTray.log   what SouthTray did
  openvpn\       OpenVPN config and log of the last connection
'@
$guide = $guide.Replace('__THUMBPRINT__', $pinned)
if (-not $cert) { $guide = "UNSIGNED DEVELOPMENT COPY. For local testing only. Signed release instructions do not apply.`r`n" + $guide }
[IO.File]::WriteAllText((Join-Path $dir 'README.txt'), ($guide -replace "`r?`n", "`r`n"), (New-Object System.Text.UTF8Encoding($false)))

# ---- the catalog: Windows' signed list of the hashes of every file of the release
if ($cert) {
    # outside the folder it lists, with the extension .cat (New-FileCatalog takes any other path for a folder)
    $catTmp = Join-Path $stage 'SouthTray.cat'
    [void](New-FileCatalog -Path $dir -CatalogFilePath $catTmp -CatalogVersion 2.0)
    $cat = Join-Path $dir 'SouthTray.cat'
    Move-Item -LiteralPath $catTmp -Destination $cat
    Set-Signature $cat
    $check = Test-FileCatalog -Path $dir -CatalogFilePath $cat -FilesToSkip 'SouthTray.cat'
    if ("$check" -ne 'Valid') { throw ('The catalog does not match the release files: ' + $check) }
    Write-Host 'catalog SouthTray.cat: valid for every file of the release'
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($dir, $zip)
if (-not $Release) {
    Complete-DeveloperBuild
    if (-not $cert) { Write-Host 'Unsigned developer ZIP. Use Start-SouthTrayDev.ps1 for local testing.' }
    return
}

# ---- release: the installer, signed, next to the zip; the hashes and the commit
$installer = Join-Path $stage 'Install-SouthTray.ps1'
Copy-Item -LiteralPath $installerSource -Destination $installer -Force
Set-Signature $installer
$sums = Join-Path $stage ('SouthTray-' + $version + '.sha256.txt')
$lines = @(
    ('SouthTray ' + $version + ', built from commit ' + $commit + ' on ' + (Get-Date -Format 'yyyy-MM-dd HH:mm') + ', signed by ' + $pinned),
    ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash + '  ' + (Split-Path -Leaf $zip)),
    ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash + '  ' + (Split-Path -Leaf $installer))
)
foreach ($f in $exe, $admin) { $lines += ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash + '  ' + (Split-Path -Leaf $f) + ' (in the zip)') }
[IO.File]::WriteAllLines($sums, [string[]]$lines, (New-Object System.Text.UTF8Encoding($false)))
[IO.Directory]::Move($stage, $releaseFolder)
Write-Host ('Verified release files in ' + $releaseFolder)
