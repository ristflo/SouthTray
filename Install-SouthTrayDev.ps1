<#
.SYNOPSIS
    Installs SouthTray, the small tray tool that controls NordVPN without its window app.

.DESCRIPTION
    1. Takes SouthTray.exe and SouthTray-admin.exe from dist\SouthTray-<version>\, the same files the release zip
       carries. If the build is missing or the input or output hashes have changed, Build-SouthTrayPortable.ps1 builds them first.
       Copies both into %LOCALAPPDATA%\WindowsOptimization\SouthTray. Normal rights.
    2. Sets up the way back for a stuck VPN (asks for administrator rights once): SouthTray-admin.exe copies itself
       to C:\Program Files\WindowsOptimization and registers the task "\WindowsOptimization\Reset NordVPN
       connection". The task has no trigger: SouthTray starts it when the tunnel swallows all traffic. Do not skip
       this: without it SouthTray cannot repair that state, and only a restart of the PC helps.
       A task of an older version (Reset-NordVpnService.ps1 through RunHidden.exe, or NordTray-reset.exe) is
       replaced, and the files only it used are removed. RunHidden.exe stays: other tools may use it.
    3. Starts SouthTray with Windows (Run entry of your account) and switches off the autostart of the
       NordVPN app, the way Task Manager > Startup apps does - and records how it was before
       (install-record.txt). -KeepNordVpnAutostart leaves that alone.
    4. Starts SouthTray.
    NordVPN's extras are not touched: SouthTray leaves them as they are until one is unticked in its window.

    Run it again after changing the sources.
    -Uninstall gives back what SouthTray changed in NordVPN, removes the tasks and the files this script put there,
    the autostart entry if it is this copy's, and the NordVPN app's autostart as it was before - only if it still
    has the value this script set. Settings, log, reports and OpenVPN files stay unless -RemoveData is given (and
    the OpenVPN files always while an openvpn of this copy still runs). A step that fails ends with exit code 1;
    running -Uninstall again is safe. OpenVPN, if SouthTray installed it, stays installed.

.EXAMPLE
    .\Install-SouthTrayDev.ps1
    .\Install-SouthTrayDev.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$KeepNordVpnAutostart,
    [switch]$NoStart,
    [switch]$RemoveData
)
$ErrorActionPreference = 'Stop'
$home_    = Join-Path $env:LOCALAPPDATA 'WindowsOptimization\SouthTray'
$exe      = Join-Path $home_ 'SouthTray.exe'
$oldHome  = Join-Path $env:LOCALAPPDATA 'WindowsOptimization\NordTray'      # the installation from before the new name (up to 1.10)
$oldExe   = Join-Path $oldHome 'NordTray.exe'
$admin    = Join-Path $home_ 'SouthTray-admin.exe'
$version  = [regex]::Match((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Shared.cs') -Raw), 'const string Version = "(\d+\.\d+)"').Groups[1].Value
$dist     = Join-Path $PSScriptRoot ('dist\SouthTray-' + $version)
$setupLog = Join-Path $env:ProgramFiles 'WindowsOptimization\logs\setup-southtray.log'
$runKey   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$approved = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
$sid      = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$record   = Join-Path $home_ 'install-record.txt'      # how the NordVPN app's autostart was before, and what this script set
$session  = (Get-Process -Id $PID).SessionId

. (Join-Path $PSScriptRoot 'tools\BuildInputs.ps1')
function Get-Build {
    if (-not (Test-SouthTrayBuild $PSScriptRoot $dist)) {
        Write-Host ('  building (dist\SouthTray-' + $version + ' is missing or older than the sources)')
        & (Join-Path $PSScriptRoot 'Build-SouthTrayPortable.ps1') | ForEach-Object { Write-Host ('  ' + $_) }
    }
    if (-not (Test-SouthTrayBuild $PSScriptRoot $dist)) { throw 'Incomplete developer build.' }
}

# Starts SouthTray-admin.exe with administrator rights (one UAC prompt) and shows what it wrote to its log
function Invoke-Admin([string]$helper, [string]$arguments) {
    $before = (Get-Date).AddSeconds(-1)
    try { $p = Start-Process -FilePath $helper -ArgumentList $arguments -Verb RunAs -Wait -PassThru }
    catch { Write-Host ('  Administrator rights were not given: ' + $_.Exception.Message) -ForegroundColor Yellow; return $false }
    if (Test-Path -LiteralPath $setupLog) {
        foreach ($line in Get-Content -LiteralPath $setupLog) {
            $when = [datetime]::MinValue
            if ($line.Length -gt 21 -and [datetime]::TryParseExact($line.Substring(0, 19), 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$when) -and $when -ge $before) { Write-Host ('  ' + $line.Substring(21)) }
        }
    }
    $script:helperCode = $p.ExitCode
    if ($p.ExitCode -ne 0) { Write-Host ('  ' + (Split-Path -Leaf $helper) + ' ' + $arguments.Split(' ')[0] + ' failed (exit code ' + $p.ExitCode + '); log: ' + $setupLog) -ForegroundColor Red; return $false }
    return $true
}
# the same bytes Task Manager > Startup apps writes: 03 = switched off (followed by the time), 02 = on
function Get-Approved { $v = (Get-ItemProperty -Path $approved -Name 'NordVPN' -ErrorAction SilentlyContinue).NordVPN; if ($v) { return ([BitConverter]::ToString([byte[]]$v)) } else { return 'none' } }
function Read-Record {
    if (-not (Test-Path -LiteralPath $record)) { return @{} }
    # Older installers joined both fields with a space instead of a newline.
    $text = [IO.File]::ReadAllText($record).Trim()
    $binary = '[0-9A-F]{2}(?:-[0-9A-F]{2})*'
    if ($text -notmatch "^nordvpn_autostart_before=(none|$binary)\s+nordvpn_autostart_set=($binary)$") {
        throw "Cannot read autostart recovery record. Preserve $record and review it before retrying."
    }
    return @{ nordvpn_autostart_before = $Matches[1]; nordvpn_autostart_set = $Matches[2] }
}
function Write-Record([string]$before, [string]$applied) {
    $lines = [string[]]@(
        ('nordvpn_autostart_before=' + $before)
        ('nordvpn_autostart_set=' + $applied)
    )
    [IO.File]::WriteAllLines(($record + '.new'), $lines)
    if (Test-Path -LiteralPath $record) { [IO.File]::Replace(($record + '.new'), $record, [NullString]::Value) }
    else { [IO.File]::Move(($record + '.new'), $record) }
}
function Set-NordVpnAutostartOff {
    if (-not (Get-ItemProperty -Path $runKey -Name 'NordVPN' -ErrorAction SilentlyContinue)) { return 'the NordVPN app has no autostart entry' }
    $r = Read-Record
    if ($r.ContainsKey('nordvpn_autostart_set') -and (Get-Approved) -ne $r['nordvpn_autostart_set']) {
        return 'NordVPN autostart changed since installation. Preserving the new choice.'
    }
    $before = if ($r.ContainsKey('nordvpn_autostart_before')) { $r['nordvpn_autostart_before'] } else { Get-Approved }     # the first install counts
    if (-not (Test-Path $approved)) { New-Item -Path $approved -Force | Out-Null }
    [byte[]]$bytes = @(3, 0, 0, 0) + [BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTimeUtc())
    [void][IO.Directory]::CreateDirectory($home_)
    Write-Record $before ([BitConverter]::ToString($bytes))
    Set-ItemProperty -Path $approved -Name 'NordVPN' -Value $bytes -Type Binary
    if ((Get-Approved) -ne [BitConverter]::ToString($bytes)) { throw 'NordVPN autostart change could not be verified.' }
    return 'autostart of the NordVPN app switched off (how it was before is recorded)'
}
# back to how it was before - only if it still has the value this script set (someone may have changed it since)
function Restore-NordVpnAutostart {
    $r = Read-Record
    if (-not $r.ContainsKey('nordvpn_autostart_set')) { return 'autostart of the NordVPN app: left as it is (this script did not change it)' }
    if ((Get-Approved) -ne $r['nordvpn_autostart_set']) { return 'autostart of the NordVPN app: left as it is (changed since this script switched it off)' }
    $before = $r['nordvpn_autostart_before']
    if ($before -eq 'none') { Remove-ItemProperty -Path $approved -Name 'NordVPN' -ErrorAction Stop }
    else { Set-ItemProperty -Path $approved -Name 'NordVPN' -Value ([byte[]]($before.Split('-') | ForEach-Object { [Convert]::ToByte($_, 16) })) -Type Binary }
    if ((Get-Approved) -ne $before) { throw 'NordVPN autostart restoration could not be verified.' }
    return 'autostart of the NordVPN app as it was before'
}
# only this copy, in this sign-in
function Stop-SouthTray {
    $p = @(Get-Process -Name 'SouthTray', 'NordTray' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session -and $(try { $_.Path -in $exe, $oldExe } catch { $false }) })
    if ($p.Count) { $p | Stop-Process -Force; Start-Sleep -Milliseconds 800 }
}

if ($Uninstall) {
    Write-Host 'Removing SouthTray'
    $rc = 0
    Stop-SouthTray
    $run = (Get-ItemProperty -Path $runKey -Name 'SouthTray' -ErrorAction SilentlyContinue).SouthTray
    if ($run -is [string] -and $run.Trim().Trim('"') -eq $exe) { Remove-ItemProperty -Path $runKey -Name 'SouthTray'; Write-Host '  SouthTray no longer starts with Windows' }
    elseif ($run) { Write-Host ('  autostart entry left: it starts another copy (' + $run + ')') }
    Write-Host ('  ' + (Restore-NordVpnAutostart))
    # the tasks: through the helper of the installed copy, the one in Program Files, or the build's (an older installation has none)
    $helper = @($admin, (Join-Path $env:ProgramFiles 'WindowsOptimization\SouthTray-admin.exe'), (Join-Path $env:ProgramFiles 'WindowsOptimization\NordTray-admin.exe'), (Join-Path $dist 'SouthTray-admin.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $helper) { Get-Build; $helper = Join-Path $dist 'SouthTray-admin.exe' }
    if (-not (Invoke-Admin $helper '--remove-reset')) {
        $rc = 1
        if ($script:helperCode -eq 7) { Write-Host '  NordVPN''s settings could not all be given back now (only while its VPN is off): disconnect and run -Uninstall again.' -ForegroundColor Yellow }
    }
    # only what this script put there; the data with -RemoveData (OpenVPN files never while an openvpn of this copy runs)
    if ($rc) { exit $rc }
    $live = (Test-Path -LiteralPath (Join-Path $home_ 'openvpn\session.dat')) -and (Get-Process -Name 'openvpn' -ErrorAction SilentlyContinue)
    if (Test-Path -LiteralPath $home_) {
        $files = @('SouthTray.exe', 'SouthTray-admin.exe', 'bypass-networks-default.txt')
        if ($rc -eq 0) { $files += 'install-record.txt' }
        if ($RemoveData) { $files += @(Get-ChildItem -LiteralPath $home_ -File | Where-Object { $_.Name -match '^(settings\.txt(\.new)?|bypass-networks\.txt(\.new)?|SouthTray\.log.*|nordvpn-load-.*\.txt|southtray-dump.*\.txt)$' } | ForEach-Object { $_.Name }) }
        foreach ($f in $files) { $p = Join-Path $home_ $f; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force } }
        if ($RemoveData -and -not $live -and (Test-Path -LiteralPath (Join-Path $home_ 'openvpn'))) { Remove-Item -LiteralPath (Join-Path $home_ 'openvpn') -Recurse -Force }
        $rest = @(Get-ChildItem -LiteralPath $home_ -Force)
        if (-not $rest.Count) { Remove-Item -LiteralPath $home_ -Force; Write-Host ('  removed folder  ' + $home_) }
        else { Write-Host ('  kept in ' + $home_ + ': ' + (($rest | ForEach-Object { $_.Name }) -join ', ') + $(if (-not $RemoveData) { '  (-RemoveData removes settings, log and reports)' } else { '' })) }
    }
    if ($live) { Write-Host '  openvpn.exe still runs (a VPN connected with OpenVPN): it and its files were left alone.' }
    Write-Host '  OpenVPN, if SouthTray installed it, stays installed: remove it in Settings > Apps if you no longer need it.'
    Write-Host $(if ($rc -eq 0) { 'Done.' } else { 'Done, but not everything (see above); run -Uninstall again.' })
    exit $rc
}

Write-Host 'Installing SouthTray'
Get-Build

# 1. copy the release files; into temporary names first, so that a failed copy does not take away a working tool
[void][IO.Directory]::CreateDirectory($home_)
Stop-SouthTray
Copy-SouthTrayBuild $dist $home_
Write-Host ('  installed       ' + $exe + '   (' + (Get-Item -LiteralPath $exe).VersionInfo.FileVersion + ', SHA-256 ' + (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.Substring(0, 16) + '...)')

# the installation from before the new name: SouthTray takes over its settings at its first start (TakeOver); its record of the
# NordVPN app's autostart is taken over here, and its programs are removed
if (Test-Path -LiteralPath $oldHome) {
    $oldRecord = Join-Path $oldHome 'install-record.txt'
    if ((Test-Path -LiteralPath $oldRecord) -and -not (Test-Path -LiteralPath $record)) { Copy-Item -LiteralPath $oldRecord -Destination $record }
    foreach ($f in 'NordTray.exe', 'NordTray-admin.exe') { $p = Join-Path $oldHome $f; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force } }
    Write-Host ('  replaces NordTray in ' + $oldHome + ' (its settings are taken over; the folder stays, delete it by hand)')
}

# 2. the way back for a stuck VPN
# (and the extras task: SouthTray keeps NordVPN's updater and analytics off by default)
$resetOk = Invoke-Admin $admin ('--setup-reset ' + $sid + ' --with-extras')
if (-not $resetOk) { Write-Host '  WARNING: the reset task is not set up. SouthTray will work, but it cannot repair a stuck VPN.' -ForegroundColor Yellow }

# 3. autostart
Set-ItemProperty -Path $runKey -Name 'SouthTray' -Value ('"' + $exe + '"')
if ((Get-ItemProperty -Path $runKey -Name 'NordTray' -ErrorAction SilentlyContinue)) { Remove-ItemProperty -Path $runKey -Name 'NordTray' }     # the entry from before the new name
Write-Host '  SouthTray starts with Windows'
if (-not $KeepNordVpnAutostart) { Write-Host ('  ' + (Set-NordVpnAutostartOff)) }

# 4. start
if (-not $NoStart) { Start-Process -FilePath $exe; Write-Host '  SouthTray started: look for the shield in the notification area' }
Write-Host 'Done. Double-click the shield to connect or disconnect; click it once to open the window.'
if (-not $resetOk) { exit 1 }
exit 0
