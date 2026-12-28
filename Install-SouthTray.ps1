#Requires -RunAsAdministrator
<#
.SYNOPSIS
Installs SouthTray into C:\Program Files\SouthTray.
    Run it from a PowerShell started as administrator.

.DESCRIPTION
The installer leaves antivirus settings and existing exclusions alone. -NoDefender remains accepted for compatibility.

    It comes next to the release zip SouthTray-<version>.zip, not in it: do not unpack the zip yourself.

    What it does:
1. Selects the release and records its SHA-256.
      2. unpacks the zip into a new folder next to the installation (only administrators can write there) and checks
         it before anything else happens: exactly one SouthTray.exe, SouthTray-admin.exe and SouthTray.cat, nothing
         unknown; SouthTray.cat (the signed list of the release's hashes) and both exes signed by SouthTray's
         certificate (pinned below: $Publisher), signatures intact, the catalog valid for the files, both exes of the
   zip's version. A failed validation leaves the installed files unchanged.
    Source: the newest release alongside this script or under dist\v<version>, or an explicit -Zip path.
      3. waits until no SouthTray of this sign-in is working on the VPN (if it does not finish: stops), ends the one of
         this installation, and swaps the checked files in. If that fails, the files from before come back. If another
         user runs it, the installer stops: that user has to exit it (-Force no longer ends it there: it could be working).
      4. sets up the tasks "\WindowsOptimization\Reset NordVPN connection" and "\WindowsOptimization\SouthTray extras"
         (SouthTray-admin.exe --setup-reset <sid> --with-extras). The installer changes nothing in NordVPN itself; SouthTray
         keeps NordVPN's updater and its analytics off by default (tick them in its window to leave them alone).
      5. for the account that runs this: takes over the settings and the route list of an older copy of this account
         (not an OpenVPN connection: that stays with the copy that made it, disconnect it there first), starts SouthTray
         with Windows (-NoAutostart: not; the entry of this installation or of an older copy is then removed), and starts
         it (without administrator rights)
      6. a Start menu entry "SouthTray" for all users
      7. an installation from before the new name (NordTray up to 1.10, in C:\Program Files\NordVPNTray) is replaced: its
   settings, tasks and autostart entry are taken over. Its program files and Start menu entry are removed once all of
   that has succeeded.

    Exit code 0: everything is done. 3: the program is installed, but a later step was left out or failed (it says which);
    running the installer again completes it. 1: nothing was installed.

    SouthTray keeps its settings and log in %LOCALAPPDATA%\SouthTray of each user.
    If the administrator account differs from the signed-in user, step 5 is left out: that user then
    ticks "Start with Windows" in SouthTray's window.

    -Uninstall: SouthTray-admin.exe --remove-reset gives back what SouthTray changed in NordVPN (services, data
    consent, switches, protocol) and removes the tasks; then the files this installer put there, the autostart entry
   pointing at it and the Start menu entry. Settings and logs in %LOCALAPPDATA%\SouthTray stay.
    NordVPN's own start at sign-in and its option "start minimized" are given back for the account that runs this, if
    SouthTray changed them.
    The tasks and their helper are shared by all copies on the PC. If another copy of SouthTray is found, or the tasks
    were set up for another account, they stay, with what they keep changed in NordVPN, and the script says for whom.
    -Uninstall -All removes them anyway.
    If NordVPN's settings cannot be given back now (only while its VPN is off), it says so and ends with exit
    code 1. Keep the current installation and retry once the VPN is disconnected. It also stops while an OpenVPN
    connection of this account's SouthTray runs, and when no helper is there that could give back what was changed.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1
    powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1 -Zip .\SouthTray-1.16.0.zip
    powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1 -Uninstall
#>
[CmdletBinding()]
param([switch]$Uninstall, [switch]$All, [switch]$NoDefender, [switch]$NoAutostart, [switch]$Force, [string]$Zip)
$ErrorActionPreference = 'Stop'
# The certificate SouthTray's releases are signed with (thumbprint of SouthTray-codesign.cer). Build-SouthTrayPortable.ps1
# refuses to build when this differs from the certificate it signs with.
$Publisher  = '1D8A831147458D1D44F0F8A7726526E79EDA1354'
$target     = Join-Path $env:ProgramFiles 'SouthTray'
$exe        = Join-Path $target 'SouthTray.exe'
$admin      = Join-Path $target 'SouthTray-admin.exe'
$taskHelper = Join-Path $env:ProgramFiles 'WindowsOptimization\SouthTray-admin.exe'
$helperDir  = Join-Path $env:ProgramFiles 'WindowsOptimization'
$SafeLevel  = 6                                # the oldest helper that may give things back (AppInfo.SafeLevel in Shared.cs)
$setupLog   = Join-Path $env:ProgramFiles 'WindowsOptimization\logs\setup-southtray.log'
$shortcut   = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\SouthTray.lnk'
# names from before the new name
$oldTarget   = Join-Path $env:ProgramFiles 'NordVPNTray'
$oldExe      = Join-Path $oldTarget 'NordTray.exe'
$oldShortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\NordVPN Tray.lnk'
$oldOwned    = @('NordTray.exe', 'NordTray-admin.exe', 'NordTray.cat', 'README.txt', 'NordTray-codesign.cer', 'bypass-networks-default.txt')
$runKey     = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$required   = @('SouthTray.exe', 'SouthTray-admin.exe', 'SouthTray.cat')
$optional   = @('README.txt', 'LICENSE.txt', 'SouthTray-codesign.cer', 'bypass-networks-default.txt')
$owned      = $required + $optional            # the files this installer puts into $target, and removes again

# The administrator running this is normally the signed-in user with elevated rights. If not (another account
# typed into the UAC prompt), the per-user steps would land in the wrong account. An unknown console user is not
# taken for the same one.
$me       = [Security.Principal.WindowsIdentity]::GetCurrent()
$session  = (Get-Process -Id $PID).SessionId
$console  = (Get-CimInstance Win32_ComputerSystem).UserName
$sameUser = [bool]$console -and ($console -eq $me.Name)

function Write-Step([string]$text) { Write-Host ('  ' + $text) }
function Write-Warn([string]$text) { Write-Host ('  ' + $text) -ForegroundColor Yellow }

# Puts the files of $Hashes (name = SHA-256 of the checked file) from $Source into $Destination. All of them, or the ones
# from before come back: a missing or changed file stops it before anything is moved, and the whole set is read again
# before the backup goes. A file that is not in $Hashes stays as it is.
# A backup and a placement are separate operations. Untouched files have no undo entry.
function Install-VerifiedFiles([string]$Destination, [string]$Source, [Collections.IDictionary]$Hashes) {
    foreach ($name in $Hashes.Keys) {
        $incoming = Join-Path $Source $name
        if (-not (Test-Path -LiteralPath $incoming -PathType Leaf)) { throw "Missing verified file $name. Nothing was changed." }
        if ((Get-FileHash -LiteralPath $incoming -Algorithm SHA256).Hash -ne $Hashes[$name]) { throw "$name changed after it was checked. Nothing was changed." }
    }
    [void][IO.Directory]::CreateDirectory($Destination)
    $backupDir = Join-Path $Destination ('.rollback-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($backupDir)
    $undo = New-Object System.Collections.Stack
    try {
        foreach ($name in $Hashes.Keys) {
            $path = Join-Path $Destination $name
            if (Test-Path -LiteralPath $path) {
                if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Expected a file at $path" }
                $original = Join-Path $backupDir $name
                $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
                Move-Item -LiteralPath $path -Destination $original
                $undo.Push(@{ Path = $path; Original = $original; Hash = $hash })
            }
            Move-Item -LiteralPath (Join-Path $Source $name) -Destination $path
            $undo.Push(@{ Path = $path })
        }
        foreach ($name in $Hashes.Keys) {
            if ((Get-FileHash -LiteralPath (Join-Path $Destination $name) -Algorithm SHA256).Hash -ne $Hashes[$name]) { throw "$name is not the checked file" }
        }
    } catch {
        $reason = $_.Exception.Message
        $failures = @()
        while ($undo.Count) {
            $step = $undo.Pop()
            try {
                if ($step.Original) {
                    Move-Item -LiteralPath $step.Original -Destination $step.Path
                    if ((Get-FileHash -LiteralPath $step.Path -Algorithm SHA256).Hash -ne $step.Hash) {
                        throw "Restored bytes differ at $($step.Path)"
                    }
                } elseif (Test-Path -LiteralPath $step.Path) {
                    Remove-Item -LiteralPath $step.Path -Force
                }
            } catch { $failures += $_.Exception.Message }
        }
        if ($failures.Count) {
            throw "Install failed ($reason). Incomplete rollback. Inspect $backupDir. $($failures -join '; ')"
        }
        [IO.Directory]::Delete($backupDir)
        $errorRecord = New-Object System.IO.IOException("Install failed ($reason). Previous files restored.")
        $errorRecord.Data['RolledBack'] = $true
        throw $errorRecord
    }
    foreach ($step in $undo) {
        if ($step.Original) { Remove-Item -LiteralPath $step.Original -Force -ErrorAction SilentlyContinue }
    }
    try { [IO.Directory]::Delete($backupDir) } catch { Write-Warning "Backup remains at $backupDir" }
}

# The lock every SouthTray of this sign-in holds while it works on the VPN: while this script has it, none of them is in
# the middle of something, and none begins. Throws when one does not finish in time, or was ended in the middle of its
# work. $null: none runs. Give it back (Exit-AppControl) before SouthTray is started again.
# Install-SouthTrayDev.ps1 and Start-SouthTrayDev.ps1 load these functions from here.
function Enter-AppControl([int]$Seconds = 20, [string]$Name = 'Local\NordTray-app-control') {
    $lock = $null
    try { if (-not [Threading.Mutex]::TryOpenExisting($Name, [ref]$lock)) { return $null } }
    catch { throw ('A SouthTray runs in this sign-in, and whether it is working cannot be seen (' + $_.Exception.Message + '). Exit it, then retry. Nothing was changed.') }
    $held = $false; $cutOff = $false
    try { $held = $lock.WaitOne($Seconds * 1000) } catch [Threading.AbandonedMutexException] { $held = $cutOff = $true }
    if ($cutOff) { $lock.ReleaseMutex(); $lock.Dispose(); throw 'A SouthTray was ended in the middle of its work. Check that the network works, then retry. Nothing was changed.' }
    if (-not $held) { $lock.Dispose(); throw 'SouthTray is working on the VPN. Wait until it has finished, then retry. Nothing was changed.' }
    return $lock
}
function Exit-AppControl($Lock) { if ($Lock) { $Lock.ReleaseMutex(); $Lock.Dispose() } }

# Whether an OpenVPN connection made by the SouthTray with this data folder runs, or may run ('' when not)
function Get-LiveSession([string]$Data) {
    $file = Join-Path $Data 'openvpn\session.dat'
    if (-not (Test-Path -LiteralPath $file)) { return '' }
    $running = @(Get-Process -Name 'openvpn' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    if (-not $running.Count) { return '' }
    $id = 0
    try { $first = [string](Get-Content -LiteralPath $file -TotalCount 1 -ErrorAction Stop) } catch { $first = '' }
    if (-not [int]::TryParse($first, [ref]$id)) { return ('openvpn.exe runs, and ' + $file + ' cannot be read') }
    if ($running -contains $id) { return ('an OpenVPN connection of ' + $Data + ' runs (process ' + $id + ')') }
    return ''
}

# Ends processes that hold no work (the caller has the lock) and waits until they are gone
function Stop-Verified($Processes) {
    foreach ($p in @($Processes)) {
        Stop-Process -InputObject $p -Force -ErrorAction SilentlyContinue
        if (-not $p.WaitForExit(10000)) { throw ('SouthTray (process ' + $p.Id + ') did not end. No file was changed.') }
    }
}

# Settings and route list of another copy, as a pair: whole files, settings.txt last - when that is there, everything is.
# What the new place already has is not overwritten.
function Copy-Preferences([string]$From, [string]$To) {
    [void][IO.Directory]::CreateDirectory($To)
    if (Test-Path -LiteralPath (Join-Path $To 'settings.txt')) { return }
    foreach ($name in 'bypass-networks.txt', 'settings.txt') {
        $source = Join-Path $From $name; $dest = Join-Path $To $name; $part = $dest + '.takeover'
        if (-not (Test-Path -LiteralPath $source) -or (Test-Path -LiteralPath $dest)) { continue }
        Copy-Item -LiteralPath $source -Destination $part -Force -ErrorAction Stop
        if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash) { throw "$name could not be copied whole" }
        [IO.File]::Move($part, $dest)
    }
}

# The level of a helper, as its version information names it (0: none, or older than that)
function Get-HelperLevel([string]$File) {
    if ([string](Get-Item -LiteralPath $File).VersionInfo.ProductVersion -match '\bhelper-level (\d{1,4})$') { return [int]$Matches[1] }
    return 0
}
# What SouthTray's helper still has to give back or remove: its records and tasks ('' when there is nothing)
function Get-HelperTraces {
    $found = @('southtray-extras.txt', 'nordtray-extras.txt', 'southtray-profiles-v1.txt' | ForEach-Object { Join-Path $helperDir $_ } | Where-Object { Test-Path -LiteralPath $_ })
    $failed = $null
    $tasks = @(Get-ScheduledTask -TaskPath '\WindowsOptimization\' -ErrorAction SilentlyContinue -ErrorVariable failed)
    if ($failed -and $failed[0].CategoryInfo.Category -ne 'ObjectNotFound') { $found += 'the task folder \WindowsOptimization (not readable)' }
    foreach ($t in $tasks) {
        $runs = ($t.Actions | ForEach-Object { [string]$_.Execute + ' ' + $_.Arguments }) -join ' '
        if ($runs -match '(Nord|South)Tray-(admin|reset)\.exe|Reset-NordVpnService\.ps1') { $found += ('task ' + $t.TaskName) }
    }
    return ($found -join ', ')
}

# Who else may use the tasks and their helper, which all copies on the PC share: another copy of SouthTray (running,
# starting with Windows, or in one of the two places the install scripts use), or another account the tasks were set up
# for. What cannot be looked at counts too. A portable copy that does not run is not found. ResetSetup.SharedWith has the
# same rules. $Self: the SouthTray.exe that is removed; $Sid: the account that uses it.
function Get-SharedWith([string]$Self, [string]$Sid) {
    $found = @()
    foreach ($p in @(Get-Process -Name 'SouthTray' -ErrorAction SilentlyContinue)) {
        $path = $null; try { $path = $p.Path } catch { }
        if (-not $path) { $found += 'a running SouthTray whose file cannot be seen' } elseif ($path -ne $Self) { $found += $path }
    }
    $run = [string](Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SouthTray' -ErrorAction SilentlyContinue).SouthTray
    foreach ($path in $run.Trim().Trim('"'), (Join-Path $env:ProgramFiles 'SouthTray\SouthTray.exe'), (Join-Path $env:LOCALAPPDATA 'WindowsOptimization\SouthTray\SouthTray.exe')) {
        if ($path -and $path -ne $Self -and (Test-Path -LiteralPath $path)) { $found += $path }
    }
    $failed = $null
    $tasks = @(Get-ScheduledTask -TaskPath '\WindowsOptimization\' -ErrorAction SilentlyContinue -ErrorVariable failed)
    if ($failed -and $failed[0].CategoryInfo.Category -ne 'ObjectNotFound') { $found += 'the task folder \WindowsOptimization (not readable)' }
    foreach ($t in $tasks) {
        $runs = ($t.Actions | ForEach-Object { [string]$_.Execute + ' ' + $_.Arguments }) -join ' '
        if ($runs -notmatch '(Nord|South)Tray-(admin|reset)\.exe|Reset-NordVpnService\.ps1') { continue }
        $who = [string]$t.Principal.UserId; $id = $who
        if ($who -notlike 'S-1-*') { try { $id = (New-Object Security.Principal.NTAccount $who).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $id = '' } }
        if ($id -ne $Sid) { $found += ('the Windows account ' + $who) }
    }
    return @($found | Select-Object -Unique)
}
# '1.16.0' for SouthTray-1.16.0.zip; two numbers up to 1.15. '' when it is not a release zip, or a -dev one without -Dev
function Get-ZipVersion([string]$Name, [switch]$Dev) {
    if ($Name -match '^SouthTray-(\d+\.\d+(?:\.\d+)?)(-dev)?\.zip$' -and ($Dev -or -not $Matches[2])) { $Matches[1] } else { '' }
}
# the version Windows shows for the files of a release: always four numbers
function Get-FourPart([string]$Version) { while ($Version.Split('.').Count -lt 4) { $Version += '.0' }; $Version }
# Gives back how the NordVPN app starts (its sign-in task, its option "start minimized"), which SouthTray.exe does for the
# account that runs this. The caller must not hold the lock. '' when nothing is left, else why.
function Invoke-GiveBack([string]$Program) {
    $recorded = Test-Path -Path 'HKCU:\Software\SouthTray'
    $able = (Test-Path -LiteralPath $Program) -and [version](Get-Item -LiteralPath $Program).VersionInfo.FileVersion -ge [version]'1.16'
    if (-not $able) { if ($recorded) { return ($Program + ' is missing or too old to give back how the NordVPN app starts') } else { return '' } }
    $p = Start-Process -FilePath $Program -ArgumentList '--do give-back' -Wait -PassThru
    if ($p.ExitCode) { return 'How the NordVPN app starts was not given back completely; the end of SouthTray.log says why. If the NordVPN app runs, exit it' }
    return ''
}

# The SouthTray processes of this installation. In this sign-in they are ended (the caller holds the lock). Whether one in
# another sign-in is working cannot be seen from here, so its user has to exit it.
function Stop-SouthTray {
    $mine = @(); $others = @()
    foreach ($p in @(Get-Process -Name 'SouthTray', 'NordTray' -ErrorAction SilentlyContinue)) {
        $path = $null; try { $path = $p.Path } catch { }
        if (-not $path -or $path -notin $exe, $oldExe) { continue }
        if ($p.SessionId -eq $session) { $mine += $p } else { $others += $p }
    }
    if ($others.Count) { throw ('SouthTray of this installation runs in ' + $others.Count + ' other sign-in(s): ask those users to exit it. Nothing was changed.') }
    if ($mine.Count) { Stop-Verified $mine; Write-Step ('SouthTray ended (' + $mine.Count + ' instance(s))') }
}

# Removes what is left of an installation from before the new name; a folder or entry that holds something else stays
function Remove-OldInstallation {
    if (Test-Path -LiteralPath $oldShortcut) {
        $to = (New-Object -ComObject WScript.Shell).CreateShortcut($oldShortcut).TargetPath
        if ($to -eq $oldExe) { Remove-Item -LiteralPath $oldShortcut -Force; Write-Step ('removed   ' + $oldShortcut) }
    }
    if (Test-Path -LiteralPath $oldTarget) {
        foreach ($f in $oldOwned) { $p = Join-Path $oldTarget $f; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } }
        $rest = @(Get-ChildItem -LiteralPath $oldTarget -Force)
        if ($rest.Count) { Write-Warn ('kept in ' + $oldTarget + ': ' + (($rest | ForEach-Object { $_.Name }) -join ', ')) }
        else { Remove-Item -LiteralPath $oldTarget -Force; Write-Step ('removed   ' + $oldTarget) }
    }
}
# SouthTray-admin.exe with a switch; shows what it wrote to its log; returns its exit code
function Invoke-Helper([string]$helper, [string]$arguments) {
    $before = (Get-Date).AddSeconds(-1)
    $p = Start-Process -FilePath $helper -ArgumentList $arguments -Wait -PassThru
    if (Test-Path -LiteralPath $setupLog) {
        foreach ($line in Get-Content -LiteralPath $setupLog) {
            $when = [datetime]::MinValue
            if ($line.Length -gt 21 -and [datetime]::TryParseExact($line.Substring(0, 19), 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$when) -and $when -ge $before) { Write-Step $line.Substring(21) }
        }
    }
    return $p.ExitCode
}

# Signed by the pinned certificate, and the signature verified by Windows. '' when it passes, else the reason.
# "Valid" where Windows trusts the certificate. Where it does not - SouthTray's certificate is self-signed, so that is
# most PCs - exactly one other answer passes: CERT_E_UNTRUSTEDROOT (0x800B0109, which PowerShell reports as
# "UnknownError" with that error's text). Windows gives it only after the file's hash matched (a changed file is
# "HashMismatch"). It passes only if the pinned certificate is its own root and an untrusted root is the only problem of
# its chain. Every other answer fails, including any other unknown error. Build-SouthTrayPortable.ps1 and
# tools\Export-SouthTrayPublic.ps1 load this function from here, so the three agree.
function Test-PinnedSignature([string]$file, [string]$pin) {
    $name = Split-Path -Leaf $file
    $s = Get-AuthenticodeSignature -LiteralPath $file
    if (-not $s.SignerCertificate) { return $name + ' is not signed' }
    if ($s.SignerCertificate.Thumbprint -ne $pin) { return $name + ' is signed by another certificate (' + $s.SignerCertificate.Subject + ', ' + $s.SignerCertificate.Thumbprint + ')' }
    if ($s.Status -eq 'Valid') { return '' }
    $why = $name + ': signature ' + $s.Status + ' - ' + $s.StatusMessage
    # the text of 0x800B0109 as this PowerShell reports it (-2146762487 is 0x800B0109 as a signed 32-bit number)
    $untrustedRoot = ([ComponentModel.Win32Exception]::new(-2146762487)).Message.TrimEnd('. ')
    if ($s.Status -notin 'UnknownError', 'NotTrusted' -or ([string]$s.StatusMessage).TrimEnd('. ') -ne $untrustedRoot) { return $why }
    $c = $s.SignerCertificate
    if ($c.Subject -ne $c.Issuer) { return $why }
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    try {
        $chain.ChainPolicy.RevocationMode = 'NoCheck'                 # a self-signed certificate has no revocation list
        [void]$chain.Build($c)
        $flags = @($chain.ChainStatus | ForEach-Object { [string]$_.Status })
        if ($chain.ChainElements.Count -ne 1 -or $flags.Count -ne 1 -or $flags[0] -ne 'UntrustedRoot') { return $why }
    } finally { $chain.Reset() }
    return ''
}
function Test-Signed([string]$file) { Test-PinnedSignature $file $Publisher }

# ---------------------------------------------------------------- removing
if ($Uninstall) {
    Write-Host 'Removing SouthTray'
    $rc = 0
    $live = Get-LiveSession (Join-Path $env:LOCALAPPDATA 'SouthTray')
    if ($live) { throw ('Disconnect OpenVPN in SouthTray first: ' + $live + '. Nothing was changed.') }
    if (-not $sameUser) { Write-Warn ('This runs as ' + $me.Name + '. SouthTray''s entry for starting with Windows, and NordVPN''s own start at sign-in, belong to the user of SouthTray: that user unticks "Start with Windows" in its window before this.') }
    # the tasks stay while somebody else may use them
    $shared = @()
    if (-not $All) { $shared = @(Get-SharedWith $exe $me.User.Value) }
    # the helper gives back what was changed: signed by the pinned certificate, and not one of the older ones
    $refused = @()
    $helper = $null
    foreach ($h in $admin, $taskHelper) {
        if ($shared.Count) { break }
        if ($helper -or -not (Test-Path -LiteralPath $h)) { continue }
        $why = Test-Signed $h
        if (-not $why -and (Get-HelperLevel $h) -lt $SafeLevel) { $why = $h + ' is an older helper' }
        if ($why) { $refused += $why } else { $helper = $h }
    }
    if (-not $helper -and -not $shared.Count) {
        $traces = Get-HelperTraces
        if ($traces -or $refused.Count) {
            throw ('No usable helper is there to give back what SouthTray changed' + $(if ($refused.Count) { ' (' + ($refused -join '; ') + ')' }) + $(if ($traces) { '. Still there: ' + $traces }) +
                '. Install this release once (that renews the helper), then run -Uninstall again. Nothing was changed.')
        }
    }
    $lock = Enter-AppControl
    try {
        Stop-SouthTray
        if ($shared.Count) {
            Write-Warn 'Only this copy is removed. The tasks, their helper and what it keeps changed in NordVPN stay, because they may still be used by:'
            foreach ($s in $shared) { Write-Warn ('  ' + $s) }
            Write-Warn 'Removing the last copy removes them. To remove them now, use -Uninstall -All.'
        }
        if ($helper) {
            $code = Invoke-Helper $helper '--remove-reset'
            if ($code -eq 0) { Write-Step 'tasks removed, NordVPN''s extras given back' }
            elseif ($code -eq 7) { Write-Warn 'Restoration incomplete. Keep the helper, disconnect the VPN and retry removal. Check the setup log for conflicts.'; $rc = 1 }
            else { Write-Warn ('the tasks were NOT removed (exit code ' + $code + '); log: ' + $setupLog + '. Run -Uninstall again.'); $rc = 1 }
        }
        if ($rc) { exit $rc }
        $run = (Get-ItemProperty -Path $runKey -Name 'SouthTray' -ErrorAction SilentlyContinue).SouthTray
        if ($run -is [string] -and $run.Trim().Trim('"') -eq $exe) { Remove-ItemProperty -Path $runKey -Name 'SouthTray'; Write-Step 'SouthTray no longer starts with Windows' }
        # SouthTray.exe takes the lock itself for this
        Exit-AppControl $lock; $lock = $null
        $left = Invoke-GiveBack $exe
        if ($left) { Write-Warn ($left + '. Then run -Uninstall again; the program files stay until then.'); exit 1 }
        $lock = Enter-AppControl
        Stop-SouthTray
        if (Test-Path -LiteralPath $shortcut) {
            $lnkTarget = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut).TargetPath
            if ([string]::Equals($lnkTarget, $exe, [StringComparison]::OrdinalIgnoreCase)) { Remove-Item -LiteralPath $shortcut -Force; Write-Step ('removed   ' + $shortcut) }
            else { Write-Warn ('Start menu entry left: it points at ' + $lnkTarget) }
        }
        # only the files this installer put there
        if (Test-Path -LiteralPath $target) {
            foreach ($f in $owned) { $p = Join-Path $target $f; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force } }
            $rest = @(Get-ChildItem -LiteralPath $target -Force)
            if ($rest.Count) { Write-Warn ('kept in ' + $target + ' (not put there by this installer): ' + (($rest | ForEach-Object { $_.Name }) -join ', ')) }
            else { Remove-Item -LiteralPath $target -Force; Write-Step ('removed   ' + $target) }
        }
        if (Get-Process -Name 'openvpn' -ErrorAction SilentlyContinue) { Write-Step 'openvpn.exe still runs (a VPN connected with OpenVPN): it was left alone.' }
        Write-Step ('Settings and log stay in ' + (Join-Path $env:LOCALAPPDATA 'SouthTray') + ' (of each user). OpenVPN, if SouthTray installed it, stays installed.')
    } finally { Exit-AppControl $lock }
    Write-Host 'Done.'
    exit 0
}

# ---------------------------------------------------------------- installing
Write-Host 'Installing SouthTray'
if ($Zip) {
    $zipItem = Get-Item -LiteralPath $Zip
    if (-not (Get-ZipVersion $zipItem.Name -Dev)) { throw ('Not a SouthTray release zip: ' + $zipItem.Name) }
} else {
    $dist = Join-Path $PSScriptRoot 'dist'
    $folders = @($PSScriptRoot, $dist)
    if (Test-Path -LiteralPath $dist -PathType Container) {
        $folders += @(Get-ChildItem -LiteralPath $dist -Directory | Where-Object { $_.Name -match '^v\d+\.\d+(\.\d+)?$' } | ForEach-Object { $_.FullName })
    }
    $zipItem = $folders | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter 'SouthTray-*.zip' -File -ErrorAction SilentlyContinue } |
        Where-Object { Get-ZipVersion $_.Name } | Sort-Object { [version](Get-FourPart (Get-ZipVersion $_.Name)) } -Descending | Select-Object -First 1
}
if (-not $zipItem) {
    throw 'Release ZIP missing. Verify the download and its published hash before retrying.'
}
$zipVersion = Get-ZipVersion $zipItem.Name -Dev
Write-Step ('release   ' + $zipItem.FullName + '   (SHA-256 ' + (Get-FileHash -LiteralPath $zipItem.FullName -Algorithm SHA256).Hash + ')')

# where the copies of this account used so far live (running in this sign-in, or in the autostart entry): their
# settings are taken over in step 5. Another user's SouthTray is never a source.
$previous = @()
foreach ($p in @(Get-Process -Name 'SouthTray', 'NordTray' -IncludeUserName -ErrorAction SilentlyContinue)) {
    if ($p.SessionId -ne $session -or $p.UserName -ne $me.Name) { continue }
    try { $previous += $p.Path } catch { }
}
# (no autostart value is normal on a new PC: $null must not reach .Trim())
$runValue = (Get-ItemProperty -Path $runKey -Name 'SouthTray' -ErrorAction SilentlyContinue).SouthTray
if ($runValue -is [string] -and $runValue.Trim().Length -gt 0) { $previous += $runValue.Trim().Trim('"') }
$oldRunValue = (Get-ItemProperty -Path $runKey -Name 'NordTray' -ErrorAction SilentlyContinue).NordTray
if ($oldRunValue -is [string] -and $oldRunValue.Trim().Length -gt 0) { $previous += $oldRunValue.Trim().Trim('"') }
$previous = @($previous | Where-Object { $_ -and (Split-Path -Parent $_).TrimEnd('\') -ne $target } | Select-Object -Unique)

# 2. unpacked into a new folder of its own, and checked there
$staging = Join-Path $env:ProgramFiles ('SouthTray.new-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
Add-Type -AssemblyName System.IO.Compression.FileSystem
$lock = $null
try {
    [void][IO.Directory]::CreateDirectory($staging)
    $archive = [IO.Compression.ZipFile]::OpenRead($zipItem.FullName)
    try {
        $seen = @{}
        foreach ($entry in $archive.Entries) {
            # only the known files, each once, and only at the top of the zip
            if ($entry.FullName -notin $owned) { throw ('The zip holds a file that does not belong to a SouthTray release: ' + $entry.FullName + ' - nothing installed') }
            if ($seen.ContainsKey($entry.FullName)) { throw ('The zip holds ' + $entry.FullName + ' twice - nothing installed') }
            $seen[$entry.FullName] = $true
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $staging $entry.FullName), $false)
        }
    } finally { $archive.Dispose() }
    foreach ($f in $required) { if (-not (Test-Path -LiteralPath (Join-Path $staging $f))) { throw ('Not in the zip, or taken away by an antivirus program: ' + $f + ' - nothing installed') } }
    # what is checked below is what is installed: these bytes, and nothing that appears or disappears meanwhile
    $hashes = [ordered]@{}
    foreach ($f in $owned) { $p = Join-Path $staging $f; if (Test-Path -LiteralPath $p) { $hashes[$f] = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } }
    $problems = @()
    foreach ($f in $required) { $why = Test-Signed (Join-Path $staging $f); if ($why) { $problems += $why } }
    if (-not $problems.Count) {
        $catalog = Test-FileCatalog -Path $staging -CatalogFilePath (Join-Path $staging 'SouthTray.cat') -FilesToSkip 'SouthTray.cat'
        if ("$catalog" -ne 'Valid') { $problems += 'the catalog does not match the files (' + $catalog + ')' }
    }
    foreach ($f in 'SouthTray.exe', 'SouthTray-admin.exe') {
        $v = (Get-Item -LiteralPath (Join-Path $staging $f)).VersionInfo.FileVersion
        if ($v -ne (Get-FourPart $zipVersion)) { $problems += ($f + ' is version ' + $v + ', not ' + $zipVersion) }
    }
    if ($problems.Count) { throw ('The release did not pass the checks - nothing installed, its helper not started: ' + ($problems -join '; ')) }
    Write-Step ('Verified the catalog and signatures of ' + $Publisher + ', version ' + $zipVersion)

    # 3. the checked files in place of the old ones; the old ones come back if that fails
    $restart = $sameUser -and ($previous -contains $oldExe -or (Get-Process -Name SouthTray -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session -and $_.Path -eq $exe }))
    $live = Get-LiveSession (Join-Path $env:LOCALAPPDATA 'NordTray')
    if ($live) { throw ('The copy from before the new name still has a connection. Disconnect it there first: ' + $live + '. Nothing was changed.') }
    $lock = Enter-AppControl
    try {
        Stop-SouthTray
        Install-VerifiedFiles $target $staging $hashes
    }
    catch {
        Exit-AppControl $lock; $lock = $null
        if ($restart -and $_.Exception.Message -notmatch 'Incomplete rollback' -and (Test-Path -LiteralPath $exe)) {
            Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"' + $exe + '"')
        }
        throw
    }
    Write-Step ('installed ' + $target + '   (version ' + (Get-Item -LiteralPath $exe).VersionInfo.FileVersion + ')')
} finally {
    Exit-AppControl $lock
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
}

$elsewhere = @(Get-Process -Name 'SouthTray', 'NordTray' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session -and $_.Path -ne $exe })
if ($elsewhere.Count) { Write-Warn ('Another copy of SouthTray runs. Exit it, then start this one: only one runs at a time. ' + (($elsewhere | ForEach-Object { $_.Path }) -join ', ')) }
$missing = @()                                 # what was left out or failed: said again at the end, exit code 3
$start = $sameUser
if ($sameUser) {
    # 4. the reset task and the extras task, for this account, with the checked helper of this installation. NordVPN itself
    #    is not changed here: SouthTray applies its extras choice (by default: updater and analytics off) through the task.
    $code = Invoke-Helper $admin ('--setup-reset ' + $me.User.Value + ' --with-extras')
    if ($code -ne 0) { $missing += $(if ($code -eq 6) { 'the extras task' } else { 'the reset task' }) }
    if ($code -eq 0) { Write-Step 'reset task and extras task set up' }
    elseif ($code -eq 5) { Write-Warn 'a task "\WindowsOptimization\Reset NordVPN connection" exists that SouthTray did not set up, or set up for another Windows account: left alone. Remove it there or in Task Scheduler, then "Set up reset" in SouthTray''s window.' }
    elseif ($code -eq 6) { Write-Warn 'reset task set up; a task "\WindowsOptimization\SouthTray extras" exists that SouthTray did not set up, or set up for another Windows account: left alone. Remove it there or in Task Scheduler; SouthTray asks for the extras task again.' }
    else { Write-Warn ('the reset task was NOT set up (log: ' + $setupLog + '). SouthTray works, but cannot repair a stuck VPN: "Set up reset" in its window.') }
    # 5. the settings of the copy of this account used so far, if this account has none here yet: a portable copy keeps
    #    them next to its exe, an installed copy (Install-SouthTrayDev.ps1) in %LOCALAPPDATA%\WindowsOptimization\SouthTray.
    # Copy preferences only. Session ownership stays with the originating copy.
    $home_ = Join-Path $env:LOCALAPPDATA 'SouthTray'
    $candidates = @($previous | ForEach-Object { Split-Path -Parent $_ }) + @('NordTray', 'WindowsOptimization\SouthTray', 'WindowsOptimization\NordTray' | ForEach-Object { Join-Path $env:LOCALAPPDATA $_ })
    $old = $candidates | Where-Object { $_.TrimEnd('\') -ne $home_ -and (Test-Path -LiteralPath (Join-Path $_ 'settings.txt')) } | Select-Object -First 1
    if ((Test-Path -LiteralPath (Join-Path $home_ 'settings.txt'))) { Write-Step ('settings: kept those in ' + $home_) }
    elseif ($old) {
        try {
            Copy-Preferences $old $home_
            if (Get-LiveSession $old) { Write-Warn '  An OpenVPN connection of that copy still runs. It stays with that copy: disconnect it there.' }
            Write-Step ('settings taken over from ' + $old + ' (client, location, options, OpenVPN credentials)')
            Write-Step ('  That copy is no longer started: delete its folder by hand once the new one works. Not with its own')
            Write-Step ('  removal: up to version 1.15 that also removes the reset task this copy uses.')
        } catch {
            # started now, SouthTray would write default settings, and the old ones would never be taken over
            $missing += 'the settings of the older copy'; $start = $false
            Write-Warn ('the settings were NOT taken over from ' + $old + ': ' + $_.Exception.Message + '. SouthTray is not started. Run the installer again.')
        }
    }
    # read again: it may have changed since the start of this script
    $runNow = [string](Get-ItemProperty -Path $runKey -Name 'SouthTray' -ErrorAction SilentlyContinue).SouthTray
    $runNow = $runNow.Trim().Trim('"')
    if (-not $NoAutostart) {
        if ($start) {
            if (-not (Test-Path -LiteralPath $runKey)) { [void](New-Item -Path $runKey -Force) }
            Set-ItemProperty -Path $runKey -Name 'SouthTray' -Value ('"' + $exe + '"'); Write-Step 'SouthTray starts with Windows'
        }
    } elseif ($runNow -and ($runNow -eq $exe -or $previous -contains $runNow)) {
        # an entry that would start this installation, or the superseded copy
        Remove-ItemProperty -Path $runKey -Name 'SouthTray'; Write-Step ('the autostart entry is removed (-NoAutostart): ' + $runNow)
    }
    if ($start -and $oldRunValue -and (Get-ItemProperty -Path $runKey -Name 'NordTray' -ErrorAction SilentlyContinue).NordTray -eq $oldRunValue) { Remove-ItemProperty -Path $runKey -Name 'NordTray'; Write-Step ('the autostart entry from before the new name is removed: ' + $oldRunValue) }
} else {
    Write-Warn ('This runs as ' + $me.Name + ', but ' + $(if ($console) { $console + ' is signed in' } else { 'the signed-in user is not known' }) + ': reset task and autostart are left to that user')
    Write-Warn '("Set up reset" and "Start with Windows" in SouthTray''s window).'
    $missing += 'reset task and autostart (left to the signed-in user)'
}

# 7. the installation from before the new name: only when everything it had is in the new place
if (-not $missing.Count) { Remove-OldInstallation }
elseif (Test-Path -LiteralPath $oldTarget) { Write-Warn ('kept, because not everything is done: ' + $oldTarget) }

# 6. Start menu
$ws = New-Object -ComObject WScript.Shell
$lnk = $ws.CreateShortcut($shortcut)
$lnk.TargetPath = $exe; $lnk.WorkingDirectory = $target; $lnk.Description = 'SouthTray: VPN state, connect, Meshnet'
$lnk.Save()
Write-Step ('Start menu: ' + $shortcut)

# started through Explorer, so that it runs with normal rights and not with the administrator rights of this PowerShell
if ($start) { Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"' + $exe + '"'); Write-Step 'SouthTray started: look for the shield in the notification area' }
if ($missing.Count) { Write-Warn ('Installed, but not everything is done: ' + ($missing -join ', ') + '. See above.'); exit 3 }
Write-Host 'Done.'
exit 0
