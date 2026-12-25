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
      3. ends the SouthTray of this installation that runs in this sign-in (if another user runs it: stops, unless
         -Force), and swaps the checked files in. If that fails, the files from before come back.
      4. sets up the tasks "\WindowsOptimization\Reset NordVPN connection" and "\WindowsOptimization\SouthTray extras"
         (SouthTray-admin.exe --setup-reset <sid> --with-extras). The installer changes nothing in NordVPN itself; SouthTray
         keeps NordVPN's updater and its analytics off by default (tick them in its window to leave them alone).
      5. for the account that runs this: takes over the settings of an older copy of this account (a running
         OpenVPN connection of it as well), starts SouthTray with Windows (-NoAutostart: not; an entry of an older
         copy is then removed), and starts it (without administrator rights)
      6. a Start menu entry "SouthTray" for all users
      7. an installation from before the new name (NordTray up to 1.10, in C:\Program Files\NordVPNTray) is replaced: its
   settings, tasks and autostart entry are taken over. Its program files and Start menu entry are removed.

    SouthTray keeps its settings and log in %LOCALAPPDATA%\SouthTray of each user.
    If the administrator account differs from the signed-in user, step 5 is left out: that user then
    ticks "Start with Windows" in SouthTray's window.

    -Uninstall: SouthTray-admin.exe --remove-reset gives back what SouthTray changed in NordVPN (services, data
    consent, switches, protocol) and removes the tasks; then the files this installer put there, the autostart entry
   pointing at it and the Start menu entry. Settings and logs in %LOCALAPPDATA%\SouthTray stay.
    If NordVPN's settings cannot be given back now (only while its VPN is off), it says so and ends with exit
    code 1. Keep the current installation and retry once the VPN is disconnected.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1
    powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1 -Zip .\SouthTray-1.13.zip
    powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1 -Uninstall
#>
[CmdletBinding()]
param([switch]$Uninstall, [switch]$NoDefender, [switch]$NoAutostart, [switch]$Force, [string]$Zip)
$ErrorActionPreference = 'Stop'
# The certificate SouthTray's releases are signed with (thumbprint of SouthTray-codesign.cer). Build-SouthTrayPortable.ps1
# refuses to build when this differs from the certificate it signs with.
$Publisher  = '1D8A831147458D1D44F0F8A7726526E79EDA1354'
$target     = Join-Path $env:ProgramFiles 'SouthTray'
$exe        = Join-Path $target 'SouthTray.exe'
$admin      = Join-Path $target 'SouthTray-admin.exe'
$taskHelper = Join-Path $env:ProgramFiles 'WindowsOptimization\SouthTray-admin.exe'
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

# A backup and a placement are separate operations. Untouched files have no undo entry.
function Install-VerifiedFiles([string]$Destination, [string]$Source, [string[]]$Names) {
    [void][IO.Directory]::CreateDirectory($Destination)
    $backupDir = Join-Path $Destination ('.rollback-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($backupDir)
    $undo = New-Object System.Collections.Stack
    try {
        foreach ($name in $Names) {
            $path = Join-Path $Destination $name
            $incoming = Join-Path $Source $name
            if (Test-Path -LiteralPath $path) {
                if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Expected a file at $path" }
                $original = Join-Path $backupDir $name
                $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
                Move-Item -LiteralPath $path -Destination $original
                $undo.Push(@{ Path = $path; Original = $original; Hash = $hash })
            }
            if (Test-Path -LiteralPath $incoming -PathType Leaf) {
                Move-Item -LiteralPath $incoming -Destination $path
                $undo.Push(@{ Path = $path })
            }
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

# The SouthTray processes of this installation: in this sign-in (ended), and in others (only with -Force)
function Stop-SouthTray {
    $mine = @(); $others = @()
    foreach ($p in @(Get-Process -Name 'SouthTray', 'NordTray' -ErrorAction SilentlyContinue)) {
        $path = $null; try { $path = $p.Path } catch { }
        if (-not $path -or $path -notin $exe, $oldExe) { continue }
        if ($p.SessionId -eq $session) { $mine += $p } else { $others += $p }
    }
    if ($others.Count -and -not $Force) { throw ('SouthTray of this installation runs in ' + $others.Count + ' other sign-in(s): ask those users to exit it (or -Force ends it there too).') }
    $all = @($mine + $others)
    if ($all.Count) { $all | Stop-Process -Force; Start-Sleep -Milliseconds 800; Write-Step ('SouthTray ended (' + $all.Count + ' instance(s))') }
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
    Stop-SouthTray
    $helper = @($admin, $taskHelper) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($helper) {
        $code = Invoke-Helper $helper '--remove-reset'
        if ($code -eq 0) { Write-Step 'tasks removed, NordVPN''s extras given back' }
        elseif ($code -eq 7) { Write-Warn 'Restoration incomplete. Keep the helper, disconnect the VPN and retry removal. Check the setup log for conflicts.'; $rc = 1 }
        else { Write-Warn ('the tasks were NOT removed (exit code ' + $code + '); log: ' + $setupLog + '. Run -Uninstall again.'); $rc = 1 }
    }
    if ($rc) { exit $rc }
    $run = (Get-ItemProperty -Path $runKey -Name 'SouthTray' -ErrorAction SilentlyContinue).SouthTray
    if ($run -is [string] -and $run.Trim().Trim('"') -eq $exe) { Remove-ItemProperty -Path $runKey -Name 'SouthTray'; Write-Step 'SouthTray no longer starts with Windows' }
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
    Write-Host $(if ($rc -eq 0) { 'Done.' } else { 'Done, but not everything (see above).' })
    exit $rc
}

# ---------------------------------------------------------------- installing
Write-Host 'Installing SouthTray'
if ($Zip) {
    $zipItem = Get-Item -LiteralPath $Zip
    if ($zipItem.Name -notmatch '^SouthTray-(\d+)\.(\d+)(-dev)?\.zip$') { throw ('Not a SouthTray release zip: ' + $zipItem.Name) }
} else {
    $dist = Join-Path $PSScriptRoot 'dist'
    $folders = @($PSScriptRoot, $dist)
    if (Test-Path -LiteralPath $dist -PathType Container) {
        $folders += @(Get-ChildItem -LiteralPath $dist -Directory | Where-Object { $_.Name -match '^v\d+\.\d+$' } | ForEach-Object { $_.FullName })
    }
    $zipItem = $folders | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter 'SouthTray-*.zip' -File -ErrorAction SilentlyContinue } |
        Where-Object { $_.Name -match '^SouthTray-(\d+)\.(\d+)\.zip$' } | Sort-Object { [version]($_.BaseName.Substring('SouthTray-'.Length)) } -Descending | Select-Object -First 1
}
if (-not $zipItem) {
    throw 'Release ZIP missing. Verify the download and its published hash before retrying.'
}
$zipVersion = [regex]::Match($zipItem.Name, '^SouthTray-(\d+\.\d+)').Groups[1].Value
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
    $problems = @()
    foreach ($f in $required) { $why = Test-Signed (Join-Path $staging $f); if ($why) { $problems += $why } }
    if (-not $problems.Count) {
        $catalog = Test-FileCatalog -Path $staging -CatalogFilePath (Join-Path $staging 'SouthTray.cat') -FilesToSkip 'SouthTray.cat'
        if ("$catalog" -ne 'Valid') { $problems += 'the catalog does not match the files (' + $catalog + ')' }
    }
    foreach ($f in 'SouthTray.exe', 'SouthTray-admin.exe') {
        $v = (Get-Item -LiteralPath (Join-Path $staging $f)).VersionInfo.FileVersion
        if ($v -ne ($zipVersion + '.0.0')) { $problems += ($f + ' is version ' + $v + ', not ' + $zipVersion) }
    }
    if ($problems.Count) { throw ('The release did not pass the checks - nothing installed, its helper not started: ' + ($problems -join '; ')) }
    Write-Step ('Verified the catalog and signatures of ' + $Publisher + ', version ' + $zipVersion)

    # 3. the checked files in place of the old ones; the old ones come back if that fails
    $restart = $sameUser -and ($previous -contains $oldExe -or (Get-Process -Name SouthTray -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session -and $_.Path -eq $exe }))
    Stop-SouthTray
    try { Install-VerifiedFiles $target $staging $owned }
    catch {
        if ($restart -and $_.Exception.Data['RolledBack'] -and (Test-Path -LiteralPath $exe)) {
            Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"' + $exe + '"')
        }
        throw
    }
    Write-Step ('installed ' + $target + '   (version ' + (Get-Item -LiteralPath $exe).VersionInfo.FileVersion + ')')
} finally {
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($sameUser) {
    # 4. the reset task and the extras task, for this account, with the checked helper of this installation. NordVPN itself
    #    is not changed here: SouthTray applies its extras choice (by default: updater and analytics off) through the task.
    $code = Invoke-Helper $admin ('--setup-reset ' + $me.User.Value + ' --with-extras')
    if ($code -eq 0) { Write-Step 'reset task and extras task set up' }
    elseif ($code -eq 5) { Write-Warn 'a task "\WindowsOptimization\Reset NordVPN connection" exists that SouthTray did not set up: left alone. Remove it in Task Scheduler, then "Set up reset" in SouthTray''s window.' }
    elseif ($code -eq 6) { Write-Warn 'reset task set up; a task "\WindowsOptimization\SouthTray extras" exists that SouthTray did not set up: left alone. Remove it in Task Scheduler; SouthTray asks for the extras task again.' }
    else { Write-Warn ('the reset task was NOT set up (log: ' + $setupLog + '). SouthTray works, but cannot repair a stuck VPN: "Set up reset" in its window.') }
    # 5. the settings of the copy of this account used so far, if this account has none here yet: a portable copy keeps
    #    them next to its exe, an installed copy (Install-SouthTrayDev.ps1) in %LOCALAPPDATA%\WindowsOptimization\SouthTray.
    # Copy preferences only. Session ownership stays with the originating copy.
    $home_ = Join-Path $env:LOCALAPPDATA 'SouthTray'
    $candidates = @($previous | ForEach-Object { Split-Path -Parent $_ }) + @('NordTray', 'WindowsOptimization\SouthTray', 'WindowsOptimization\NordTray' | ForEach-Object { Join-Path $env:LOCALAPPDATA $_ })
    $old = $candidates | Where-Object { $_.TrimEnd('\') -ne $home_ -and (Test-Path -LiteralPath (Join-Path $_ 'settings.txt')) } | Select-Object -First 1
    if ((Test-Path -LiteralPath (Join-Path $home_ 'settings.txt'))) { Write-Step ('settings: kept those in ' + $home_) }
    elseif ($old) {
        [void][IO.Directory]::CreateDirectory($home_)
        Copy-Item -LiteralPath (Join-Path $old 'settings.txt') -Destination $home_
        if (Test-Path -LiteralPath (Join-Path $old 'bypass-networks.txt')) { Copy-Item -LiteralPath (Join-Path $old 'bypass-networks.txt') -Destination $home_ }
        if (Test-Path -LiteralPath (Join-Path $old 'openvpn\session.dat')) {
            Write-Step '  Previous OpenVPN session left with its original copy. Disconnect there before switching.'
        }
        Write-Step ('settings taken over from ' + $old + ' (client, location, options, OpenVPN credentials)')
        Write-Step ('  That copy is no longer started: delete its folder by hand once the new one works. Not with its')
        Write-Step ('  --uninstall or Install-SouthTrayDev.ps1 -Uninstall: those would also remove the reset task this copy uses.')
    }
    if (-not $NoAutostart) {
        if (-not (Test-Path -LiteralPath $runKey)) { [void](New-Item -Path $runKey -Force) }
        Set-ItemProperty -Path $runKey -Name 'SouthTray' -Value ('"' + $exe + '"'); Write-Step 'SouthTray starts with Windows'
    } elseif ($runValue -is [string] -and $previous -contains $runValue.Trim().Trim('"')) {
        # an entry that would start the superseded copy
        Remove-ItemProperty -Path $runKey -Name 'SouthTray'; Write-Step ('the autostart entry of the older copy is removed (-NoAutostart): ' + $runValue)
    }
    if ($oldRunValue) { Remove-ItemProperty -Path $runKey -Name 'NordTray'; Write-Step ('the autostart entry from before the new name is removed: ' + $oldRunValue) }
} else {
    Write-Warn ('This runs as ' + $me.Name + ', but ' + $(if ($console) { $console + ' is signed in' } else { 'the signed-in user is not known' }) + ': reset task and autostart are left to that user')
    Write-Warn '("Set up reset" and "Start with Windows" in SouthTray''s window).'
}

# 7. the installation from before the new name
Remove-OldInstallation

# 6. Start menu
$ws = New-Object -ComObject WScript.Shell
$lnk = $ws.CreateShortcut($shortcut)
$lnk.TargetPath = $exe; $lnk.WorkingDirectory = $target; $lnk.Description = 'SouthTray: VPN state, connect, Meshnet'
$lnk.Save()
Write-Step ('Start menu: ' + $shortcut)

# started through Explorer, so that it runs with normal rights and not with the administrator rights of this PowerShell
if ($sameUser) { Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"' + $exe + '"'); Write-Step 'SouthTray started: look for the shield in the notification area' }
Write-Host 'Done.'
exit 0
