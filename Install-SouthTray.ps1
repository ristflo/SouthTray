#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs SouthTray into C:\Program Files\SouthTray and adds Windows Defender exclusions for it.
    Run it from a PowerShell started as administrator.

.DESCRIPTION
    For a PC whose Defender you manage yourself. On a PC whose Defender is managed by an organisation (joined
    to a domain or to Entra ID, or with Defender exclusions set by policy) it adds no exclusions unless -Force
    is given: there they have to come from IT, and a local change may be against the rules or be overwritten.

    It comes next to the release zip SouthTray-<version>.zip, not in it: do not unpack the zip yourself.

    What it does:
      1. Windows Defender, first, before any SouthTray file is written: excludes exactly these files (not the folder)
            C:\Program Files\SouthTray\SouthTray.exe
            C:\Program Files\SouthTray\SouthTray-admin.exe
            C:\Program Files\WindowsOptimization\SouthTray-admin.exe   (the copy the reset task runs)
         also from the attack surface reduction rules, if any of them is switched on.
      2. unpacks the zip into a new folder next to the installation (only administrators can write there) and checks
         it before anything else happens: exactly one SouthTray.exe, SouthTray-admin.exe and SouthTray.cat, nothing
         unknown; SouthTray.cat (the signed list of the release's hashes) and both exes signed by SouthTray's
         certificate (pinned below: $Publisher), signatures intact, the catalog valid for the files, both exes of the
         zip's version. A zip that fails any check changes nothing and its helper never runs. While the zip and the
         new files are read, they are excluded from Defender too (only for that moment): Defender scans an archive
         when it is opened and would otherwise take it away.
         Source: the newest SouthTray-<version>.zip next to this script or in dist\ (the project folder), or -Zip.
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
         settings, tasks and autostart entry are taken over (steps 4 and 5); its files, Start menu entry and Defender
         exclusions are removed

    SouthTray keeps its settings and log in %LOCALAPPDATA%\SouthTray of each user.
    If the administrator account differs from the signed-in user, step 5 is left out: that user then
    ticks "Start with Windows" in SouthTray's window.

    -Uninstall: SouthTray-admin.exe --remove-reset gives back what SouthTray changed in NordVPN (services, data
    consent, switches, protocol) and removes the tasks; then the files this installer put there, the autostart entry
    pointing at it, the Start menu entry and the exclusions. Settings and logs in %LOCALAPPDATA%\SouthTray stay.
    If NordVPN's settings cannot be given back now (only while its VPN is off), it says so and ends with exit
    code 1: run it again later. -NoDefender leaves Defender alone in both directions.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1
    powershell -ExecutionPolicy Bypass -File .\Install-SouthTray.ps1 -Zip .\SouthTray-1.11-dev.zip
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
$oldExcluded = @($oldExe, (Join-Path $oldTarget 'NordTray-admin.exe'), (Join-Path $env:ProgramFiles 'WindowsOptimization\NordTray-admin.exe'))
$oldOwned    = @('NordTray.exe', 'NordTray-admin.exe', 'NordTray.cat', 'README.txt', 'NordTray-codesign.cer', 'bypass-networks-default.txt')
$runKey     = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$excluded   = @($exe, $admin, $taskHelper)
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

# May Defender be changed here?
function Test-Defender {
    if ($NoDefender) { Write-Step 'Defender: left alone (-NoDefender)'; return $false }
    if (-not (Get-Command Add-MpPreference -ErrorAction SilentlyContinue)) { Write-Warn 'Defender: its PowerShell commands are missing - nothing changed'; return $false }
    try { $status = Get-MpComputerStatus } catch { Write-Warn 'Defender: not running (another antivirus program?) - nothing changed'; return $false }
    if (-not $status.AntivirusEnabled) { Write-Warn 'Defender: its antivirus is switched off (another antivirus program?) - nothing changed'; return $false }
    $why = @()
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $why += 'joined to a domain' }
    if ((& "$env:SystemRoot\System32\dsregcmd.exe" /status 2>$null) -match 'AzureAdJoined\s*:\s*YES') { $why += 'joined to Entra ID' }
    if (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions') { $why += 'Defender exclusions are set by policy' }
    if ($why.Count -and -not $Force) {
        Write-Warn ('Defender: NOT changed - this PC is managed (' + ($why -join ', ') + '). Exclusions have to come from its IT;')
        Write-Warn '          -Force changes it anyway, if you are allowed to.'
        return $false
    }
    return $true
}
function Test-AsrOn {
    $actions = @((Get-MpPreference).AttackSurfaceReductionRules_Actions)
    return [bool]($actions | Where-Object { $_ -eq 1 -or $_ -eq 6 })      # 1 block, 6 warn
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
# the exclusions of files that are gone; the old helper's stays while that file is there (its task still runs it)
function Remove-OldExclusions {
    $gone = @($oldExcluded | Where-Object { -not (Test-Path -LiteralPath $_) })
    $now = @((Get-MpPreference).ExclusionPath); $asr = @((Get-MpPreference).AttackSurfaceReductionOnlyExclusions)
    foreach ($f in $gone) {
        if ($now -contains $f) { Remove-MpPreference -ExclusionPath $f; Write-Step ('Defender: exclusion removed   ' + $f) }
        if ($asr -contains $f) { Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $f }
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

# signed by SouthTray's certificate, signature intact ("Valid" where the certificate is trusted; "UnknownError" or
# "NotTrusted" where its self-signed root is not - the hash is checked either way; "HashMismatch" or "NotSigned" fail)
function Test-Signed([string]$file) {
    $s = Get-AuthenticodeSignature -FilePath $file
    if (-not $s.SignerCertificate) { return (Split-Path -Leaf $file) + ' is not signed' }
    if ($s.SignerCertificate.Thumbprint -ne $Publisher) { return (Split-Path -Leaf $file) + ' is signed by another certificate (' + $s.SignerCertificate.Subject + ', ' + $s.SignerCertificate.Thumbprint + ')' }
    if ($s.Status -notin 'Valid', 'UnknownError', 'NotTrusted') { return (Split-Path -Leaf $file) + ': signature ' + $s.Status + ' - ' + $s.StatusMessage }
    return ''
}

# ---------------------------------------------------------------- removing
if ($Uninstall) {
    Write-Host 'Removing SouthTray'
    $rc = 0
    Stop-SouthTray
    $helper = @($admin, $taskHelper) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($helper) {
        $code = Invoke-Helper $helper '--remove-reset'
        if ($code -eq 0) { Write-Step 'tasks removed, NordVPN''s extras given back' }
        elseif ($code -eq 7) { Write-Warn 'tasks removed, but NordVPN''s settings could not all be given back now (only while its VPN is off): disconnect and run -Uninstall again'; $rc = 1 }
        else { Write-Warn ('the tasks were NOT removed (exit code ' + $code + '); log: ' + $setupLog + '. Run -Uninstall again.'); $rc = 1 }
    }
    if (Test-Defender) {
        $now = @((Get-MpPreference).ExclusionPath)
        foreach ($f in $excluded) { if ($now -contains $f) { Remove-MpPreference -ExclusionPath $f; Write-Step ('Defender: exclusion removed   ' + $f) } }
        $asr = @((Get-MpPreference).AttackSurfaceReductionOnlyExclusions)
        foreach ($f in $excluded) { if ($asr -contains $f) { Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $f } }
        Remove-OldExclusions
    }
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
    # the newest release zip: SouthTray-<major>.<minor>.zip next to this script, or in dist\ (the project folder)
    $zipItem = @($PSScriptRoot, (Join-Path $PSScriptRoot 'dist')) | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter 'SouthTray-*.zip' -File -ErrorAction SilentlyContinue } |
        Where-Object { $_.Name -match '^SouthTray-(\d+)\.(\d+)\.zip$' } | Sort-Object { [version]($_.BaseName.Substring('SouthTray-'.Length)) } -Descending | Select-Object -First 1
}
if (-not $zipItem) {
    throw ('No SouthTray-<version>.zip next to this script (' + $PSScriptRoot + '). If it was there before, Defender may have taken it: ' +
           'Windows Security > Virus & threat protection > Protection history > the entry > Actions > Allow on device, then run this again.')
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

# 1. Defender, before any file is written
$defender = Test-Defender
if ($defender) {
    foreach ($f in $excluded) { Add-MpPreference -ExclusionPath $f }
    $now = @((Get-MpPreference).ExclusionPath)
    foreach ($f in $excluded) { if ($now -contains $f) { Write-Step ('Defender: excluded   ' + $f) } else { Write-Warn ('Defender: exclusion NOT in effect (Tamper Protection or a policy?)   ' + $f) } }
    if (Test-AsrOn) {
        foreach ($f in $excluded) { Add-MpPreference -AttackSurfaceReductionOnlyExclusions $f }
        Write-Step 'Defender: also excluded from the attack surface reduction rules'
    }
}

# 2. unpacked into a new folder of its own, and checked there
$staging = Join-Path $env:ProgramFiles ('SouthTray.new-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$temporary = @($zipItem.FullName) + @($owned | ForEach-Object { Join-Path $staging $_ })
Add-Type -AssemblyName System.IO.Compression.FileSystem
if ($defender) { foreach ($f in $temporary) { Add-MpPreference -ExclusionPath $f } }
$backup = @{}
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
    $sig = Get-AuthenticodeSignature -FilePath (Join-Path $staging 'SouthTray.exe')
    Write-Step ('checked   catalog and signatures of ' + $Publisher + ' (' + $sig.SignerCertificate.GetNameInfo('SimpleName', $false) + $(if ($sig.Status -eq 'Valid') { ', trusted here' } else { ', certificate not trusted here' }) + '), version ' + $zipVersion)

    # 3. the checked files in place of the old ones; the old ones come back if that fails
    Stop-SouthTray
    [void][IO.Directory]::CreateDirectory($target)
    try {
        foreach ($f in $owned) {
            $old = Join-Path $target $f; $new = Join-Path $staging $f
            if (Test-Path -LiteralPath $old) { $keep = $old + '.previous'; if (Test-Path -LiteralPath $keep) { Remove-Item -LiteralPath $keep -Force }; Move-Item -LiteralPath $old -Destination $keep; $backup[$old] = $keep }
            if (Test-Path -LiteralPath $new) { Move-Item -LiteralPath $new -Destination $old }
        }
    } catch {
        foreach ($f in $owned) { $p = Join-Path $target $f; if (-not $backup.ContainsKey($p) -and (Test-Path -LiteralPath $p)) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } }
        foreach ($k in $backup.Keys) { if (Test-Path -LiteralPath $k) { Remove-Item -LiteralPath $k -Force -ErrorAction SilentlyContinue }; Move-Item -LiteralPath $backup[$k] -Destination $k -Force }
        throw ('Installing the files failed (' + $_.Exception.Message + '): the installation from before is back.')
    }
    foreach ($k in $backup.Values) { Remove-Item -LiteralPath $k -Force -ErrorAction SilentlyContinue }
    Write-Step ('installed ' + $target + '   (version ' + (Get-Item -LiteralPath $exe).VersionInfo.FileVersion + ')')
} finally {
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
    if ($defender) { foreach ($f in $temporary) { Remove-MpPreference -ExclusionPath $f -ErrorAction SilentlyContinue } }
}
if ($defender) {
    $quarantined = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { ($_.Resources -join ' ') -match 'SouthTray|NordTray' })
    if ($quarantined.Count) { Write-Warn 'Defender has detected SouthTray before (Windows Security > Protection history); the installed files are excluded now.' }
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
    #    The preferences (settings.txt, with the encrypted OpenVPN credentials; bypass-networks.txt) - and a running OpenVPN connection of
    #    that copy (its session record and config), so that the new copy knows it; not its logs.
    $home_ = Join-Path $env:LOCALAPPDATA 'SouthTray'
    $candidates = @($previous | ForEach-Object { Split-Path -Parent $_ }) + @('NordTray', 'WindowsOptimization\SouthTray', 'WindowsOptimization\NordTray' | ForEach-Object { Join-Path $env:LOCALAPPDATA $_ })
    $old = $candidates | Where-Object { $_.TrimEnd('\') -ne $home_ -and (Test-Path -LiteralPath (Join-Path $_ 'settings.txt')) } | Select-Object -First 1
    if ((Test-Path -LiteralPath (Join-Path $home_ 'settings.txt'))) { Write-Step ('settings: kept those in ' + $home_) }
    elseif ($old) {
        [void][IO.Directory]::CreateDirectory($home_)
        Copy-Item -LiteralPath (Join-Path $old 'settings.txt') -Destination $home_
        if (Test-Path -LiteralPath (Join-Path $old 'bypass-networks.txt')) { Copy-Item -LiteralPath (Join-Path $old 'bypass-networks.txt') -Destination $home_ }
        $session_ = Join-Path $old 'openvpn\session.dat'
        if (Test-Path -LiteralPath $session_) {
            $ovpnPid = 0; [void][int]::TryParse(@(Get-Content -LiteralPath $session_)[0], [ref]$ovpnPid)
            $ovpn = Get-Process -Id $ovpnPid -IncludeUserName -ErrorAction SilentlyContinue
            if ($ovpn -and $ovpn.ProcessName -eq 'openvpn' -and $ovpn.UserName -eq $me.Name) {
                [void][IO.Directory]::CreateDirectory((Join-Path $home_ 'openvpn'))
                foreach ($f in 'session.dat', 'southtray.ovpn', 'nordtray.ovpn') { if (Test-Path -LiteralPath (Join-Path $old ('openvpn\' + $f))) { Copy-Item -LiteralPath (Join-Path $old ('openvpn\' + $f)) -Destination (Join-Path $home_ 'openvpn') } }
                Write-Step '  the running OpenVPN connection of that copy is handed over'
            }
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
if ($defender) { Remove-OldExclusions }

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
