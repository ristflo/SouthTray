<#
.SYNOPSIS
    Runs the developer copy of SouthTray from the project folder: copies the newest build into run\ and starts it.

.DESCRIPTION
    run\ (next to this script, not in git) holds the developer copy: SouthTray.exe, SouthTray-admin.exe, and its
    settings.txt, SouthTray.log and openvpn\ stay there across builds.

    1. builds first (a developer build) when -Build is given, or when the build of the current version is missing
       or its fingerprint differs from the current inputs or outputs
    2. waits until no SouthTray of this sign-in is working on the VPN (stops if that takes longer than 20 seconds), then
       ends the SouthTray of run\ - only that one, in this sign-in; another copy (an installed one) keeps running
       and has to be ended by hand, because only one SouthTray runs at a time
    3. the first time: takes over the settings and the log of the installed copy
       (%LOCALAPPDATA%\WindowsOptimization\SouthTray), if there is one - not its OpenVPN session: a connection of
       that copy stays with it
    4. copies SouthTray.exe and SouthTray-admin.exe into run\ and starts SouthTray (with normal rights)

    Nothing is installed: no autostart (tick "Start with Windows" in the window if wanted) and no task (the window
    offers "Set up reset", and the extras task when an extra is unticked).

.EXAMPLE
    .\Start-SouthTrayDev.ps1
    .\Start-SouthTrayDev.ps1 -Build
#>
[CmdletBinding()]
param([switch]$Build, [switch]$NoStart)
$ErrorActionPreference = 'Stop'
$run     = Join-Path $PSScriptRoot 'run'
$version = [regex]::Match((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Shared.cs') -Raw), 'const string Version = "(\d+\.\d+\.\d+)"').Groups[1].Value
$dist    = Join-Path $PSScriptRoot ('dist\SouthTray-' + $version)
. (Join-Path $PSScriptRoot 'tools\BuildInputs.ps1')
. (Get-SouthTrayInstallerPart $PSScriptRoot 'Enter-AppControl', 'Exit-AppControl', 'Get-LiveSession', 'Stop-Verified', 'Copy-Preferences')

# 1. the build
if ($Build -or -not (Test-SouthTrayBuild $PSScriptRoot $dist)) {
    Write-Host 'building'
    & (Join-Path $PSScriptRoot 'Build-SouthTrayPortable.ps1') | ForEach-Object { Write-Host ('  ' + $_) }
}
if (-not (Test-SouthTrayBuild $PSScriptRoot $dist)) { throw 'Incomplete developer build.' }

# 2. the SouthTray of run\, in this sign-in
$session = (Get-Process -Id $PID).SessionId
$runExe = Join-Path $run 'SouthTray.exe'
$oldRunExe = Join-Path $run 'NordTray.exe'      # from before the new name
$lock = Enter-AppControl
try {
    $all = @(Get-Process -Name 'SouthTray', 'NordTray' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session })
    $p = @($all | Where-Object { $(try { $_.Path -in $runExe, $oldRunExe } catch { $false }) })
    if ($p.Count) { Stop-Verified $p; Write-Host ('ended SouthTray of run\ (' + (($p | ForEach-Object { $_.Id }) -join ', ') + ')') }
    $other = @($all | Where-Object { $p -notcontains $_ })
    if ($other.Count) { Write-Host ('another SouthTray runs (' + (($other | ForEach-Object { try { $_.Path } catch { $_.Id } }) -join ', ') + '): end it first - only one runs at a time') -ForegroundColor Yellow }

    # 3. the first time: what the installed copy knew (settings and route list, or neither)
    [void][IO.Directory]::CreateDirectory($run)
    $installed = Join-Path $env:LOCALAPPDATA 'WindowsOptimization\SouthTray'
    if (-not (Test-Path -LiteralPath (Join-Path $run 'settings.txt')) -and (Test-Path -LiteralPath (Join-Path $installed 'settings.txt'))) {
        Copy-Preferences $installed $run
        $log = Join-Path $installed 'SouthTray.log'
        if ((Test-Path -LiteralPath $log) -and -not (Test-Path -LiteralPath (Join-Path $run 'SouthTray.log'))) { Copy-Item -LiteralPath $log -Destination $run }
        Write-Host ('took over settings and log from ' + $installed)
        if (Get-LiveSession $installed) { Write-Host 'an OpenVPN connection of that copy still runs: it stays with it, disconnect it there' -ForegroundColor Yellow }
    }

    # 4. copy and start
    Copy-SouthTrayBuild $dist $run
    foreach ($f in 'NordTray.exe', 'NordTray-admin.exe') { $o = Join-Path $run $f; if (Test-Path -LiteralPath $o) { Remove-Item -LiteralPath $o -Force } }
} finally { Exit-AppControl $lock }
$exe = Join-Path $run 'SouthTray.exe'
Write-Host ('SouthTray ' + (Get-Item -LiteralPath $exe).VersionInfo.FileVersion + ' in ' + $run)
if (-not $NoStart) { Start-Process -FilePath $exe; Write-Host 'started: look for the shield in the notification area' }
