<#
.SYNOPSIS
    Restarts the NordVPN service: the way back when the VPN is stuck and no traffic passes.

.DESCRIPTION
    For running by hand only, in a PowerShell started as administrator. Since SouthTray 1.6 the scheduled task
    "\WindowsOptimization\Reset NordVPN connection" runs SouthTray-admin.exe --reset-service instead, which does
    the same steps and writes to the same log; up to 1.5 the task ran this script, and SouthTray replaces such a
    task when "Set up reset" is pressed. To restart the service through the task (no administrator prompt):

        Start-ScheduledTask -TaskPath '\WindowsOptimization\' -TaskName 'Reset NordVPN connection'

    Before it stops anything it checks that it has administrator rights and that the service exists - otherwise
    it changes nothing. It needs no network. What it does:
      1. stops the service nordvpn-service, which removes the tunnel with its routes and DNS servers
      2. starts the service again - also when something went wrong in between

    It never ends the NordVPN app: while the app connects, the timeout that ends a failed attempt lives in it.
    Afterwards the VPN is disconnected, and Meshnet is off until the NordVPN app has run once.
    Exit code 0 only when the service stopped, runs again and traffic passes.
    Log: logs\reset-nordvpn.log next to this script. The last line starts with "finished".
#>
$ErrorActionPreference = 'Continue'
$service = 'nordvpn-service'
$logFile = Join-Path $PSScriptRoot 'logs\reset-nordvpn.log'
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $logFile))
$utf8 = New-Object System.Text.UTF8Encoding($false)
if ((Test-Path -LiteralPath $logFile) -and (Get-Item -LiteralPath $logFile).Length -gt 256KB) {
    $old = @(Get-Content -LiteralPath $logFile)
    [IO.File]::WriteAllLines($logFile, [string[]]@($old | Select-Object -Last ([int]($old.Count / 2))), $utf8)
}
function Add-Log([string]$text) { [IO.File]::AppendAllText($logFile, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $text + "`r`n", $utf8) }
function Get-TunnelText {
    $a = Get-NetAdapter -Name 'NordLynx' -ErrorAction SilentlyContinue
    if (-not $a) { return 'tunnel adapter gone' }
    $route = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue).Count
    return ('tunnel adapter ' + $a.Status + ', default route into the tunnel: ' + $(if ($route) { 'yes' } else { 'no' }))
}
function Test-Traffic {
    foreach ($h in 'www.microsoft.com', 'api.nordvpn.com', 'www.cloudflare.com') {
        try {
            $c = New-Object Net.Sockets.TcpClient
            $ar = $c.BeginConnect($h, 443, $null, $null)
            $ok = $ar.AsyncWaitHandle.WaitOne(3000) -and $c.Connected
            $c.Close()
            if ($ok) { return $true }
        } catch {}
    }
    return $false
}
function Wait-Traffic([int]$seconds) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) { if (Test-Traffic) { return $true }; Start-Sleep -Seconds 2 }
    return (Test-Traffic)
}
function Wait-Status([string]$wanted, [int]$seconds) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) { if ((Get-Service -Name $service).Status -eq $wanted) { return $true }; Start-Sleep -Milliseconds 500 }
    return ((Get-Service -Name $service).Status -eq $wanted)
}

# Ends the process of the service when it does not stop: only the one Windows names for it, only if that runs the
# service's own program, and only if both are still so while its handle is held.
function Stop-ServiceProcess {
    try {
        $s = Get-CimInstance Win32_Service -Filter ("Name='" + $service + "'") -ErrorAction Stop
        if (-not $s.ProcessId) { return 'Windows names no process for it' }
        $image = if ($s.PathName -match '^\s*"([^"]+)"') { $Matches[1] } elseif ($s.PathName -match '^\s*(.+?\.exe)') { $Matches[1] } else { '' }
        $p = Get-Process -Id $s.ProcessId -ErrorAction Stop
        $held = $p.Handle
        if (-not $held -or -not $image -or $p.Path -ne [Environment]::ExpandEnvironmentVariables($image)) { return ('its process ' + $p.Id + ' is not the service''s program: left alone') }
        if ((Get-CimInstance Win32_Service -Filter ("Name='" + $service + "'") -ErrorAction Stop).ProcessId -ne $p.Id) { return 'its process changed meanwhile: left alone' }
        $p.Kill()
        if ($p.WaitForExit(10000)) { return ('its process ' + $p.Id + ' was ended') }
        return ('its process ' + $p.Id + ' did not end')
    } catch { return ('its process could not be ended: ' + $_.Exception.Message) }
}

# Stops the service and starts it again. The start is always tried once a stop was asked for. Returns what was seen.
function Restart-NordService {
    $r = [pscustomobject]@{ Stopped = $false; Running = $false; Problem = '' }
    try {
        if ((Get-Service -Name $service -ErrorAction Stop).Status -ne 'Stopped') {
            Stop-Service -Name $service -Force -NoWait -ErrorAction SilentlyContinue
            if (-not (Wait-Status 'Stopped' 25)) {
                Add-Log ('service did not stop within 25 s - ' + (Stop-ServiceProcess))
                [void](Wait-Status 'Stopped' 10)
            }
        }
        Start-Sleep -Seconds 1
        $r.Stopped = (Get-Service -Name $service -ErrorAction Stop).Status -eq 'Stopped'
        Add-Log ('service ' + $(if ($r.Stopped) { 'stopped' } else { 'did NOT stop' }) + ', ' + (Get-TunnelText))
    } catch { $r.Problem = 'stopping: ' + $_.Exception.Message }
    finally {
        try {
            if ((Get-Service -Name $service -ErrorAction Stop).Status -ne 'Running') { Start-Service -Name $service -ErrorAction Stop }
            $r.Running = Wait-Status 'Running' 30
        } catch { $r.Problem = ($r.Problem + ' starting: ' + $_.Exception.Message).Trim() }
    }
    $r
}

# what is needed to restart the service, checked before anything is stopped
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) { Write-Host 'Run this in a PowerShell started as administrator (or start the task, see above). Nothing was changed.' -ForegroundColor Yellow; exit 2 }
if (-not (Get-Service -Name $service -ErrorAction SilentlyContinue)) { Add-Log ('finished: not done - the service ' + $service + ' does not exist (manual run)'); exit 2 }
Add-Log ('reset requested (manual run of Reset-NordVpnService.ps1); before: service ' + (Get-Service -Name $service).Status + ', ' + (Get-TunnelText))
$lock = [Threading.Mutex]::new($false, 'Global\NordTray-service-changes')
$owned = $false
try {
    try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
    if (-not $owned) { throw 'Another service change is in progress.' }
    $restart = Restart-NordService

    # The network itself: a connection attempt that went wrong can leave the network adapter without address and
    # gateway (seen on 2026-11-29: it only came back two minutes later, with a new DHCP lease). Do not wait for that.
    $traffic = Wait-Traffic 20
    if (-not $traffic) {
        # an unreadable route table is no evidence that a route is missing
        $unread = $null
        $routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue -ErrorVariable unread | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -and $_.NextHop -ne '0.0.0.0' })
        Add-Log ('no traffic 20 s after the restart; default routes: ' + $(if ($unread) { 'not readable' } else { $routes.Count }))
        if (-not $unread -and -not $routes.Count) {
            $dhcp = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } |
                      Where-Object { (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp -eq 'Enabled' })
            foreach ($a in $dhcp) {
                $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\ipconfig.exe') -ArgumentList '/renew', ('"' + $a.Name + '"') -WindowStyle Hidden -PassThru
                if (-not $p.WaitForExit(30000)) { try { $p.Kill() } catch {} }
                Add-Log ('asked for a new DHCP lease on "' + $a.Name + '"')
            }
            $traffic = Wait-Traffic 25
        }
    }
    # asked again: it may have ended meanwhile
    $running = (Get-Service -Name $service -ErrorAction Stop).Status -eq 'Running'
    Add-Log ('finished: service stopped: ' + $(if ($restart.Stopped) { 'yes' } else { 'NO' }) + ', runs again: ' + $(if ($running) { 'yes' } else { 'NO' }) + ', ' + (Get-TunnelText) +
        ', traffic passes: ' + $(if ($traffic) { 'yes' } else { 'NO' }) + $(if ($restart.Problem) { '; error ' + $restart.Problem } else { '' }))
    if (-not $restart.Stopped -or -not $running -or -not $traffic -or $restart.Problem) { exit 1 }
    exit 0
}
catch {
    Add-Log ('finished with an error: ' + $_.Exception.Message)
    exit 1
}
finally {
    if ($owned) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
