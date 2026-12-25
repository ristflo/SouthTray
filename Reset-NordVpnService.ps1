<#
.SYNOPSIS
    Restarts the NordVPN service: the way back when the VPN is stuck and no traffic passes.

.DESCRIPTION
    For running by hand only, in a PowerShell started as administrator. Since SouthTray 1.6 the scheduled task
    "\WindowsOptimization\Reset NordVPN connection" runs SouthTray-admin.exe --reset-service instead, which does
    the same steps and writes to the same log; up to 1.5 the task ran this script, and SouthTray replaces such a
    task when "Set up reset" is pressed. To restart the service through the task (no administrator prompt):

        Start-ScheduledTask -TaskPath '\WindowsOptimization\' -TaskName 'Reset NordVPN connection'

    Before it ends anything it checks that it has administrator rights and that the service exists - otherwise
    it changes nothing. It needs no network. What it does:
      1. ends the NordVPN window app - in that state it cannot sign in and only gets in the way
      2. stops the service nordvpn-service, which removes the tunnel with its routes and DNS servers
      3. starts the service again

    Afterwards the VPN is disconnected, and Meshnet is off until the NordVPN app has run once.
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

# what is needed to restart the service, checked before anything is ended
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) { Write-Host 'Run this in a PowerShell started as administrator (or start the task, see above). Nothing was changed.' -ForegroundColor Yellow; exit 2 }
if (-not (Get-Service -Name $service -ErrorAction SilentlyContinue)) { Add-Log ('finished: not done - the service ' + $service + ' does not exist (manual run)'); exit 2 }
Add-Log ('reset requested (manual run of Reset-NordVpnService.ps1); before: service ' + (Get-Service -Name $service).Status + ', ' + (Get-TunnelText))
$lock = [Threading.Mutex]::new($false, 'Global\NordTray-service-changes')
$owned = $false
try {
    try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
    if (-not $owned) { throw 'Another service change is in progress.' }
    $session = (Get-Process -Id $PID).SessionId
    $app = @(Get-Process -Name 'NordVPN' -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session })
    if ($app | Where-Object { $_.MainWindowHandle -ne [IntPtr]::Zero }) { throw 'Close the NordVPN window before resetting.' }
    if ($app.Count) { $app | Stop-Process -Force -ErrorAction Stop; Add-Log 'NordVPN app ended' }

    [void](Get-Service -Name $service -ErrorAction Stop)
    if ((Get-Service -Name $service).Status -ne 'Stopped') {
        Stop-Service -Name $service -Force -NoWait -ErrorAction SilentlyContinue
        if (-not (Wait-Status 'Stopped' 25)) {
            # it does not stop by itself: end its process
            $id = (Get-CimInstance Win32_Service -Filter ("Name='" + $service + "'")).ProcessId
            if ($id) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Add-Log ('service did not stop within 25 s - its process ' + $id + ' was ended') }
            [void](Wait-Status 'Stopped' 10)
        }
    }
    Start-Sleep -Seconds 1
    Add-Log ('service ' + (Get-Service -Name $service).Status + ', ' + (Get-TunnelText))

    if ((Get-Service -Name $service).Status -ne 'Running') { Start-Service -Name $service -ErrorAction Stop }
    $running = Wait-Status 'Running' 30

    # The network itself: a connection attempt that went wrong can leave the network adapter without address and
    # gateway (seen on 2026-11-29: it only came back two minutes later, with a new DHCP lease). Do not wait for that.
    $traffic = Wait-Traffic 20
    if (-not $traffic) {
        $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' })
        Add-Log ('no traffic 20 s after the restart; default routes: ' + $routes.Count)
        if (-not $routes.Count) {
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
    Add-Log ('finished: service ' + (Get-Service -Name $service).Status + ', ' + (Get-TunnelText) + ', traffic passes: ' + $(if ($traffic) { 'yes' } else { 'NO' }))
    if (-not $running -or -not $traffic) { exit 1 }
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
