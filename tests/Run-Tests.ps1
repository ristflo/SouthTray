# Offline only. Do not run the installer, application entry point or helper.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) ('SouthTray-tests-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)

function Get-TestFunction([string]$file, [string]$name) {
    $errors = $null; $tokens = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root $file), [ref]$tokens, [ref]$errors)
    if ($errors) { throw $errors[0] }
    $node = $tree.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $node) { throw "Missing $name" }
    [scriptblock]::Create($node.Extent.Text)
}
function Assert-Equal($expected, $actual, [string]$label) {
    if ($expected -cne $actual) { throw "$label expected [$expected], received [$actual]" }
}
function Test-InstallRollback {
    . (Get-TestFunction 'Install-SouthTray.ps1' 'Install-VerifiedFiles')
    # Inject one failure at each move, including moving the very first original.
    function Move-Item([string]$LiteralPath, [string]$Destination) {
        $attempt.Count++
        if ($attempt.Count -eq $failAt -or ($failUndo -and $attempt.Count -eq ($failAt + 1))) { throw 'injected move failure' }
        [IO.File]::Move($LiteralPath, $Destination)
    }
    $names = 'app', 'helper', 'catalog', 'readme', 'optional'
    function Get-Hashes([string]$folder) {
        $h = [ordered]@{}
        foreach ($name in $names) { $h[$name] = (Get-FileHash -LiteralPath (Join-Path $folder $name) -Algorithm SHA256).Hash }
        $h
    }
    foreach ($failAt in 1..10) {
        $failUndo = $failAt -eq 10
        if ($failUndo) { $failAt = 4 }
        $attempt = @{ Count = 0 }
        $base = Join-Path $work ([guid]::NewGuid().ToString('N'))
        $dest = Join-Path $base 'installed'; $stage = Join-Path $base 'staging'
        [void][IO.Directory]::CreateDirectory($dest)
        [void][IO.Directory]::CreateDirectory($stage)
        foreach ($name in $names) {
            [IO.File]::WriteAllText((Join-Path $stage $name), 'new')
            if ($name -ne 'optional') { [IO.File]::WriteAllText((Join-Path $dest $name), 'old') }
        }
        [IO.File]::WriteAllText((Join-Path $dest 'app.previous'), 'unrelated')
        $failure = ''
        try { Install-VerifiedFiles $dest $stage (Get-Hashes $stage) } catch { $failure = $_.Exception.Message }
        if ($failUndo) {
            if ($failure -notmatch 'Incomplete rollback') { throw $failure }
            Assert-Equal 'old' ([IO.File]::ReadAllText((Join-Path $dest 'app'))) 'rollback continued'
            continue
        }
        if ($failure -notmatch 'Previous files restored') { throw "Unexpected rollback result $failure" }
        foreach ($name in $names[0..3]) { Assert-Equal 'old' ([IO.File]::ReadAllText((Join-Path $dest $name))) $name }
        Assert-Equal $false (Test-Path -LiteralPath (Join-Path $dest 'optional')) 'optional file'
        Assert-Equal 'unrelated' ([IO.File]::ReadAllText((Join-Path $dest 'app.previous'))) 'unrelated data'
    }
    # a file that disappears or changes after it was checked, and one that is damaged on the way: the old set stays
    foreach ($case in ($names + 'changed' + 'damaged' + 'none')) {
        $failAt = 0; $failUndo = $false; $attempt = @{ Count = 0 }
        $base = Join-Path $work ([guid]::NewGuid().ToString('N'))
        $dest = Join-Path $base 'installed'; $stage = Join-Path $base 'staging'
        [void][IO.Directory]::CreateDirectory($dest); [void][IO.Directory]::CreateDirectory($stage)
        foreach ($name in $names) {
            [IO.File]::WriteAllText((Join-Path $stage $name), 'new'); [IO.File]::WriteAllText((Join-Path $dest $name), 'old')
        }
        [IO.File]::WriteAllText((Join-Path $dest 'notes'), 'unrelated')
        $hashes = Get-Hashes $stage
        if ($case -in $names) { [IO.File]::Delete((Join-Path $stage $case)) }
        if ($case -eq 'changed') { [IO.File]::WriteAllText((Join-Path $stage 'helper'), 'evil') }
        $damage = $case -eq 'damaged'
        function Move-Item([string]$LiteralPath, [string]$Destination) {
            [IO.File]::Move($LiteralPath, $Destination)
            if ($damage -and $LiteralPath -like '*staging\readme') { [IO.File]::WriteAllText($Destination, 'broken') }
        }
        $failure = ''
        try { Install-VerifiedFiles $dest $stage $hashes } catch { $failure = $_.Exception.Message }
        Assert-Equal ($case -eq 'none') ($failure -eq '') "replacement: $case $failure"
        foreach ($name in $names) { Assert-Equal $(if ($case -eq 'none') { 'new' } else { 'old' }) ([IO.File]::ReadAllText((Join-Path $dest $name))) "$case $name" }
        Assert-Equal 'unrelated' ([IO.File]::ReadAllText((Join-Path $dest 'notes'))) 'file of someone else'
        Assert-Equal 0 @(Get-ChildItem -LiteralPath $dest -Directory -Force).Count 'no backup folder left'
    }
    Write-Output 'Installer rollback checks passed'
}
function Test-DeveloperCopy {
    . (Join-Path $root 'tools\BuildInputs.ps1')
    $files = 'SouthTray.exe', 'SouthTray-admin.exe', 'bypass-networks-default.txt'
    $from = Join-Path $work 'build'; $to = Join-Path $work 'copy'
    [void][IO.Directory]::CreateDirectory($from); [void][IO.Directory]::CreateDirectory($to)
    foreach ($f in $files) { [IO.File]::WriteAllText((Join-Path $from $f), 'new'); [IO.File]::WriteAllText((Join-Path $to $f), 'old') }
    # the last file is in use: the first two come back
    $open = [IO.File]::Open((Join-Path $to $files[2]), 'Open', 'Read', 'None')
    $failure = ''
    try { Copy-SouthTrayBuild $from $to } catch { $failure = $_.Exception.Message } finally { $open.Dispose() }
    Assert-Equal $true ($failure -match 'Previous files restored') "developer copy: $failure"
    foreach ($f in $files) { Assert-Equal 'old' ([IO.File]::ReadAllText((Join-Path $to $f))) $f }
    Assert-Equal 0 @(Get-ChildItem -LiteralPath $to -Directory -Force).Count 'no stage left'
    Copy-SouthTrayBuild $from $to
    foreach ($f in $files) { Assert-Equal 'new' ([IO.File]::ReadAllText((Join-Path $to $f))) $f }
    Write-Output 'Developer copy checks passed'
}
function Test-ZipVersion {
    . (Get-TestFunction 'Install-SouthTray.ps1' 'Get-ZipVersion')
    . (Get-TestFunction 'Install-SouthTray.ps1' 'Get-FourPart')
    foreach ($c in @(@('SouthTray-1.16.0.zip', '1.16.0'), @('SouthTray-1.15.zip', '1.15'), @('SouthTray-1.16.0-dev.zip', ''), @('SouthTray-1.zip', ''), @('SouthTray-1.16.0.1.zip', ''), @('NordTray-1.10.zip', ''))) {
        Assert-Equal $c[1] (Get-ZipVersion $c[0]) $c[0]
    }
    Assert-Equal '1.16.0' (Get-ZipVersion 'SouthTray-1.16.0-dev.zip' -Dev) 'developer zip'
    Assert-Equal '1.16.0.0' (Get-FourPart '1.16.0') 'file version'; Assert-Equal '1.15.0.0' (Get-FourPart '1.15') 'file version of 1.15'
    $newest = 'SouthTray-1.9.zip', 'SouthTray-1.16.0.zip', 'SouthTray-1.16.10.zip', 'SouthTray-1.16.2.zip', 'SouthTray-1.15.zip' | Sort-Object { [version](Get-FourPart (Get-ZipVersion $_)) } -Descending | Select-Object -First 1
    Assert-Equal 'SouthTray-1.16.10.zip' $newest 'newest zip'
    Write-Output 'Version checks passed'
}
function Test-InstallerGuards {
    . (Join-Path $root 'tools\BuildInputs.ps1')
    . (Get-SouthTrayInstallerPart $root 'Enter-AppControl', 'Exit-AppControl', 'Get-LiveSession', 'Stop-Verified', 'Copy-Preferences', 'Get-HelperLevel')
    # the lock, under a name of its own; the holder is another process
    $name = 'Local\SouthTray-test-' + [guid]::NewGuid().ToString('N')
    if (Enter-AppControl 0 $name) { throw 'lock without a SouthTray' }
    $script = '$m = New-Object Threading.Mutex $false, "' + $name + '"; [void]$m.WaitOne(); [Console]::Out.WriteLine("held"); if ([Console]::In.ReadLine() -eq "release") { $m.ReleaseMutex(); [Console]::Out.WriteLine("released"); [void][Console]::In.ReadLine() }'
    $start = New-Object Diagnostics.ProcessStartInfo 'powershell.exe', ('-NoProfile -OutputFormat Text -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script)))
    $start.UseShellExecute = $false; $start.RedirectStandardInput = $true; $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true; $start.CreateNoWindow = $true
    $holder = [Diagnostics.Process]::Start($start)
    try {
        Assert-Equal 'held' $holder.StandardOutput.ReadLine() 'holder'
        $failure = ''; try { [void](Enter-AppControl 1 $name) } catch { $failure = $_.Exception.Message }
        Assert-Equal $true ($failure -match 'is working on the VPN') "held lock: $failure"
        $holder.StandardInput.WriteLine('release')
        Assert-Equal 'released' $holder.StandardOutput.ReadLine() 'holder'
        $lock = Enter-AppControl 1 $name
        if (-not $lock) { throw 'free lock not taken' }
        Exit-AppControl $lock
    } finally {
        try { $holder.Kill() } catch { }        # it may be ending by itself: Windows refuses then
        $gone = $holder.WaitForExit(5000); $holder.Dispose()
    }
    if (-not $gone) { throw 'the holder of the lock does not end' }
    # ended while it holds the lock; the handle kept here keeps the lock's state
    $keep = New-Object Threading.Mutex $false, $name
    $holder = [Diagnostics.Process]::Start($start)
    try { Assert-Equal 'held' $holder.StandardOutput.ReadLine() 'holder' } finally { $holder.Kill(); [void]$holder.WaitForExit(5000); $holder.Dispose() }
    $failure = ''; try { [void](Enter-AppControl 1 $name) } catch { $failure = $_.Exception.Message }
    Assert-Equal $true ($failure -match 'in the middle of its work') "abandoned lock: $failure"
    $keep.Dispose()

    $data = Join-Path $work 'session'
    [void][IO.Directory]::CreateDirectory((Join-Path $data 'openvpn'))
    $record = Join-Path $data 'openvpn\session.dat'
    $running = @{ Ids = @() }
    function Get-Process { $running.Ids | ForEach-Object { [pscustomobject]@{ Id = $_ } } }
    Assert-Equal '' (Get-LiveSession $data) 'no session'
    [IO.File]::WriteAllText($record, "4711`n1`n")
    Assert-Equal '' (Get-LiveSession $data) 'ended session'
    $running.Ids = 12, 4711
    Assert-Equal $true ((Get-LiveSession $data) -match '4711') 'running session'
    $running.Ids = @(12)
    Assert-Equal '' (Get-LiveSession $data) 'another openvpn'
    [IO.File]::WriteAllText($record, 'broken')
    Assert-Equal $true ((Get-LiveSession $data) -match 'cannot be read') 'unreadable session'

    # settings and routes come together; a second try completes the first
    $old = Join-Path $work 'old'; $new = Join-Path $work 'new'
    $block = Join-Path $new 'settings.txt.takeover'
    [void][IO.Directory]::CreateDirectory($old); [void][IO.Directory]::CreateDirectory((Join-Path $block 'settings.txt'))
    [IO.File]::WriteAllText((Join-Path $old 'settings.txt'), 's'); [IO.File]::WriteAllText((Join-Path $old 'bypass-networks.txt'), 'r')
    $failed = $false; try { Copy-Preferences $old $new } catch { $failed = $true }
    Assert-Equal $true ($failed -and -not (Test-Path -LiteralPath (Join-Path $new 'settings.txt'))) 'failed migration leaves no settings'
    [IO.Directory]::Delete($block, $true)
    Copy-Preferences $old $new
    Assert-Equal 'sr' ([IO.File]::ReadAllText((Join-Path $new 'settings.txt')) + [IO.File]::ReadAllText((Join-Path $new 'bypass-networks.txt'))) 'migration completed'
    [IO.File]::WriteAllText((Join-Path $new 'settings.txt'), 'mine')
    Copy-Preferences $old $new
    Assert-Equal 'mine' ([IO.File]::ReadAllText((Join-Path $new 'settings.txt'))) 'own settings stay'

    $level = [regex]::Match([IO.File]::ReadAllText((Join-Path $root 'Shared.cs')), 'SafeLevel = (\d+)').Groups[1].Value
    foreach ($f in 'Install-SouthTray.ps1', 'Install-SouthTrayDev.ps1') {
        Assert-Equal $level ([regex]::Match([IO.File]::ReadAllText((Join-Path $root $f)), '(?m)^\$SafeLevel\s*= (\d+)').Groups[1].Value) "$f safe level"
    }
    Write-Output 'Installer lock, session and migration checks passed'
}
function Test-DeveloperRemoval {
    . (Get-TestFunction 'Install-SouthTrayDev.ps1' 'Remove-Known')
    $names = [regex]::Match([IO.File]::ReadAllText((Join-Path $root 'Install-SouthTrayDev.ps1')), '(?m)^\$openVpnFiles = ''(.+)''').Groups[1].Value
    $dir = Join-Path $work 'openvpn'
    [void][IO.Directory]::CreateDirectory($dir)
    foreach ($f in 'owner.id', 'session.dat', 'openvpn.log', ('southtray-' + ('a' * 32) + '.ovpn'), 'work.ovpn', 'key.pem') { [IO.File]::WriteAllText((Join-Path $dir $f), '') }
    Remove-Known $dir $names
    Assert-Equal 'key.pem,work.ovpn' ((Get-ChildItem -LiteralPath $dir | ForEach-Object { $_.Name } | Sort-Object) -join ',') 'only known files go'
    Write-Output 'Developer removal checks passed'
}
function Test-SharedTasks {
    . (Get-TestFunction 'Install-SouthTray.ps1' 'Get-SharedWith')
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    $sid = $me.User.Value; $self = 'C:\one\SouthTray.exe'; $other = 'C:\two\SouthTray.exe'
    function New-Task([string]$user, [string]$program) { [pscustomobject]@{ TaskName = 'x'; Actions = @([pscustomobject]@{ Execute = $program; Arguments = '' }); Principal = [pscustomobject]@{ UserId = $user } } }
    function Get-Process { $fixture.Running | ForEach-Object { [pscustomobject]@{ Path = $_ } } }
    function Get-ItemProperty { [pscustomobject]@{ SouthTray = $fixture.Run } }
    function Test-Path([string]$LiteralPath) { $LiteralPath -in $fixture.Files }
    function Get-ScheduledTask { $fixture.Tasks }
    $helper = 'C:\x\SouthTray-admin.exe'
    $cases = @(
        @('last copy', @($self), ('"' + $self + '"'), @($self), @((New-Task $sid $helper), (New-Task $me.Name $helper)), 0),
        @('nothing there', @(), '', @(), @(), 0),
        @('another copy runs', @($self, $other), '', @(), @(), 1),
        @('a copy that cannot be seen', @(''), '', @(), @(), 1),
        @('another copy starts with Windows', @(), ('"' + $other + '"'), @($other), @(), 1),
        @('entry of a copy that is gone', @(), ('"' + $other + '"'), @(), @(), 0),
        @('installed copy', @(), '', @(Join-Path $env:ProgramFiles 'SouthTray\SouthTray.exe'), @(), 1),
        @('tasks of another account', @(), '', @(), @((New-Task 'S-1-5-21-1-2-3-1002' $helper), (New-Task 'S-1-5-21-1-2-3-1002' $helper)), 1),
        @('task of another program', @(), '', @(), @(New-Task 'S-1-5-21-1-2-3-1002' 'C:\x\other.exe'), 0)
    )
    foreach ($c in $cases) {
        $fixture = @{ Running = $c[1]; Run = $c[2]; Files = $c[3]; Tasks = $c[4] }
        Assert-Equal $c[5] @(Get-SharedWith $self $sid).Count ('shared tasks: ' + $c[0])
    }
    # giving back how the NordVPN app starts
    . (Get-TestFunction 'Install-SouthTray.ps1' 'Invoke-GiveBack')
    function Test-Path([string]$Path, [string]$LiteralPath) { if ($Path) { $fixture.Record } else { $fixture.Version -ne '' } }
    function Get-Item { [pscustomobject]@{ VersionInfo = [pscustomobject]@{ FileVersion = $fixture.Version } } }
    function Start-Process { $fixture.Started++; [pscustomobject]@{ ExitCode = $fixture.Code } }
    foreach ($c in @(@($true, '1.16.0.0', 0, 1, $true), @($false, '1.16.0.0', 0, 1, $true), @($true, '1.16.0.0', 1, 1, $false), @($true, '1.15.0.0', 0, 0, $false), @($true, '', 0, 0, $false), @($false, '1.15.0.0', 0, 0, $true), @($false, '', 0, 0, $true))) {
        $fixture = @{ Record = $c[0]; Version = $c[1]; Code = $c[2]; Started = 0 }
        Assert-Equal $c[4] ((Invoke-GiveBack 'fixture.exe') -eq '') ('give back: ' + ($c -join ' '))
        Assert-Equal $c[3] $fixture.Started ('give back started: ' + ($c -join ' '))
    }
    # -KeepNordVpnAutostart
    . (Get-TestFunction 'Install-SouthTrayDev.ps1' 'Set-NordSignInKept')
    function Test-Path { $true }
    function Get-ItemProperty { [pscustomobject]@{ SignInTask = $fixture.Value } }
    function Set-ItemProperty($Path, $Name, $Value) { $fixture.Value = $Value }
    function Enable-ScheduledTask { $fixture.Enabled++ }
    foreach ($c in @('', 0), @('left', 0), @('off|x', 1), @('switching|x', 1)) {
        $fixture = @{ Value = $c[0]; Enabled = 0 }
        [void](Set-NordSignInKept)
        Assert-Equal 'left' $fixture.Value 'sign-in task left alone'
        Assert-Equal $c[1] $fixture.Enabled ('sign-in task enabled again: ' + $c[0])
    }
    Write-Output 'Shared task and hand-back checks passed'
}
function Test-ResetScript {
    . (Get-TestFunction 'Reset-NordVpnService.ps1' 'Restart-NordService')
    $service = 'fixture'
    function Add-Log($text) { }
    function Get-TunnelText { '' }
    function Start-Sleep { }
    function Stop-ServiceProcess { $fixture.Ended++; 'fixture' }
    function Get-Service { [pscustomobject]@{ Status = $fixture.Status } }
    function Stop-Service { if ($fixture.Fails -eq 'stop!') { throw 'stop' }; if ($fixture.Fails -ne 'stop') { $fixture.Status = 'Stopped' } }
    function Start-Service { $fixture.Starts++; if ($fixture.Fails -eq 'start!') { throw 'start' }; if ($fixture.Fails -ne 'start') { $fixture.Status = 'Running' } }
    function Wait-Status([string]$wanted, [int]$seconds) { $fixture.Status -eq $wanted }
    foreach ($case in '', 'stop', 'stop!', 'start', 'start!') {
        $fixture = @{ Status = 'Running'; Fails = $case; Starts = 0; Ended = 0 }
        $r = Restart-NordService
        Assert-Equal ($case -notlike 'stop*') $r.Stopped "reset script stopped: $case"
        Assert-Equal ($case -notlike 'start*') $r.Running "reset script runs again: $case"
        Assert-Equal ($case -like '*!') ($r.Problem -ne '') "reset script problem: $case"
        if ($case -notlike 'stop*') { Assert-Equal 1 $fixture.Starts "reset script starts: $case" }
        if ($case -eq 'stop') { Assert-Equal 1 $fixture.Ended 'service process asked to end' }
    }
    Assert-Equal $false ([IO.File]::ReadAllText((Join-Path $root 'Reset-NordVpnService.ps1')) -match '-Name ''?NordVPN''?|taskkill') 'reset script leaves the app alone'
    Write-Output 'Reset script checks passed'
}
function Test-AutostartRecord {
    . (Get-TestFunction 'Install-SouthTrayDev.ps1' 'Read-Record')
    . (Get-TestFunction 'Install-SouthTrayDev.ps1' 'Write-Record')
    $record = Join-Path $work 'install-record.txt'
    [IO.File]::WriteAllText($record, 'nordvpn_autostart_before=none nordvpn_autostart_set=03-00')
    Assert-Equal 'none' (Read-Record).nordvpn_autostart_before 'legacy record'
    Write-Record '02-00' '03-00'
    Assert-Equal 2 ([IO.File]::ReadAllLines($record)).Count 'record lines'
    Assert-Equal '03-00' (Read-Record).nordvpn_autostart_set 'applied value'
    . (Get-TestFunction 'Install-SouthTrayDev.ps1' 'Restore-NordVpnAutostart')
    $approved = 'fixture'
    $fixture = @{ Value = '03-00' }
    function Get-Approved { $fixture.Value }
    function Set-ItemProperty($Path, $Name, $Value, $Type) { $fixture.Value = [BitConverter]::ToString($Value) }
    function Remove-ItemProperty($Path, $Name, $ErrorAction) { $fixture.Value = 'none' }
    [void](Restore-NordVpnAutostart)
    Assert-Equal '02-00' $fixture.Value 'restored previous bytes'
    $fixture.Value = '04-00'
    [void](Restore-NordVpnAutostart)
    Assert-Equal '04-00' $fixture.Value 'external autostart change preserved'
    Write-Record 'none' '03-00'
    $fixture.Value = '03-00'
    [void](Restore-NordVpnAutostart)
    Assert-Equal 'none' $fixture.Value 'originally absent autostart restored'

    # switching it off: a repeated install changes nothing, a failed write leaves no record
    . (Get-TestFunction 'Install-SouthTrayDev.ps1' 'Set-NordVpnAutostartOff')
    $runKey = 'fixture'; $home_ = $work
    function Get-ItemProperty { 'an entry' }
    function Test-Path([string]$Path, [string]$LiteralPath) { if ($Path) { $true } else { [IO.File]::Exists($LiteralPath) } }
    [IO.File]::Delete($record)
    $fixture.Value = '02-00'
    [void](Set-NordVpnAutostartOff)
    $saved = [IO.File]::ReadAllText($record); $set = $fixture.Value
    [void](Set-NordVpnAutostartOff)
    Assert-Equal ($saved + $set) ([IO.File]::ReadAllText($record) + $fixture.Value) 'repeated install'
    $fixture.Value = '02-01'
    [void](Set-NordVpnAutostartOff)
    Assert-Equal ($saved + '02-01') ([IO.File]::ReadAllText($record) + $fixture.Value) 'later choice of the user'
    [IO.File]::Delete($record)
    function Set-ItemProperty { throw 'registry' }
    $failed = $false; try { [void](Set-NordVpnAutostartOff) } catch { $failed = $true }
    Assert-Equal $true ($failed -and -not [IO.File]::Exists($record)) 'failed write leaves no record'
    Write-Output 'Autostart checks passed'
}
function Test-SignaturePolicy {
    . (Get-TestFunction 'Install-SouthTray.ps1' 'Test-PinnedSignature')
    . (Get-TestFunction 'Install-SouthTray.ps1' 'Test-Signed')
    # certificates made here, so no PC trusts them
    function New-TestCertificate([string]$name, [datetime]$from, [datetime]$to, $issuer, [switch]$Authority) {
        $key = [Security.Cryptography.RSA]::Create(2048)
        $request = New-Object Security.Cryptography.X509Certificates.CertificateRequest ('CN=' + $name), $key,
            ([Security.Cryptography.HashAlgorithmName]::SHA256), ([Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if ($Authority) { $request.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509BasicConstraintsExtension $true, $false, 0, $true)) }
        if ($issuer) { return $request.Create($issuer, $from, $to, [byte[]](1..8)) }
        $request.CreateSelfSigned($from, $to)
    }
    $now = Get-Date
    $self = New-TestCertificate 'SouthTray test' $now.AddDays(-1) $now.AddYears(1)
    $expired = New-TestCertificate 'SouthTray test expired' $now.AddYears(-2) $now.AddYears(-1)
    $authority = New-TestCertificate 'SouthTray test authority' $now.AddDays(-1) $now.AddYears(2) -Authority
    $issued = New-TestCertificate 'SouthTray test issued' $now.AddHours(-1) $now.AddYears(1) $authority
    $untrustedRoot = ([ComponentModel.Win32Exception]::new(-2146762487)).Message
    $badDigest = ([ComponentModel.Win32Exception]::new(-2146869232)).Message      # 0x80096010, TRUST_E_BAD_DIGEST
    function Get-AuthenticodeSignature { [pscustomobject]@{ Status = $status; StatusMessage = $message; SignerCertificate = $cert } }
    $cases = @(
        @('valid', 'Valid', '', $self, $true),
        @('untrusted self-signed root', 'UnknownError', $untrustedRoot, $self, $true),
        @('untrusted root as NotTrusted, with a full stop', 'NotTrusted', ($untrustedRoot.TrimEnd('.') + '.'), $self, $true),
        @('another unknown error', 'UnknownError', $badDigest, $self, $false),
        @('changed file', 'HashMismatch', $untrustedRoot, $self, $false),
        @('not signed', 'NotSigned', '', $null, $false),
        @('untrusted root, certificate issued by another', 'UnknownError', $untrustedRoot, $issued, $false),
        @('untrusted root, certificate expired', 'UnknownError', $untrustedRoot, $expired, $false)
    )
    foreach ($c in $cases) {
        $status = $c[1]; $message = $c[2]; $cert = $c[3]
        $pin = if ($cert) { $cert.Thumbprint } else { $self.Thumbprint }
        Assert-Equal $c[4] ((Test-PinnedSignature 'fixture.exe' $pin) -eq '') ('signature: ' + $c[0])
    }
    $status = 'Valid'; $message = ''; $cert = $self
    $Publisher = $self.Thumbprint
    Assert-Equal $true ((Test-Signed 'fixture.exe') -eq '') 'installer uses its pinned publisher'
    $Publisher = $issued.Thumbprint
    Assert-Equal $false ((Test-Signed 'fixture.exe') -eq '') 'another publisher'
    # the check that the README and the guide in the zip give to users: the same text, and the same answers
    $readme = [regex]::Match([IO.File]::ReadAllText((Join-Path $root 'README.md')), '(?s)```powershell\n(\$pin = .+?)\n```').Groups[1].Value
    $build = [IO.File]::ReadAllText((Join-Path $root 'Build-SouthTrayPortable.ps1'))
    $guide = [regex]::Match($build, '(?s)\n( +\$pin = ''__THUMBPRINT__''.+?-FilesToSkip SouthTray\.cat)\n').Groups[1].Value
    $flat = { param($text) ($text -replace '(?m)^\s+', '') -replace "(?<=pin = ')\w+", '' }
    Assert-Equal (& $flat $readme) (& $flat $guide) 'the same check in both documents'
    $docPin = [regex]::Match($readme, "pin = '(\w+)'").Groups[1].Value
    Assert-Equal ([regex]::Match([IO.File]::ReadAllText((Join-Path $root 'Install-SouthTray.ps1')), "Publisher\s*=\s*'(\w+)'").Groups[1].Value) $docPin 'documented publisher'
    function Format-List { process { $_ } }
    function Test-FileCatalog { }
    foreach ($c in $cases) {
        $status = $c[1]; $message = $c[2]; $cert = $c[3]; $wanted = $c[4]
        $pin = if ($cert) { $cert.Thumbprint } else { $self.Thumbprint }
        $answers = @(& ([scriptblock]::Create($readme.Replace($docPin, $pin))))
        Assert-Equal 4 $answers.Count 'files checked'
        Assert-Equal $(if ($wanted) { 'ok' } else { 'STOP' }) $answers[0].Result ('documented check: ' + $c[0])
    }
    $status = 'Valid'; $message = ''; $cert = $self
    Assert-Equal 'STOP' @(& ([scriptblock]::Create($readme)))[0].Result 'documented check: another signer'
    Write-Output 'Signature status and publisher checks passed'
}

function Test-BuildIsolation {
    . (Get-TestFunction 'Build-SouthTrayPortable.ps1' 'Assert-BuildDestination')
    $path = Join-Path $work 'output'
    [void][IO.Directory]::CreateDirectory($path)
    $settings = Join-Path $path 'settings.txt'
    [IO.File]::WriteAllText($settings, 'preserve')
    $rejected = $false
    try { Assert-BuildDestination $path } catch { $rejected = $true }
    Assert-Equal $true $rejected 'unexpected build data rejected'
    Assert-Equal 'preserve' ([IO.File]::ReadAllText($settings)) 'unexpected data retained'
    . (Join-Path $root 'tools\BuildInputs.ps1')
    foreach ($inputFile in Get-SouthTrayInputs $root) {
        Assert-Equal $true (Test-Path -LiteralPath $inputFile -PathType Leaf) $inputFile
    }
    # what a release may be built from
    $public = Join-Path $work 'public'
    foreach ($inputFile in Get-SouthTrayInputs $root) {
        $to = Join-Path $public $inputFile
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $to))
        if ($inputFile -match '\.(ico|cer)$') { [IO.File]::Copy((Join-Path $root $inputFile), $to); continue }
        $text = [regex]::Replace([IO.File]::ReadAllText((Join-Path $root $inputFile)), ('(?ms)^[ \t]*// <' + 'private>\r?\n.*?^[ \t]*// </' + 'private>\r?\n'), '')
        if ($inputFile -eq 'bypass-networks-default.txt') { $text = "# none`n" }
        [IO.File]::WriteAllText($to, $text)
    }
    Assert-PublicSources $public
    $list = Join-Path $public 'bypass-networks-default.txt'; $source = Join-Path $public 'Shared.cs'; $clean = [IO.File]::ReadAllText($source)
    foreach ($case in 'networks', 'private block', 'export') {
        switch ($case) {
            'networks' { [IO.File]::WriteAllText($list, "on | Office | 192.0.2.0/24`n") }
            'private block' { [IO.File]::WriteAllText($source, $clean + '        // <' + "private>`n") }
            'export' { [void][IO.Directory]::CreateDirectory((Join-Path $public 'tools')); [IO.File]::WriteAllText((Join-Path $public 'tools\Export-Any.ps1'), '') }
        }
        $rejected = $false; try { Assert-PublicSources $public } catch { $rejected = $true }
        Assert-Equal $true $rejected "release refused: $case"
        [IO.File]::WriteAllText($list, "# none`n"); [IO.File]::WriteAllText($source, $clean)
    }
    Write-Output 'Build input and destination checks passed'
}

Push-Location -LiteralPath $root
try {
    Test-InstallRollback
    Test-DeveloperCopy
    Test-ZipVersion
    Test-InstallerGuards
    Test-DeveloperRemoval
    Test-SharedTasks
    Test-ResetScript
    Test-AutostartRecord
    Test-SignaturePolicy
    Test-BuildIsolation
    $options = (Get-Content -LiteralPath 'SouthTray.rsp') -replace '^/target:winexe$', '/target:exe'
    $rsp = Join-Path $work 'Tests.rsp'
    [IO.File]::WriteAllLines($rsp, [string[]]$options)
    $runner = Join-Path $work 'Tests.exe'
    # the helper's own code as well, without its entry point (SouthTrayAdmin.cs)
    $helper = @(Get-Content -LiteralPath 'SouthTray-admin.rsp' | Where-Object { $_ -like 'src\SouthTray.Admin\*.cs' })
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig /define:OFFLINE_TESTS /main:SouthTray.OfflineTests ('/out:' + $runner) ('@' + $rsp) $helper tests\OfflineTests.cs
    if ($LASTEXITCODE) { throw 'Offline tests failed to compile' }
    & $runner
    if ($LASTEXITCODE) { throw 'Offline tests failed' }
} finally {
    Pop-Location
    $tmp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    if ((Split-Path -Parent $work) -eq $tmp -and (Split-Path -Leaf $work) -match '^SouthTray-tests-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
