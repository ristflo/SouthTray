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
        try { Install-VerifiedFiles $dest $stage $names } catch { $failure = $_.Exception.Message }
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
    Write-Output 'Installer rollback checks passed'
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
    Write-Output 'Build input and destination checks passed'
}

Push-Location -LiteralPath $root
try {
    Test-InstallRollback
    Test-AutostartRecord
    Test-SignaturePolicy
    Test-BuildIsolation
    $options = (Get-Content -LiteralPath 'SouthTray.rsp') -replace '^/target:winexe$', '/target:exe'
    $rsp = Join-Path $work 'Tests.rsp'
    [IO.File]::WriteAllLines($rsp, [string[]]$options)
    $runner = Join-Path $work 'Tests.exe'
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig /define:OFFLINE_TESTS /main:SouthTray.OfflineTests ('/out:' + $runner) ('@' + $rsp) tests\OfflineTests.cs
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
