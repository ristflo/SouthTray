<#
.SYNOPSIS
    Creates the self-signed code signing certificate that Build-SouthTrayPortable.ps1 signs SouthTray with.

.DESCRIPTION
    The certificate and its private key go into your own certificate store (Cert:\CurrentUser\My); the private
    key cannot be exported and never leaves this account. The public part is written to SouthTray-codesign.cer
    next to this script (safe to share and to keep in git); the build puts it into the release zip.

    What a self-signed signature does and does not do:
      - it shows whether a file was changed after it was signed, and that all releases come from the same key
      - on a PC that trusts the certificate (an explicit choice with -Trust), Windows
        shows the publisher "SouthTray project" in the UAC prompt instead of "Unknown publisher"
      - it does NOT help with antivirus programs or SmartScreen: they only trust certificates of a public
        certificate authority. For those, a real code signing certificate is needed.

    The certificate is an end certificate (not a certificate authority) and only good for code signing: even
    when it is trusted, it cannot be used to issue other certificates.

    Run it once. Again with -Force for a new certificate (the old one stays in the store until you delete it).
    -Trust also trusts it for your account on this PC: it goes into "Trusted Root Certification Authorities"
    (Windows asks you to confirm that) and "Trusted Publishers" of the current user. Undo:
        Get-ChildItem Cert:\CurrentUser\Root, Cert:\CurrentUser\TrustedPublisher |
            Where-Object Subject -eq 'CN=SouthTray project Code Signing, O=SouthTray project' | Remove-Item

.EXAMPLE
    .\New-SouthTraySigningCert.ps1
    .\New-SouthTraySigningCert.ps1 -Trust
#>
[CmdletBinding()]
param([switch]$Trust, [switch]$Force, [int]$Years = 5)
$ErrorActionPreference = 'Stop'
$subject = 'CN=SouthTray project Code Signing, O=SouthTray project'
$cerFile = Join-Path $PSScriptRoot 'SouthTray-codesign.cer'

$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date).AddDays(30) -and $_.HasPrivateKey } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
if ($cert -and -not $Force) {
    Write-Host ('exists    ' + $cert.Subject + '   thumbprint ' + $cert.Thumbprint + ', valid until ' + $cert.NotAfter.ToString('yyyy-MM-dd'))
} else {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -FriendlyName 'SouthTray code signing (self-signed)' `
        -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
        -KeyExportPolicy NonExportable -KeyUsage DigitalSignature -NotAfter (Get-Date).AddYears($Years) `
        -TextExtension @('2.5.29.19={critical}{text}ca=0')
    Write-Host ('created   ' + $cert.Subject + '   thumbprint ' + $cert.Thumbprint + ', valid until ' + $cert.NotAfter.ToString('yyyy-MM-dd'))
}
[IO.File]::WriteAllBytes($cerFile, $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
Write-Host ('public    ' + $cerFile)

if ($Trust) {
    foreach ($store in 'Root', 'TrustedPublisher') {
        if (Get-ChildItem ('Cert:\CurrentUser\' + $store) | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }) { Write-Host ('trusted   already in CurrentUser\' + $store); continue }
        Import-Certificate -FilePath $cerFile -CertStoreLocation ('Cert:\CurrentUser\' + $store) | Out-Null
        Write-Host ('trusted   added to CurrentUser\' + $store)
    }
}
Write-Host ('Set $Publisher in Install-SouthTray.ps1 to ' + $cert.Thumbprint + ' before building with this certificate.')
