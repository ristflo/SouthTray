# Releasing SouthTray

A release is one immutable version: `AppInfo.Version` in `Shared.cs` (and the two manifests) names it, and a
zip of that version is never replaced by other bytes. Developer builds are for this PC and for tests; only a
release goes to other PCs.

## Developer build and release

| | Developer build | Release |
| --- | --- | --- |
| Command | `.\Build-SouthTrayPortable.ps1` | `.\Build-SouthTrayPortable.ps1 -Release` |
| Sources | as they are | committed: no change to a tracked file, no source file outside git; the commit is recorded |
| Signer | the certificate of `SouthTray-codesign.cer`, found by its thumbprint; unsigned (with a warning) when it is missing | that certificate, required |
| Time stamp | if the server answers | required |
| Checks | Matching versions and helper level, pinned valid signatures when signed | Also requires a valid catalog, timestamps and a fresh version directory |
| Output | `dist\SouthTray-<version>\`, `dist\SouthTray-<version>-dev.zip` | `dist\v<version>\` with portable folder, ZIP, signed installer and checksums |

The certificate is SouthTray's own, self-signed (`New-SouthTraySigningCert.ps1`; the private key cannot be exported
and stays in the maintainer's certificate store). Its thumbprint is pinned in `Install-SouthTray.ps1`
(`$Publisher`); the build refuses to run when the two differ. A new certificate means a new pin and a new
release. The build, the installer and the export check each signature with one rule (`Test-PinnedSignature` in
`Install-SouthTray.ps1`): the signer is the pinned certificate, and Windows answers either `Valid` (the certificate
is trusted on that PC) or exactly CERT_E_UNTRUSTEDROOT (0x800B0109, shown as `UnknownError`), and then only if the
pinned certificate is its own root and an untrusted root is the only problem of its chain. Any other answer fails.
The catalog check then compares every file with its hash. For local unsigned testing use `-NoSign`. The
installer cannot use an unsigned archive. Microsoft describes publisher options in [code signing for Smart App Control](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/code-signing-for-smart-app-control).

What the release contains, and what checks it:

- `SouthTray.exe`, `SouthTray-admin.exe`: Authenticode-signed with a time stamp.
- `SouthTray.cat`: Windows' catalog of the SHA-256 of every file in the zip, signed. `Test-FileCatalog` fails for a
  changed, missing or added file.
- `README.txt`, `SouthTray-codesign.cer` (exported from the certificate that signed), `bypass-networks-default.txt`
  (the entries a new list of bypass networks starts with).
- Next to the zip: `Install-SouthTray.ps1`, signed, which checks the catalog, both signatures against the pinned
  thumbprint and both versions in a new folder before it changes anything; and the `.sha256.txt` with the full
  SHA-256 of the zip and the installer, the commit and the signer.

## Steps

1. Run `.\tests\Run-Tests.ps1`. Raise `AppInfo.Version` in `Shared.cs` and both manifest versions together.
   Record the change and commit all inputs. Existing version folders stay immutable even with `-Force`.
2. `.\Build-SouthTrayPortable.ps1 -Release`. It stops at the first failed check.
3. Test the zip with the installer on a PC that is not the build PC (a disposable VM is best): install, first start,
   **Set up reset**, untick an extra and tick it again, uninstall. A zip that fails a check must leave the previous
   installation working.
4. Publish the three files together, and the thumbprint. Keep the published files: the hashes identify the release.

## A false positive

1. **Find out what warned and about what.** Defender antivirus (Windows Security > Protection history, elevated
   `Get-MpThreatDetection`, events 1116/1117/1121 in *Microsoft-Windows-Windows Defender/Operational*), an attack
   surface reduction rule (events 1121/1122), SmartScreen (a reputation warning, not a detection), or the
   administrator prompt's "unknown publisher" (the certificate is not trusted there) - each answers a different
   question. Note the product, the exact detection name, the affected file or zip, its full SHA-256, the release
   version, and the signature status on that PC (`Get-AuthenticodeSignature`).
2. **Match the bytes to the release.** Compare the SHA-256 with the `.sha256.txt` and check the catalog and the
   signatures. If they differ, keep the file and investigate: it is not the release.
3. **Report an authenticated release that is detected** through Microsoft's file submission, as a software
   developer: [microsoft.com/wdsi/filesubmission](https://www.microsoft.com/en-us/wdsi/filesubmission). Submit the
   affected file with the detection name and the release version; never settings, logs, credentials or Meshnet
   data. Uploading to VirusTotal makes a file available to every antivirus vendor; a hash search does not.
4. **Tell the users** the release identity, how to verify it, and Microsoft's answer when it comes.

The installer leaves Defender settings unchanged. Keep flagged files isolated while investigating.
