# Build identity for the two developer launchers. A partial copy or a checkout
# with older file timestamps must never silently reuse an unrelated executable.
function Get-SouthTrayInputs([string]$Root) {
    $files = @('Build-SouthTrayPortable.ps1', 'tools\BuildInputs.ps1', 'SouthTray-codesign.cer',
        'Install-SouthTray.ps1', 'LICENSE', 'bypass-networks-default.txt')
    foreach ($rsp in 'SouthTray.rsp', 'SouthTray-admin.rsp') {
        $files += $rsp
        foreach ($line in Get-Content -LiteralPath (Join-Path $Root $rsp)) {
            if ($line -match '^/win32(icon|manifest):(.+)$') { $files += $Matches[2] }
            elseif ($line -match '^[^#/].*\.cs$') { $files += $line }
        }
    }
    [string[]]$ordered = $files | Sort-Object -Unique
    [array]::Sort($ordered, [StringComparer]::Ordinal)
    $ordered
}

# A release is built from the published sources only: no block marked as private, no networks in the default list, and not
# the repository that holds the export. A local build may contain all of that.
function Assert-PublicSources([string]$Root) {
    if (Test-Path -Path (Join-Path $Root 'tools\Export-*.ps1')) { throw 'A release is built in the public repository, not here.' }
    foreach ($file in Get-SouthTrayInputs $Root) {
        if ($file -match '\.(ico|cer)$') { continue }
        if ([IO.File]::ReadAllText((Join-Path $Root $file)) -match ('(?m)^\s*// </?' + 'private>')) { throw ($file + ' holds a block marked as private.') }
    }
    $entries = @([IO.File]::ReadAllLines((Join-Path $Root 'bypass-networks-default.txt')) | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') })
    if ($entries.Count) { throw 'bypass-networks-default.txt holds networks: a release has none.' }
}

function Get-SouthTrayFingerprint([string]$Root, [string]$BuildFolder) {
    foreach ($file in Get-SouthTrayInputs $Root) {
        (Get-FileHash -LiteralPath (Join-Path $Root $file) -Algorithm SHA256 -ErrorAction Stop).Hash + '  ' + $file
    }
    foreach ($file in 'SouthTray.exe', 'SouthTray-admin.exe', 'bypass-networks-default.txt') {
        (Get-FileHash -LiteralPath (Join-Path $BuildFolder $file) -Algorithm SHA256 -ErrorAction Stop).Hash + '  output/' + $file
    }
}

function Test-SouthTrayBuild([string]$Root, [string]$BuildFolder) {
    try {
        $saved = [IO.File]::ReadAllLines($BuildFolder + '.inputs')
        $current = @(Get-SouthTrayFingerprint $Root $BuildFolder)
        return ($saved -join '|') -ceq ($current -join '|')
    } catch { return $false }
}

# Functions of Install-SouthTray.ps1 (the installer has to stand alone, so it holds the one copy: the signature rule, the
# lock while files are replaced, ...). Dot-source the result: . (Get-SouthTrayInstallerPart $root 'Test-PinnedSignature')
function Get-SouthTrayInstallerPart([string]$Root, [string[]]$Names) {
    $errors = $null; $tokens = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $Root 'Install-SouthTray.ps1'), [ref]$tokens, [ref]$errors)
    if ($errors) { throw ('Install-SouthTray.ps1 does not parse: ' + $errors[0]) }
    $text = foreach ($name in $Names) {
        $node = $tree.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
        if (-not $node) { throw "Install-SouthTray.ps1 has no $name." }
        $node.Extent.Text
    }
    [scriptblock]::Create($text -join "`n")
}
function Get-SouthTraySignatureCheck([string]$Root) { Get-SouthTrayInstallerPart $Root 'Test-PinnedSignature' }

# The files of a build into a folder: all of them, or the ones from before come back. What could not be put back is named,
# and stays in the .install-... folder.
function Copy-SouthTrayBuild([string]$Source, [string]$Destination) {
    $stage = Join-Path $Destination ('.install-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($stage)
    $files = 'SouthTray.exe', 'SouthTray-admin.exe', 'bypass-networks-default.txt'
    $hashes = @{}
    $completed = @()
    try {
        foreach ($name in $files) {
            $hashes[$name] = (Get-FileHash -LiteralPath (Join-Path $Source $name) -Algorithm SHA256 -ErrorAction Stop).Hash
            Copy-Item -LiteralPath (Join-Path $Source $name) -Destination $stage -ErrorAction Stop
        }
        foreach ($name in $files) {
            $from = Join-Path $stage $name
            $to = Join-Path $Destination $name
            if ([IO.File]::Exists($to)) { [IO.File]::Replace($from, $to, ($from + '.old')) }
            else { [IO.File]::Move($from, $to) }
            $completed += $name
        }
        foreach ($name in $files) {
            if ((Get-FileHash -LiteralPath (Join-Path $Destination $name) -Algorithm SHA256 -ErrorAction Stop).Hash -ne $hashes[$name]) { throw "$name is not the file of the build" }
        }
    } catch {
        $failure = $_.Exception.Message
        $failures = @()
        [array]::Reverse($completed)
        foreach ($name in $completed) {
            try {
                $to = Join-Path $Destination $name
                $backup = Join-Path $stage ($name + '.old')
                if ([IO.File]::Exists($backup)) { [IO.File]::Replace($backup, $to, (Join-Path $stage $name)) }
                else { [IO.File]::Move($to, (Join-Path $stage $name)) }
            } catch { $failures += ($name + ': ' + $_.Exception.Message) }
        }
        if ($failures.Count) { throw "Copy failed ($failure). Incomplete rollback. Inspect $stage. $($failures -join '; ')" }
        # only the files made here lie in it
        foreach ($name in $files) { [IO.File]::Delete((Join-Path $stage $name)) }
        try { [IO.Directory]::Delete($stage) } catch { Write-Warning "Remains: $stage" }
        throw "Copy failed ($failure). Previous files restored."
    }
    foreach ($name in $completed) { [IO.File]::Delete((Join-Path $stage ($name + '.old'))) }
    [IO.Directory]::Delete($stage)
}
