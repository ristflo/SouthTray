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

# Test-PinnedSignature, read from Install-SouthTray.ps1 (the installer has to stand alone, so it holds the one copy of
# the signature rule). Dot-source the result: . (Get-SouthTraySignatureCheck $root)
function Get-SouthTraySignatureCheck([string]$Root) {
    $errors = $null; $tokens = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $Root 'Install-SouthTray.ps1'), [ref]$tokens, [ref]$errors)
    if ($errors) { throw ('Install-SouthTray.ps1 does not parse: ' + $errors[0]) }
    $node = $tree.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-PinnedSignature' }, $true)
    if (-not $node) { throw 'Install-SouthTray.ps1 has no Test-PinnedSignature.' }
    [scriptblock]::Create($node.Extent.Text)
}

function Copy-SouthTrayBuild([string]$Source, [string]$Destination) {
    $stage = Join-Path $Destination ('.install-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($stage)
    $files = 'SouthTray.exe', 'SouthTray-admin.exe', 'bypass-networks-default.txt'
    $completed = @()
    try {
        foreach ($name in $files) {
            Copy-Item -LiteralPath (Join-Path $Source $name) -Destination $stage -ErrorAction Stop
        }
        foreach ($name in $files) {
            $from = Join-Path $stage $name
            $to = Join-Path $Destination $name
            if ([IO.File]::Exists($to)) { [IO.File]::Replace($from, $to, ($from + '.old')) }
            else { [IO.File]::Move($from, $to) }
            $completed += $name
        }
    } catch {
        $failure = $_
        [array]::Reverse($completed)
        foreach ($name in $completed) {
            $to = Join-Path $Destination $name
            $backup = Join-Path $stage ($name + '.old')
            if ([IO.File]::Exists($backup)) { [IO.File]::Replace($backup, $to, (Join-Path $stage $name)) }
            else { [IO.File]::Move($to, (Join-Path $stage $name)) }
        }
        throw $failure
    }
    foreach ($name in $completed) { [IO.File]::Delete((Join-Path $stage ($name + '.old'))) }
    [IO.Directory]::Delete($stage)
}
