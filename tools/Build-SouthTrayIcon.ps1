<#
Draws SouthTray.ico from icons\app-icon.svg (64 and 256 px) and icons\app-icon-small.svg (16 to 48 px).
The tray icon is drawn by the program itself (Tray.MakeIcon in Tray.cs); icons\tray.svg shows the same picture.

    .\tools\Build-SouthTrayIcon.ps1                    # writes SouthTray.ico
    .\tools\Build-SouthTrayIcon.ps1 -Preview <folder>  # also writes a PNG of every frame there

The SVG files may use only what this script draws: rect, circle, path, g with translate(x y), linear and radial
gradients in userSpaceOnUse, fill-opacity, stroke-opacity, stroke-linecap and stroke-linejoin round, fill-rule evenodd.
#>
param([string]$Preview = '', [string]$OutputFile)
$ErrorActionPreference = 'Stop'
# WPF draws only in a single-threaded apartment
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $a = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', $MyInvocation.MyCommand.Path)
    if ($OutputFile) { $a += @('-OutputFile', $OutputFile) }
    if ($Preview) { $a += @('-Preview', $Preview) }
    & "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" @a
    exit $LASTEXITCODE
}
Add-Type -AssemblyName PresentationCore, WindowsBase
$root = Split-Path (Split-Path $MyInvocation.MyCommand.Path)
$inv = [Globalization.CultureInfo]::InvariantCulture

function Get-Number($node, [string]$name, [double]$default = 0) {
    $t = $node.GetAttribute($name); if ($t) { [double]::Parse($t, $inv) } else { $default }
}
function Get-Color([string]$text, [double]$opacity) {
    $c = [Windows.Media.ColorConverter]::ConvertFromString($text); $c.A = [byte][Math]::Round(255 * $opacity); $c
}
function Get-Brush($node, [string]$name, $gradients) {
    $t = $node.GetAttribute($name); if (-not $t -or $t -eq 'none') { return $null }
    if ($t -match '^url\(#(.+)\)$') { return $gradients[$Matches[1]] }
    [Windows.Media.SolidColorBrush]::new((Get-Color $t (Get-Number $node "$name-opacity" 1)))
}
function Read-Gradient($node) {
    if ($node.LocalName -eq 'linearGradient') {
        $b = [Windows.Media.LinearGradientBrush]::new()
        $b.StartPoint = [Windows.Point]::new((Get-Number $node x1), (Get-Number $node y1))
        $b.EndPoint = [Windows.Point]::new((Get-Number $node x2), (Get-Number $node y2))
    } elseif ($node.LocalName -eq 'radialGradient') {
        $b = [Windows.Media.RadialGradientBrush]::new()
        $b.Center = $b.GradientOrigin = [Windows.Point]::new((Get-Number $node cx), (Get-Number $node cy))
        $b.RadiusX = $b.RadiusY = Get-Number $node r
    } else { throw "Unknown element in defs: $($node.LocalName)" }
    $b.MappingMode = 'Absolute'
    foreach ($s in $node.ChildNodes) {
        if ($s.NodeType -ne 'Element') { continue }
        $b.GradientStops.Add([Windows.Media.GradientStop]::new((Get-Color $s.GetAttribute('stop-color') (Get-Number $s 'stop-opacity' 1)), (Get-Number $s offset)))
    }
    $b
}
function Add-Shapes($parent, $ctx, $gradients) {
    foreach ($node in $parent.ChildNodes) {
        if ($node.NodeType -ne 'Element' -or $node.LocalName -eq 'title') { continue }
        if ($node.LocalName -eq 'defs') {
            foreach ($g in $node.ChildNodes) { if ($g.NodeType -eq 'Element') { $gradients[$g.GetAttribute('id')] = Read-Gradient $g } }
            continue
        }
        $moved = $node.GetAttribute('transform')
        if ($moved) {
            if ($moved -notmatch '^translate\((-?[\d.]+) (-?[\d.]+)\)$') { throw "Unknown transform: $moved" }
            $ctx.PushTransform([Windows.Media.TranslateTransform]::new([double]::Parse($Matches[1], $inv), [double]::Parse($Matches[2], $inv)))
        }
        if ($node.LocalName -eq 'g') { Add-Shapes $node $ctx $gradients }
        else {
            switch ($node.LocalName) {
                'rect' {
                    $r = [Windows.Rect]::new((Get-Number $node x), (Get-Number $node y), (Get-Number $node width), (Get-Number $node height))
                    $geo = [Windows.Media.RectangleGeometry]::new($r, (Get-Number $node rx), (Get-Number $node rx))
                }
                'circle' {
                    $r = Get-Number $node r
                    $geo = [Windows.Media.EllipseGeometry]::new([Windows.Point]::new((Get-Number $node cx), (Get-Number $node cy)), $r, $r)
                }
                'path' {
                    $rule = if ($node.GetAttribute('fill-rule') -eq 'evenodd') { 'F0 ' } else { 'F1 ' }
                    $geo = [Windows.Media.Geometry]::Parse($rule + $node.GetAttribute('d'))
                }
                default { throw "Unknown element: $($node.LocalName)" }
            }
            $pen = $null; $stroke = Get-Brush $node stroke $gradients
            if ($stroke) {
                $pen = [Windows.Media.Pen]::new($stroke, (Get-Number $node 'stroke-width' 1))
                if ($node.GetAttribute('stroke-linecap') -eq 'round') { $pen.StartLineCap = $pen.EndLineCap = 'Round' }
                if ($node.GetAttribute('stroke-linejoin') -eq 'round') { $pen.LineJoin = 'Round' }
            }
            $ctx.DrawGeometry((Get-Brush $node fill $gradients), $pen, $geo)
        }
        if ($moved) { $ctx.Pop() }
    }
}
# the SVG file drawn at size x size pixels, as PNG bytes
function Get-Png([string]$file, [int]$size) {
    $svg = ([xml][IO.File]::ReadAllText($file)).DocumentElement
    $scale = $size / [double]::Parse($svg.GetAttribute('viewBox').Split(' ')[2], $inv)
    $v = [Windows.Media.DrawingVisual]::new(); $c = $v.RenderOpen()
    $c.PushTransform([Windows.Media.ScaleTransform]::new($scale, $scale)); Add-Shapes $svg $c @{}; $c.Close()
    $bmp = [Windows.Media.Imaging.RenderTargetBitmap]::new($size, $size, 96, 96, [Windows.Media.PixelFormats]::Pbgra32); $bmp.Render($v)
    $enc = [Windows.Media.Imaging.PngBitmapEncoder]::new(); $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp))
    $ms = [IO.MemoryStream]::new(); $enc.Save($ms); , $ms.ToArray()
}

# an .ico of PNG frames
$frames = foreach ($size in 16, 20, 24, 32, 40, 48, 64, 256) {
    $src = if ($size -ge 64) { 'app-icon.svg' } else { 'app-icon-small.svg' }
    $png = Get-Png (Join-Path $root "icons\$src") $size
    if ($Preview) { [IO.Directory]::CreateDirectory($Preview) | Out-Null; [IO.File]::WriteAllBytes((Join-Path $Preview "app-icon-$size.png"), $png) }
    @{ Size = $size; Png = $png }
}
$ms = [IO.MemoryStream]::new(); $w = [IO.BinaryWriter]::new($ms)
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$frames.Count)
$offset = 6 + 16 * $frames.Count
foreach ($f in $frames) {
    $b = [byte]($f.Size % 256)
    $w.Write($b); $w.Write($b); $w.Write([byte]0); $w.Write([byte]0); $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$f.Png.Length); $w.Write([uint32]$offset); $offset += $f.Png.Length
}
foreach ($f in $frames) { $w.Write($f.Png) }
if (-not $OutputFile) { $OutputFile = Join-Path $root 'SouthTray.ico' }
$w.Flush()
[IO.File]::WriteAllBytes($OutputFile, $ms.ToArray())
'SouthTray.ico: ' + (($frames | ForEach-Object { $_.Size }) -join ', ') + ' px'
