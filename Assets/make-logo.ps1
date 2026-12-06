# Draws the Block-Off logo: a white shield on an indigo tile, with one amber
# arrow bouncing off it. Writes Block-Off.png (512 px) and Block-Off.ico
# (16 to 256 px) next to this script. Run it after you change the drawing.
Add-Type -AssemblyName System.Drawing
$here = $PSScriptRoot

function New-Logo([int]$size) {
    $bmp = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)
    $k = $size / 256.0
    $g.ScaleTransform($k, $k)

    # Tile: rounded square. Small sizes get less margin so the icon fills the space.
    $m = if ($size -le 24) { 2 } else { 8 }
    $r = 56; $x0 = $m; $y0 = $m; $x1 = 256 - $m; $y1 = 256 - $m
    $tile = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $tile.AddArc($x0, $y0, 2 * $r, 2 * $r, 180, 90)
    $tile.AddArc($x1 - 2 * $r, $y0, 2 * $r, 2 * $r, 270, 90)
    $tile.AddArc($x1 - 2 * $r, $y1 - 2 * $r, 2 * $r, 2 * $r, 0, 90)
    $tile.AddArc($x0, $y1 - 2 * $r, 2 * $r, 2 * $r, 90, 90)
    $tile.CloseFigure()
    $grad = [System.Drawing.Drawing2D.LinearGradientBrush]::new(
        [System.Drawing.PointF]::new(0, 0), [System.Drawing.PointF]::new(256, 256),
        [System.Drawing.Color]::FromArgb(255, 0x4F, 0x46, 0xE5), [System.Drawing.Color]::FromArgb(255, 0x2E, 0x27, 0x8F))
    $g.FillPath($grad, $tile)

    # Shield: flat top with rounded corners, straight sides, curved point at the bottom.
    $sh = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $sh.AddLine(120, 58, 196, 58)
    $sh.AddBezier(196, 58, 208, 58, 212, 64, 212, 76)
    $sh.AddLine(212, 76, 212, 132)
    $sh.AddBezier(212, 132, 212, 172, 188, 200, 158, 214)
    $sh.AddBezier(158, 214, 128, 200, 104, 172, 104, 132)
    $sh.AddLine(104, 132, 104, 76)
    $sh.AddBezier(104, 76, 104, 64, 108, 58, 120, 58)
    $sh.CloseFigure()
    $g.FillPath([System.Drawing.Brushes]::White, $sh)

    # Arrow: comes in from the left, hits the shield, bounces away down-left.
    $w = if ($size -le 24) { 24 } else { 18 }
    $amber = [System.Drawing.Color]::FromArgb(255, 0xFB, 0xBF, 0x24)
    $pen = [System.Drawing.Pen]::new($amber, $w)
    $pen.StartCap = 'Round'; $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'
    $g.DrawLines($pen, [System.Drawing.PointF[]]@(
        [System.Drawing.PointF]::new(48, 74), [System.Drawing.PointF]::new(95, 128), [System.Drawing.PointF]::new(54, 176)))
    # Arrowhead at the end of the bounce.
    $head = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $head.AddPolygon([System.Drawing.PointF[]]@(
        [System.Drawing.PointF]::new(38, 198), [System.Drawing.PointF]::new(41, 163), [System.Drawing.PointF]::new(71, 189)))
    $g.FillPath([System.Drawing.SolidBrush]::new($amber), $head)
    $g.DrawPath([System.Drawing.Pen]::new($amber, 6), $head)

    $g.Dispose()
    return $bmp
}

$big = New-Logo 512
$big.Save((Join-Path $here 'Block-Off.png'), [System.Drawing.Imaging.ImageFormat]::Png)
$big.Dispose()

# ICO file: a header, one directory entry per size, then each size as PNG data.
# Every size Windows asks for at 100% to 200% display scaling, so it never has
# to stretch one (stretched icons look blurry).
$sizes = 16, 20, 24, 28, 30, 32, 36, 40, 44, 48, 56, 60, 64, 72, 80, 96, 128, 256
$pngs = foreach ($s in $sizes) {
    $b = New-Logo $s
    $ms = [System.IO.MemoryStream]::new()
    $b.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $b.Dispose()
    , $ms.ToArray()
}
$out = [System.IO.MemoryStream]::new()
$bw = [System.IO.BinaryWriter]::new($out)
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]; $d = if ($s -ge 256) { 0 } else { $s }
    $bw.Write([byte]$d); $bw.Write([byte]$d); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([uint16]1); $bw.Write([uint16]32)
    $bw.Write([uint32]$pngs[$i].Length); $bw.Write([uint32]$offset)
    $offset += $pngs[$i].Length
}
foreach ($p in $pngs) { $bw.Write($p) }
$bw.Flush()
[System.IO.File]::WriteAllBytes((Join-Path $here 'Block-Off.ico'), $out.ToArray())

# Preview sheet with the small sizes, to check they still read.
$sheet = [System.Drawing.Bitmap]::new(420, 140)
$g = [System.Drawing.Graphics]::FromImage($sheet); $g.Clear([System.Drawing.Color]::White)
$x = 10
foreach ($s in 16, 24, 32, 48, 64, 128) { $b = New-Logo $s; $g.DrawImage($b, $x, 70 - $s / 2, $s, $s); $x += $s + 14; $b.Dispose() }
$g.Dispose()
$sheet.Save((Join-Path $env:TEMP 'block-off-sizes.png'), [System.Drawing.Imaging.ImageFormat]::Png)
"ok"
