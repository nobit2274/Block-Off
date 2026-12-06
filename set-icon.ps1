# Puts Assets\Block-Off.ico into an .exe as its icon (resource ID 1), plus the
# version details from Cargo.toml, using
# Windows' own UpdateResource API. build.ps1 runs this after each build, because
# the slim GNU Rust toolchain has no resource compiler.
param([Parameter(Mandatory)][string]$Exe, [string]$Icon = (Join-Path $PSScriptRoot 'Assets\Block-Off.ico'))
$ErrorActionPreference = 'Stop'

Add-Type -Namespace BlockOff -Name Res -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr BeginUpdateResource(string file, bool deleteExisting);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool UpdateResource(IntPtr h, IntPtr type, IntPtr name, ushort lang, byte[] data, uint size);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool EndUpdateResource(IntPtr h, bool discard);
'@

$ico = [IO.File]::ReadAllBytes($Icon)
$count = [BitConverter]::ToUInt16($ico, 4)
$h = [BlockOff.Res]::BeginUpdateResource($Exe, $false)
if ($h -eq [IntPtr]::Zero) { throw "Can't open $Exe to add the icon." }
$group = [IO.MemoryStream]::new()
$gw = [IO.BinaryWriter]::new($group)
$gw.Write([uint16]0); $gw.Write([uint16]1); $gw.Write([uint16]$count)
$ok = $true
for ($i = 0; $i -lt $count; $i++) {
    $e = 6 + 16 * $i
    $size = [BitConverter]::ToUInt32($ico, $e + 8)
    $offset = [BitConverter]::ToUInt32($ico, $e + 12)
    $data = [byte[]]::new($size)
    [Array]::Copy($ico, $offset, $data, 0, $size)
    # RT_ICON = 3, one resource per image.
    $ok = $ok -and [BlockOff.Res]::UpdateResource($h, [IntPtr]3, [IntPtr]($i + 1), 0, $data, $size)
    $gw.Write($ico, $e, 12)          # width, height, colors, reserved, planes, bit count, size
    $gw.Write([uint16]($i + 1))      # resource ID instead of the file offset
}
$gw.Flush()
$g = $group.ToArray()
# RT_GROUP_ICON = 14, ID 1: the icon Explorer and the window use.
$ok = $ok -and [BlockOff.Res]::UpdateResource($h, [IntPtr]14, [IntPtr]1, 0, $g, $g.Length)

# Version details (RT_VERSION = 16), shown on the Details tab of the file's
# Properties. The version number comes from Cargo.toml, such as 0.3.0 or
# 0.3.0-beta. Windows wants plain numbers in one field, so the "-beta" part only
# goes into the text fields.
$m = (Select-String -Path (Join-Path $PSScriptRoot 'Cargo.toml') -Pattern '^version\s*=\s*"([\d.]+)(-[\w.]+)?"' |
    Select-Object -First 1).Matches[0]
$version = $m.Groups[0].Value -replace '^version\s*=\s*"|"$', ''
$parts = @($m.Groups[1].Value.Split('.') | ForEach-Object { [int]$_ }) + @(0, 0, 0)

function Get-Block([string]$key, [byte[]]$value, [uint16]$valueLen, [uint16]$type, [object[]]$children) {
    # One VS_VERSIONINFO-style block: length, value length, type, key, value, children.
    # Each part starts on a 4-byte boundary.
    $ms = [IO.MemoryStream]::new(); $w = [IO.BinaryWriter]::new($ms)
    $w.Write([uint16]0); $w.Write($valueLen); $w.Write($type)
    $w.Write([Text.Encoding]::Unicode.GetBytes($key + [char]0))
    while ($ms.Length % 4) { $w.Write([byte]0) }
    if ($value) { $w.Write($value) }
    foreach ($c in $children) {
        while ($ms.Length % 4) { $w.Write([byte]0) }
        $w.Write([byte[]]$c)
    }
    $w.Flush(); $b = $ms.ToArray()
    [BitConverter]::GetBytes([uint16]$b.Length).CopyTo($b, 0)
    , $b
}
function Get-StringBlock([string]$key, [string]$text) {
    Get-Block $key ([Text.Encoding]::Unicode.GetBytes($text + [char]0)) ([uint16]($text.Length + 1)) 1 @()
}

$fixed = [IO.MemoryStream]::new(); $fw = [IO.BinaryWriter]::new($fixed)
$ms = [uint32](($parts[0] -shl 16) -bor $parts[1]); $ls = [uint32](($parts[2] -shl 16) -bor $parts[3])
foreach ($d in @(0xFEEF04BDu,0x00010000, $ms, $ls, $ms, $ls, 0x3F, 0, 0x00040004, 1, 0, 0, 0)) { $fw.Write([uint32]$d) }
$fw.Flush()

$strings = @(
    Get-StringBlock 'FileDescription' 'Block-Off: internet on/off for each app'
    Get-StringBlock 'FileVersion' $version
    Get-StringBlock 'ProductName' 'Block-Off'
    Get-StringBlock 'ProductVersion' $version
    Get-StringBlock 'InternalName' 'Block-Off'
    Get-StringBlock 'OriginalFilename' 'Block-Off.exe'
)
$table = Get-Block '040904B0' $null 0 1 $strings
$sfi = Get-Block 'StringFileInfo' $null 0 1 @(, $table)
$var = Get-Block 'Translation' ([BitConverter]::GetBytes([uint32]0x04B00409)) 4 0 @()
$vfi = Get-Block 'VarFileInfo' $null 0 1 @(, $var)
$vi = Get-Block 'VS_VERSION_INFO' $fixed.ToArray() 52 0 @($sfi, $vfi)
$ok = $ok -and [BlockOff.Res]::UpdateResource($h, [IntPtr]16, [IntPtr]1, 1033, $vi, $vi.Length)

if (-not $ok) { [void][BlockOff.Res]::EndUpdateResource($h, $true); throw "UpdateResource failed." }
if (-not [BlockOff.Res]::EndUpdateResource($h, $false)) { throw "Can't save the icon into $Exe." }
