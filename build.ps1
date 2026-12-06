# Builds Block-Off.exe with Rust (GNU toolchain) and copies it to bin\.
# Needs Rust from rustup. Install it once with:
#   winget install Rustlang.Rustup --override "-y --default-host x86_64-pc-windows-gnu --profile minimal"
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
if (-not (Test-Path (Join-Path $cargoBin 'cargo.exe'))) { throw "Can't find Rust. Install it with rustup first (see the top of this file)." }

# The GNU toolchain ships its own linker tools (dlltool, ld) in a folder that isn't on PATH.
# Add it for this build only.
$rustc = Join-Path $cargoBin 'rustc.exe'
$sysroot = (& $rustc --print sysroot).Trim()
$selfContained = Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
$env:PATH = "$cargoBin;$selfContained;$env:PATH"

# The exe keeps source file paths for crash logs. Replace your user folder with ~
# so a shared exe doesn't carry your Windows user name.
# link-self-contained=yes: always link with the files Rust ships, even when
# another MinGW is installed (GitHub's build machines have one).
$env:RUSTFLAGS = "-C link-self-contained=yes --remap-path-prefix=$env:USERPROFILE=~"

Push-Location $root
try {
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "Build failed." }
} finally { Pop-Location }

$out = Join-Path $root 'bin'
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item (Join-Path $root 'target\release\Block-Off.exe') (Join-Path $out 'Block-Off.exe') -Force
# Add the icon in a separate PowerShell, so the helper type it loads doesn't stay in this one.
pwsh -NoProfile -File (Join-Path $root 'set-icon.ps1') -Exe (Join-Path $out 'Block-Off.exe')
if ($LASTEXITCODE -ne 0) { throw "Adding the icon failed." }
Write-Host "Built $out\Block-Off.exe"
