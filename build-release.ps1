# Builds the programs in target\release without the folder names of this computer.
# Rust writes source paths into programs, and these contain the Windows user name.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

# Later rules win, so the project folder comes after the profile that may contain it.
$separator = [string][char]0x1f
$env:CARGO_ENCODED_RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=home", "--remap-path-prefix=$PSScriptRoot=netsentry" -join $separator
try {
    cargo build --release --locked
    if ($LASTEXITCODE -ne 0) { throw 'the build failed' }
} finally {
    Remove-Item Env:CARGO_ENCODED_RUSTFLAGS
}

foreach ($name in 'netsentry.exe', 'netsentry-panel.exe') {
    $exe = Join-Path $PSScriptRoot "target\release\$name"
    $bytes = [IO.File]::ReadAllBytes($exe)
    foreach ($encoding in 'iso-8859-1', 'utf-16') {
        $text = [Text.Encoding]::GetEncoding($encoding).GetString($bytes)
        if ($text.IndexOf($env:USERNAME, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "$exe contains the user name, do not publish it"
        }
    }
    Write-Output "Built $exe without the user name."
}
