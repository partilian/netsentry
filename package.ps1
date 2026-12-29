# Builds the programs and packs them with all licences into target\package.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
& "$PSScriptRoot\build-release.ps1"

$target = 'x86_64-pc-windows-gnu'
$metadata = cargo metadata --locked --format-version 1 --filter-platform $target | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
$version = ($metadata.packages | Where-Object name -eq 'netsentry').version
$name = "netsentry-$version-x86_64-windows"
$package = Join-Path $PSScriptRoot 'target\package'
if (Test-Path $package) { Remove-Item -Recurse -Force $package }
$folder = Join-Path $package $name
$licenses = Join-Path $folder 'licenses'
New-Item -ItemType Directory $licenses | Out-Null
Copy-Item target\release\netsentry.exe, target\release\netsentry-panel.exe, LICENSE $folder

# Libraries that end up in the programs, without those that only help to build
$used = cargo tree --locked -e normal --target $target --prefix none -f '{p}' |
    ForEach-Object { ($_ -split ' ')[0, 1] -join ' ' } | Sort-Object -Unique
$text = New-Object Text.StringBuilder
[void]$text.AppendLine('NetSentry contains the libraries below. Their licenses follow each name.')
foreach ($library in $metadata.packages | Sort-Object name, version) {
    if (-not $library.source -or $used -notcontains "$($library.name) v$($library.version)") { continue }
    $source = Split-Path $library.manifest_path
    [void]$text.AppendLine("`n$('=' * 78)`n$($library.name) $($library.version): $($library.license)`n$($library.repository)")
    $files = Get-ChildItem $source -Recurse -File |
        Where-Object { $_.Name -match 'licen[sc]e|copying|notice|copyright|^ofl|^ufl' -and $_.Extension -ne '.rs' }
    if (-not $files) {
        $authors = ($library.authors | ForEach-Object { $_ -replace '\s*<.*' }) -join ', '
        $file = if ($library.license -match 'Apache-2.0') { 'Apache-2.0.txt' } elseif ($library.license -eq 'BSL-1.0') { 'BSL-1.0.txt' } else { throw "$($library.name) has no license file" }
        [void]$text.AppendLine("Authors: $authors`nLicense: see $file")
    }
    foreach ($file in $files) { [void]$text.AppendLine("`n--- $($file.Name)`n$([IO.File]::ReadAllText($file.FullName))") }
}
[IO.File]::WriteAllText("$licenses\libraries.txt", ($text.ToString() -replace "`r`n", "`n"))

$docs = Join-Path (rustc --print sysroot) 'share\doc'
Copy-Item "$docs\COPYING3" "$licenses\GPL-3.0.txt"
Copy-Item "$docs\COPYING.RUNTIME" "$licenses\gcc-runtime.txt"
Copy-Item "$docs\rust\COPYRIGHT-library.html" "$licenses\rust-library.html"
Copy-Item "$docs\rust\licenses\Apache-2.0.txt" $licenses
$boost = ($metadata.packages | Where-Object name -eq 'error-code').manifest_path | Split-Path
Copy-Item "$boost\LICENSE" "$licenses\BSL-1.0.txt"

@"
NetSentry $version

Shows which program is behind every network connection on Windows, and points
out connections to mining pools. It is made for Windows 11.

1. Unpack this folder.
2. Open a terminal as administrator in it and run:  .\netsentry.exe service install
3. Start netsentry-panel.exe.

To remove the service, run as administrator:  .\netsentry.exe service uninstall

Guide and source code: https://github.com/partilian/netsentry/tree/v$version

NetSentry is free software: GPL, version 2 or later (LICENSE). Some libraries in
these programs need version 3, so the programs as a whole are under GPL version 3
(licenses\GPL-3.0.txt). They come without any warranty.
"@ -replace "`r?`n", "`r`n" | Set-Content -Encoding ascii "$folder\README.txt"

$zip = Join-Path $package "$name.zip"
& "$env:SystemRoot\System32\tar.exe" -a -c -f $zip -C $package $name
if ($LASTEXITCODE -ne 0) { throw 'packing failed' }
Write-Output "$((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower())  $name.zip"
