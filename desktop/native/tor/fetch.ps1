param([string]$Work = (Join-Path $env:TEMP "uac-tor-fetch"))
$ErrorActionPreference = "Stop"
$release = "15.0.21"
$archiveSha256 = "f22b8b17cb18c9fa775dfcf68acf6a2fe788336535fe94645204ca85158aa490"
$programSha256 = "25760af65f16504e8b5cfe4b9c6a84a003a19d60855abeb90987cc628f05c069"

$name = "tor-expert-bundle-windows-x86_64-$release.tar.gz"
$url = "https://archive.torproject.org/tor-package-archive/torbrowser/$release/$name"
$target = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) "runtime\windows-x64\uac-tor.exe"

function Get-Sha256($file) { (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() }

if ((Test-Path -LiteralPath $target) -and (Get-Sha256 $target) -eq $programSha256) {
    Write-Host "uac-tor.exe is already the pinned version"
    return
}
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$archive = Join-Path $Work $name
if (-not ((Test-Path -LiteralPath $archive) -and (Get-Sha256 $archive) -eq $archiveSha256)) {
    Write-Host "Downloading $url"
    & curl.exe -sSL --fail -o $archive $url
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $url" }
}
$got = Get-Sha256 $archive
if ($got -ne $archiveSha256) { throw "Checksum of $name is $got, expected $archiveSha256" }

& "$env:SystemRoot\System32\tar.exe" -xzf $archive -C $Work "tor/tor.exe"
if ($LASTEXITCODE -ne 0) { throw "Could not unpack $name" }
$program = Join-Path $Work "tor\tor.exe"
$got = Get-Sha256 $program
if ($got -ne $programSha256) { throw "Checksum of tor.exe is $got, expected $programSha256" }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
Copy-Item -LiteralPath $program -Destination $target -Force
Write-Host "uac-tor.exe installed"
