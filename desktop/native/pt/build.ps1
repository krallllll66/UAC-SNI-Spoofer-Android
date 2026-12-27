param([string]$Work = (Join-Path $env:TEMP "uac-pt-build"), [string]$OutFile = "")
$ErrorActionPreference = "Stop"
$desktop = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$source = Join-Path (Split-Path -Parent $desktop) "third_party\webtunnel-client"
$target = if ($OutFile) { $OutFile } else { Join-Path $desktop "runtime\windows-x64\uac-pt.exe" }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null

$copy = Join-Path $Work "source"
if (Test-Path -LiteralPath $copy) { Remove-Item -LiteralPath $copy -Recurse -Force }
New-Item -ItemType Directory -Force $copy | Out-Null
Copy-Item (Join-Path $source "*"), (Join-Path $PSScriptRoot "..\underlay\underlay.go"), (Join-Path $PSScriptRoot "uac-pt.syso") $copy

function Edit-Copy([string]$Name, [string]$Old, [string]$New, [int]$Times) {
    $file = Join-Path $copy $Name
    $text = [IO.File]::ReadAllText($file)
    if (($text -split [regex]::Escape($Old)).Count - 1 -ne $Times) { throw "$Name has changed: expected '$Old' $Times times" }
    [IO.File]::WriteAllText($file, $text.Replace($Old, $New))
}
Edit-Copy "transport.go" "net.DialTimeout(" "underlayDialTimeout(" 2
Edit-Copy "main.go" "if method != methodWebTunnel {" `
    "if method == methodSnowflake && bound != nil {`n`t`treturn nil, false, errNoAdapter`n`t}`n`tif method != methodWebTunnel {" 1

$saved = @{}
$wanted = @{ GOOS = "windows"; GOARCH = "amd64"; GOAMD64 = "v1"; CGO_ENABLED = "0" }
foreach ($key in $wanted.Keys) {
    $saved[$key] = [Environment]::GetEnvironmentVariable($key)
    [Environment]::SetEnvironmentVariable($key, $wanted[$key])
}
Push-Location $copy
try {
    & go build -trimpath -buildvcs=false -ldflags "-s -w" -buildmode=pie -o $target .
    if ($LASTEXITCODE -ne 0) { throw "Tor transport plugin build failed" }
} finally {
    Pop-Location
    foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
}
Write-Host ("uac-pt.exe built, {0:N1} MB" -f ((Get-Item $target).Length / 1MB))
