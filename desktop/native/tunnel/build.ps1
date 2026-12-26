param([switch]$Test, [string]$TargetDir = "$PSScriptRoot\target")
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot '..\..\runtime\windows-x64' | Resolve-Path

# The official, signed DLL. Its licence allows passing it on unchanged. src/win/wintun.rs loads only this very file.
$zipUrl = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$zipHash = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
$dllHash = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
$dll = Join-Path $out 'wintun.dll'
if (-not (Test-Path $dll) -or (Get-FileHash $dll).Hash -ne $dllHash) {
    New-Item -ItemType Directory $TargetDir -Force | Out-Null
    $zip = Join-Path $TargetDir 'wintun-0.14.1.zip'
    if (-not (Test-Path $zip) -or (Get-FileHash $zip).Hash -ne $zipHash) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest $zipUrl -OutFile $zip -UseBasicParsing
        if ((Get-FileHash $zip).Hash -ne $zipHash) { throw 'wintun-0.14.1.zip is not the published file' }
    }
    Expand-Archive $zip (Join-Path $TargetDir 'wintun') -Force
    Copy-Item (Join-Path $TargetDir 'wintun\wintun\bin\amd64\wintun.dll') $dll -Force
    if ((Get-FileHash $dll).Hash -ne $dllHash) { Remove-Item $dll; throw 'wintun.dll is not the expected file' }
}

Push-Location $PSScriptRoot
try {
    $env:CARGO_TARGET_DIR = $TargetDir
    if ($Test) {
        cmd /c 'cargo test --locked 2>&1'
        if ($LASTEXITCODE) { throw 'the tests of uac-tunnel failed' }
    }
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
    cmd /c "cargo build --release --locked --config `"build.rustflags=['--remap-path-prefix=$cargoHome=cargo']`" 2>&1"
    if ($LASTEXITCODE) { throw 'uac-tunnel could not be built' }
    Copy-Item "$TargetDir\x86_64-pc-windows-msvc\release\uac-tunnel.exe" $out -Force
} finally {
    Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
    Pop-Location
}
'uac-tunnel.exe', 'wintun.dll' | ForEach-Object { Get-Item (Join-Path $out $_) } | ForEach-Object { "$($_.Name) $($_.Length) bytes $((Get-FileHash $_.FullName).Hash)" }
