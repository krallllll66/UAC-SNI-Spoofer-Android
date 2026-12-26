param([switch]$Test, [string]$TargetDir = "$PSScriptRoot\target")
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot '..\..\runtime\windows-x64' | Resolve-Path
Push-Location $PSScriptRoot
try {
    $env:CARGO_TARGET_DIR = $TargetDir
    if ($Test) {
        cmd /c 'cargo test --locked 2>&1'
        if ($LASTEXITCODE) { throw 'the tests of uac-guard failed' }
    }
    cmd /c 'cargo build --release --locked 2>&1'
    if ($LASTEXITCODE) { throw 'uac-guard could not be built' }
    Copy-Item "$TargetDir\x86_64-pc-windows-msvc\release\uac-guard.exe" $out -Force
} finally {
    Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
    Pop-Location
}
Get-Item (Join-Path $out 'uac-guard.exe') | ForEach-Object { "$($_.Name) $($_.Length) bytes $((Get-FileHash $_.FullName).Hash)" }
