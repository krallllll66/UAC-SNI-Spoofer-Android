$ErrorActionPreference = 'Stop'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
if (-not $vs) { throw 'Visual Studio 2022 (or its Build Tools) with the C++ x64 tools is not installed.' }
$work = Join-Path $env:TEMP "uac-setup-helper-$PID"
New-Item -ItemType Directory $work | Out-Null
try {
    $source = Join-Path $PSScriptRoot 'setup-helper.cpp'
    $command = "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul && cd /d `"$work`" && cl /nologo /std:c++17 /utf-8 /O1 /MT /EHsc /W4 /WX /LD " +
        "`"$source`" /Fesetup-helper.dll /link /Brepro /OPT:REF /OPT:ICF msi.lib user32.lib shell32.lib ole32.lib uuid.lib"
    & $env:ComSpec /d /s /c "`"$command`""
    if ($LASTEXITCODE) { throw "cl failed with exit code $LASTEXITCODE" }
    Copy-Item (Join-Path $work 'setup-helper.dll') $PSScriptRoot -Force
    $text = [IO.File]::ReadAllText($source).Replace("`r", '')
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($text))
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'setup-helper.source.sha256'), [BitConverter]::ToString($hash).Replace('-', '').ToLower() + "`n")
}
finally { Remove-Item -LiteralPath $work -Recurse -Force }