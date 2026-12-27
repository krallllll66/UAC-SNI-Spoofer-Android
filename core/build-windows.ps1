[CmdletBinding()]
param(
    [ValidateSet('Pow', 'Direct', 'All')]
    [string]$Core = 'All',
    [ValidateRange(1, 10)]
    [int]$Jobs = 10,
    [switch]$Check
)

$ErrorActionPreference = 'Stop'

$root = Split-Path $PSScriptRoot -Parent
$work = Join-Path $PSScriptRoot 'target\windows'
$runtime = Join-Path $root 'desktop\runtime\windows-x64'
$hashFile = Join-Path $runtime 'cores.inputs.sha256'
$triple = 'x86_64-pc-windows-msvc'

$nasmVersion = '2.16.03'
$nasmUrl = "https://www.nasm.us/pub/nasm/releasebuilds/$nasmVersion/win64/nasm-$nasmVersion-win64.zip"
$nasmSha256 = '3EE4782247BCB874378D02F7EAB4E294A84D3D15F3F6EE2DE2F47A46AA7226E6'

$cores = [ordered]@{
    Pow = @{
        Crate = 'aether'; Library = 'aether'; Bridge = 'aether_jni'
        BridgeSource = 'app\src\main\cpp\aether_jni.cpp', 'desktop\native\jni\aether_binding_jni.cpp'
    }
    Direct = @{
        Crate = 'direct'; Library = 'Direct'; Bridge = 'direct_jni'
        BridgeSource = 'core\direct\android\jni.cpp', 'desktop\native\jni\direct_gate_jni.cpp',
            'desktop\native\jni\direct_binding_jni.cpp'
    }
}

# --- Inputs -----------------------------------------------------------------------------------

function Get-InputsHash {
    $files = New-Object 'System.Collections.Generic.List[string]'
    foreach ($name in @(
        'core\build-windows.ps1',
        'core\aether\Cargo.toml', 'core\aether\Cargo.lock', 'core\aether\.cargo\config.toml',
        'core\direct\Cargo.toml', 'core\direct\Cargo.lock',
        'core\quiche\Cargo.toml',
        'core\quiche\quiche\Cargo.toml',
        'core\quiche\octets\Cargo.toml',
        'core\quiche\qlog\Cargo.toml',
        'core\smoltcp\Cargo.toml', 'core\smoltcp\build.rs',
        'app\src\main\cpp\aether_jni.cpp',
        'core\direct\android\jni.cpp'
    )) {
        $path = Join-Path $root $name
        if (-not [IO.File]::Exists($path)) { throw "Source file is missing: $path" }
        $files.Add($path)
    }
    foreach ($name in @(
        'core\aether\src', 'core\direct\src', 'core\quiche\quiche\src', 'core\quiche\octets\src',
        'core\quiche\qlog\src', 'core\smoltcp\src',
        'desktop\native\jni'
    )) {
        $files.AddRange([IO.Directory]::GetFiles((Join-Path $root $name), '*', 'AllDirectories'))
    }
    $files.Sort([StringComparer]::Ordinal)

    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $list = New-Object Text.StringBuilder
        foreach ($file in $files) {
            $digest = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($file))).Replace('-', '')
            $relative = $file.Substring($root.Length + 1).Replace('\', '/')
            [void]$list.Append("$digest  $relative`n")
        }
        $bytes = [Text.Encoding]::UTF8.GetBytes($list.ToString())
        return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

function Read-Stamp([string]$Path) {
    if ([IO.File]::Exists($Path)) { return [IO.File]::ReadAllText($Path).Trim() }
    return ''
}

function Read-Table([string]$Path) {
    $table = @{}
    foreach ($line in (Read-Stamp $Path) -split "`n") {
        $split = $line.IndexOf('=')
        if ($split -gt 0) { $table[$line.Substring(0, $split).Trim()] = $line.Substring($split + 1).Trim() }
    }
    return $table
}

function Write-Table([string]$Path, $Table) {
    $lines = $Table.Keys | Sort-Object | ForEach-Object { "$_=$($Table[$_])`n" }
    [IO.File]::WriteAllText($Path, $lines -join '')
}

function Get-FileSha([string]$Path) {
    if (-not [IO.File]::Exists($Path)) { return 'missing' }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-DllNames($Entry) { return "$($Entry.Library).dll", "$($Entry.Bridge).dll" }

function Get-CoreProblems($Table, [string]$Inputs, $Tools, [string[]]$Dlls) {
    if (-not $Table['inputs']) { return 'the engine DLLs have no complete build' }
    if ($Table['inputs'] -ne $Inputs) { 'the engine sources have changed since the DLLs were built' }
    foreach ($tool in $Tools.Keys) {
        $built = $Table["tool $tool"]
        if (-not $built) { $built = 'an unknown version' }
        if ($built -ne $Tools[$tool]) { "$tool`: the DLLs were built with $built, this PC has $($Tools[$tool])" }
    }
    foreach ($dll in $Dlls) {
        $actual = Get-FileSha (Join-Path $runtime $dll)
        if ($actual -eq 'missing') { "$dll is missing" }
        elseif ($actual -ne $Table[$dll]) { "$dll is not the file that was built" }
    }
}

function Get-OpenVpnProblems {
    $recipe = Join-Path $root 'desktop\native\openvpn'
    $table = Read-Table (Join-Path $runtime 'uac-openvpn.inputs.sha256')
    if ($table.Count -eq 0) { return 'uac-openvpn.exe has no complete build' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($name in 'build.ps1', 'pipe-tun.patch') {
            $text = [IO.File]::ReadAllText((Join-Path $recipe $name)).Replace("`r`n", "`n")
            $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-', '')
            if ($digest -ne $table[$name]) { "desktop\native\openvpn\$name has changed since uac-openvpn.exe was built" }
        }
    }
    finally { $sha.Dispose() }
    $actual = Get-FileSha (Join-Path $runtime 'uac-openvpn.exe')
    if ($actual -eq 'missing') { 'uac-openvpn.exe is missing' }
    elseif ($actual -ne $table['uac-openvpn.exe']) { 'uac-openvpn.exe is not the file that was built' }
}

$inputs = Get-InputsHash

# --- Tools ------------------------------------------------------------------------------------

function Invoke-Tool([string]$What, [string]$Exe, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    & $Exe @Arguments 2>&1 | ForEach-Object {
        Write-Host $(if ($_ -is [Management.Automation.ErrorRecord]) { $_.Exception.Message } else { $_ })
    }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "$What failed with exit code $code" }
}

function Find-Tool([string]$Name, [string[]]$Candidates, [string]$Help) {
    foreach ($candidate in $Candidates) {
        if ($candidate -and [IO.File]::Exists($candidate)) { return $candidate }
    }
    $command = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) { return $command.Source }
    throw "$Name was not found. $Help"
}

function Find-AndroidCMakeFolder {
    $sdks = @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT)
    $properties = Join-Path $root 'local.properties'
    if (Test-Path -LiteralPath $properties) {
        $line = Get-Content -LiteralPath $properties | Where-Object { $_ -match '^\s*sdk\.dir\s*=' } | Select-Object -First 1
        if ($line) { $sdks += ($line -replace '^\s*sdk\.dir\s*=\s*', '').Replace('\:', ':').Replace('\\', '\') }
    }
    $sdks += Join-Path $env:LOCALAPPDATA 'Android\Sdk'
    foreach ($sdk in $sdks) {
        if ($sdk -and (Test-Path -LiteralPath (Join-Path $sdk 'cmake\3.22.1\bin\cmake.exe'))) {
            return Join-Path $sdk 'cmake\3.22.1\bin'
        }
    }
    return $null
}

function Get-Nasm {
    $folder = Join-Path $root "desktop\tools\nasm-$nasmVersion"
    $exe = Join-Path $folder 'nasm.exe'
    if (Test-Path -LiteralPath $exe) { return $exe }

    $tools = Split-Path $folder -Parent
    New-Item -ItemType Directory -Path $tools -Force | Out-Null
    $zip = Join-Path $tools "nasm-$nasmVersion-win64.zip"
    if (-not (Test-Path -LiteralPath $zip) -or (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $nasmSha256) {
        Write-Host "Downloading NASM $nasmVersion"
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $progress = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'
        try { Invoke-WebRequest -Uri $nasmUrl -OutFile $zip -UseBasicParsing -TimeoutSec 120 }
        catch { throw "NASM could not be downloaded from $nasmUrl ($($_.Exception.Message)). Put the file at $zip and run again." }
        finally { $ProgressPreference = $progress }
    }
    $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    if ($actual -ne $nasmSha256) {
        Remove-Item -LiteralPath $zip -Force
        throw "The NASM download has the wrong checksum ($actual), it was deleted."
    }
    # The zip holds one folder, nasm-<version>.
    Expand-Archive -LiteralPath $zip -DestinationPath $tools -Force
    if (-not (Test-Path -LiteralPath $exe)) { throw "The NASM zip does not contain $exe" }
    return $exe
}

function Find-VisualStudio {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) {
        throw 'Visual Studio 2022 (or its Build Tools) with the C++ x64 tools is not installed.'
    }
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath |
        Select-Object -First 1
    if (-not $vs) { throw 'Visual Studio has no C++ x64 tools (component "MSVC x64/x86 build tools").' }
    return $vs
}

function Find-CMakeTool([string]$Name, [string]$StudioPath) {
    $android = Find-AndroidCMakeFolder
    return Find-Tool $Name @(
        $(if ($android) { Join-Path $android $Name }),
        (Join-Path (Find-VisualStudio) "Common7\IDE\CommonExtensions\Microsoft\CMake\$StudioPath\$Name")
    ) 'Install CMake 3.22.1 in the Android SDK Manager, it includes Ninja.'
}

function Find-LibClang {
    return Find-Tool 'libclang.dll' @(
        $(if ($env:LIBCLANG_PATH) { Join-Path $env:LIBCLANG_PATH 'libclang.dll' }),
        (Join-Path $env:ProgramFiles 'LLVM\bin\libclang.dll'),
        (Join-Path (Find-VisualStudio) 'VC\Tools\Llvm\x64\bin\libclang.dll')
    ) 'Install LLVM for Windows (https://llvm.org).'
}

function Get-ToolVersions {
    $tools = [ordered]@{
        'Rust' = { Push-Location (Join-Path $PSScriptRoot 'aether'); try { (& rustc -V) -join '' } finally { Pop-Location } }
        'MSVC' = { Read-Stamp (Join-Path (Find-VisualStudio) 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt') }
        'JDK' = { [regex]::Match([IO.File]::ReadAllText((Join-Path $env:JAVA_HOME 'release')), 'JAVA_RUNTIME_VERSION="([^"]+)"').Groups[1].Value }
        'CMake' = { ((& (Find-CMakeTool 'cmake.exe' 'CMake\bin') --version) | Select-Object -First 1) -replace '^cmake version ', '' }
        'libclang' = { (Get-Item -LiteralPath (Find-LibClang)).VersionInfo.ProductVersion }
    }
    foreach ($name in @($tools.Keys)) {
        $version = try { "$(& $tools[$name])".Trim() } catch { '' }
        $tools[$name] = if ($version) { $version } else { 'none' }
    }
    return $tools
}

function Import-VisualStudio {
    $vs = Find-VisualStudio
    $vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
    $lines = & $env:ComSpec /d /c "`"$vcvars`" >nul 2>&1 && set"
    if ($LASTEXITCODE -ne 0) { throw "$vcvars failed" }
    foreach ($line in $lines) {
        $split = $line.IndexOf('=')
        if ($split -gt 0) { [Environment]::SetEnvironmentVariable($line.Substring(0, $split), $line.Substring($split + 1)) }
    }
    return $vs
}

# --- Steps ------------------------------------------------------------------------------------

function Build-BoringSsl([string]$CMake, [string]$Ninja, [string]$Nasm) {
    Push-Location (Join-Path $PSScriptRoot 'aether')
    try {
        $ErrorActionPreference = 'Continue'
        $metadata = (& cargo metadata --format-version 1 --locked --filter-platform $triple 2>$null) -join ''
        $code = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
    }
    finally { Pop-Location }
    if ($code -ne 0) { throw 'cargo metadata failed. Run "cargo fetch --locked" in core\aether to see the reason (Cargo.lock out of date or no network).' }
    $match = [regex]::Match($metadata, '"manifest_path":"((?:[^"\\]|\\.)*[\\/]+boring-sys-([0-9.]+)[\\/]+Cargo\.toml)"')
    if (-not $match.Success) { throw 'The boring-sys package was not found in the dependencies of core\aether.' }
    $package = Split-Path $match.Groups[1].Value.Replace('\\', '\') -Parent

    $folder = Join-Path $work 'boringssl'
    $source = Join-Path $folder 'src'
    $build = Join-Path $folder 'build'
    $stampFile = Join-Path $folder 'complete.txt'
    $stamp = "boring-sys $($match.Groups[2].Value); nasm $nasmVersion; msvc $env:VCToolsVersion; Release /MT; $folder"
    $complete = (Read-Stamp $stampFile) -eq $stamp -and
        (Test-Path -LiteralPath (Join-Path $build 'crypto.lib')) -and (Test-Path -LiteralPath (Join-Path $build 'ssl.lib'))
    if (-not $complete) {
        Write-Host '== BoringSSL (Release, static runtime, NASM)'
        if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $package 'deps\boringssl') -Destination $source -Recurse
        Invoke-Tool 'BoringSSL configure' $CMake @(
            '-S', $source, '-B', $build, '-G', 'Ninja',
            "-DCMAKE_MAKE_PROGRAM=$($Ninja.Replace('\', '/'))",
            '-DCMAKE_BUILD_TYPE=Release',
            '-DCMAKE_C_COMPILER=cl', '-DCMAKE_CXX_COMPILER=cl',
            '-DCMAKE_POLICY_DEFAULT_CMP0091=NEW', '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded',
            "-DCMAKE_ASM_NASM_COMPILER=$($Nasm.Replace('\', '/'))"
        )
        Invoke-Tool 'BoringSSL build' $CMake @('--build', $build, '--target', 'crypto', 'ssl', '--parallel', "$Jobs")
        [IO.File]::WriteAllText($stampFile, $stamp)
    }
    $env:BORING_BSSL_PATH = $build.Replace('\', '/')
    $env:BORING_BSSL_INCLUDE_PATH = (Join-Path $source 'src\include').Replace('\', '/')
    $env:BORING_BSSL_ASSUME_PATCHED = '1'
}

function Get-StampFile([string]$Name) { return Join-Path $work "$Name.inputs.sha256" }

function Get-ReleaseFolder($Entry) { return Join-Path $work "$($Entry.Crate)\$triple\release" }

function Build-Library($Entry) {
    Write-Host "== $($Entry.Library).dll"
    $env:CARGO_TARGET_DIR = Join-Path $work $Entry.Crate
    Push-Location (Join-Path $PSScriptRoot 'aether')
    try {
        Invoke-Tool "cargo build of core\$($Entry.Crate)" 'cargo' @(
            'rustc', '--manifest-path', "../$($Entry.Crate)/Cargo.toml", '--locked', '--release', '--lib',
            '--target', $triple, '--jobs', "$Jobs", '--', '-C', 'link-arg=/Brepro'
        )
    }
    finally { Pop-Location }
}

function Build-Bridge($Entry, [string]$Jdk) {
    Write-Host "== $($Entry.Bridge).dll"
    $release = Get-ReleaseFolder $Entry
    $folder = Join-Path $work "jni\$($Entry.Bridge)"
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    Push-Location $folder
    try {
        Invoke-Tool "C++ build of $($Entry.Bridge).dll" 'cl' (@(
            '/nologo', '/std:c++17', '/utf-8', '/O2', '/MT', '/EHsc', '/W3', '/LD', '/DNDEBUG', '/DNOMINMAX',
            "/FI$(Join-Path $root 'desktop\native\jni\msvc_compat.h')",
            "/I$(Join-Path $Jdk 'include')", "/I$(Join-Path $Jdk 'include\win32')"
        ) + @($Entry.BridgeSource | ForEach-Object { Join-Path $root $_ }) + @(
            '/Fo.\', "/Fe$($Entry.Bridge).dll",
            '/link', '/Brepro', '/OPT:REF', '/OPT:ICF', (Join-Path $release "$($Entry.Library).dll.lib")
        ))
    }
    finally { Pop-Location }
}

function Get-BuiltFiles($Entry) {
    $files = @(
        (Join-Path (Get-ReleaseFolder $Entry) "$($Entry.Library).dll"),
        (Join-Path $work "jni\$($Entry.Bridge)\$($Entry.Bridge).dll")
    )
    foreach ($file in $files) {
        $dependents = & dumpbin /nologo /dependents $file | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '\.dll$' -and $_ -notmatch '^Dump of' }
        if ($LASTEXITCODE -ne 0 -or -not $dependents) { throw "dumpbin could not read $file" }
        $runtimeDlls = @($dependents | Where-Object { $_ -match '^(vcruntime|msvcp|msvcr|ucrtbase|concrt|api-ms-win-crt)' })
        if ($runtimeDlls) { throw "$file needs the Visual C++ runtime: $($runtimeDlls -join ', ')" }
    }
    return $files
}

function Publish-Core($Entry, [string[]]$Files, [string]$StampFile) {
    New-Item -ItemType Directory -Path $runtime -Force | Out-Null
    $table = @{ inputs = $inputs }
    foreach ($tool in $tools.Keys) { $table["tool $tool"] = $tools[$tool] }
    foreach ($file in $Files) {
        $target = Join-Path $runtime (Split-Path $file -Leaf)
        try { Copy-Item -LiteralPath $file -Destination $target -Force }
        catch { throw "$target could not be replaced. Close the program that uses it and run again. ($($_.Exception.Message))" }
        $table[(Split-Path $file -Leaf)] = Get-FileSha $file
    }
    Write-Table $StampFile $table
}

$tools = Get-ToolVersions

if ($Check) {
    $dlls = @($cores.Values | ForEach-Object { Get-DllNames $_ })
    $coreProblems = @(Get-CoreProblems (Read-Table $hashFile) $inputs $tools $dlls)
    $openVpnProblems = @(Get-OpenVpnProblems)
    foreach ($problem in $coreProblems + $openVpnProblems) { Write-Host "- $problem" }
    if ($coreProblems) { Write-Host 'Run core\build-windows.ps1' }
    if ($openVpnProblems) { Write-Host 'Run desktop\native\openvpn\build.ps1' }
    if ($coreProblems -or $openVpnProblems) { exit 1 }
    Write-Host 'Windows cores are up to date.'
    exit 0
}

# --- Build ------------------------------------------------------------------------------------

$selected = if ($Core -eq 'All') { @($cores.Keys) } else { @($Core) }

$savedEnvironment = [Environment]::GetEnvironmentVariables('Process')
try {
    foreach ($name in @($savedEnvironment.Keys)) {
        if ($name -match '^(RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_.*|CARGO_TARGET_.*|CARGO_PROFILE_.*|BORING_.*|HOST_BORING_.*|BINDGEN_.*|CLANG_PATH|CMAKE.*|(HOST_|TARGET_)?(CC|CXX|AR|CFLAGS|CXXFLAGS)(_.*)?|CL|_CL_|LINK|_LINK_)$') {
            [Environment]::SetEnvironmentVariable($name, $null)
        }
    }

    [void](Find-Tool 'cargo.exe' @() 'Install Rust from https://rustup.rs')
    [void](Find-Tool 'rustc.exe' @() 'Install Rust from https://rustup.rs')
    $ErrorActionPreference = 'Continue'
    $sysroot = & rustc --print sysroot 2>$null
    $ErrorActionPreference = 'Stop'
    if (-not $sysroot -or -not (Test-Path -LiteralPath (Join-Path $sysroot "lib\rustlib\$triple\lib"))) {
        throw "Rust target $triple is not installed. Run: rustup target add $triple"
    }

    $jdk = $env:JAVA_HOME
    if (-not $jdk -or -not (Test-Path -LiteralPath (Join-Path $jdk 'include\win32\jni_md.h'))) {
        throw 'JAVA_HOME must point to a full JDK (include\win32\jni_md.h was not found).'
    }
    $jdk = $jdk.TrimEnd('\', '/')

    [void](Import-VisualStudio)
    $cmake = Find-CMakeTool 'cmake.exe' 'CMake\bin'
    $ninja = Find-CMakeTool 'ninja.exe' 'Ninja'
    $libclang = Find-LibClang
    $env:LIBCLANG_PATH = Split-Path $libclang -Parent
    $nasm = Get-Nasm

    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
    $env:CARGO_ENCODED_RUSTFLAGS = @(
        '-C', 'target-feature=+crt-static',
        "--remap-path-prefix=$root=uac",
        "--remap-path-prefix=$cargoHome=cargo"
    ) -join [char]0x1F

    $gate = New-Object Threading.Mutex($false, 'Local\uac-windows-boringssl')
    try { [void]$gate.WaitOne() } catch [Threading.AbandonedMutexException] { }
    try { Build-BoringSsl $cmake $ninja $nasm } finally { $gate.ReleaseMutex() }

    $built = [ordered]@{}
    foreach ($name in $selected) {
        $entry = $cores[$name]
        $stampFile = Get-StampFile $name
        if (-not @(Get-CoreProblems (Read-Table $stampFile) $inputs $tools (Get-DllNames $entry))) {
            Write-Host "== $name is up to date"
            continue
        }
        foreach ($old in $hashFile, $stampFile) { if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force } }
        Build-Library $entry
        Build-Bridge $entry $jdk
        $built[$name] = Get-BuiltFiles $entry
    }
    if ((Get-InputsHash) -ne $inputs) { throw 'The engine sources changed during the build. Run it again.' }
    foreach ($name in $built.Keys) { Publish-Core $cores[$name] $built[$name] (Get-StampFile $name) }
}
finally {
    foreach ($name in @([Environment]::GetEnvironmentVariables('Process').Keys)) {
        if (-not $savedEnvironment.Contains($name)) { [Environment]::SetEnvironmentVariable($name, $null) }
    }
    foreach ($name in $savedEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name]) }
}

$complete = @{}
foreach ($name in $cores.Keys) {
    $table = Read-Table (Get-StampFile $name)
    if (@(Get-CoreProblems $table $inputs $tools (Get-DllNames $cores[$name]))) {
        Write-Host "$($selected -join ', ') is ready in $runtime. $name still has to be built from these sources."
        exit 0
    }
    foreach ($key in $table.Keys) { $complete[$key] = $table[$key] }
}
Write-Table $hashFile $complete
Write-Host "Windows cores are ready in $runtime"
exit 0
