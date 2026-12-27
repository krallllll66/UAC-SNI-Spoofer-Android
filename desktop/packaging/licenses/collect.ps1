# Collects the licence texts that lie in the "licenses" folder of the Windows package. Run it after a new
# version of an engine or a changed dependency; the texts are kept in the project, so packing does not need it.
#
#   -OpenVpn     unpacked folder with openvpn-<version> and openssl-<version> (desktop/native/openvpn/build.ps1)
#   -Psiphon     checkout of psiphon-tunnel-core at the commit in desktop/native/psiphon/build.ps1
#   -TorBundle   unpacked Tor expert bundle (desktop/native/tor/fetch.ps1)
#   -App         the app folder of the Windows package (task windowsAppFolder), for the Java libraries
# The Go modules of uac-xray.exe and uac-pt.exe must be in Go's module cache ("go mod download").
#   -Zig         unpacked Zig compiler (desktop/native/byedpi/build.ps1), for the C runtime inside uac-byedpi.exe
#   -RustOnly    only Rust-libraries.txt; needs none of the others
[CmdletBinding(DefaultParameterSetName = 'All')]
param([Parameter(Mandatory, ParameterSetName = 'All')][string]$OpenVpn, [Parameter(Mandatory, ParameterSetName = 'All')][string]$Psiphon,
    [Parameter(Mandatory, ParameterSetName = 'All')][string]$TorBundle, [Parameter(Mandatory, ParameterSetName = 'All')][string]$App,
    [Parameter(Mandatory, ParameterSetName = 'All')][string]$Zig,
    [Parameter(Mandatory, ParameterSetName = 'Rust')][switch]$RustOnly)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$utf8 = New-Object Text.UTF8Encoding $false

function Copy-Text([string]$From, [string]$Name) { Copy-Item -LiteralPath $From -Destination (Join-Path $PSScriptRoot $Name) -Force }

function Find-Texts([string]$Folder) {
    @(Get-ChildItem -LiteralPath $Folder -File | Where-Object { $_.Name -match '^(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|PATENTS|UNLICENSE)' } | Sort-Object Name)
}

function Write-Collection([string]$Name, [string]$Title, [Collections.IDictionary]$Folders) {
    $texts = [ordered]@{}; $without = @()
    foreach ($library in $Folders.Keys) {
        $files = Find-Texts $Folders[$library]
        if (-not $files) { $without += $library; continue }
        $text = (($files | ForEach-Object { [IO.File]::ReadAllText($_.FullName).Replace("`r", '').Trim() }) -join "`n`n")
        if (-not $texts.Contains($text)) { $texts[$text] = @() }
        $texts[$text] += $library
    }
    $out = New-Object Text.StringBuilder
    [void]$out.Append("$Title`n")
    if ($without) { [void]$out.Append("`nWithout a licence file in their source package:`n" + (($without | ForEach-Object { "  $_`n" }) -join '')) }
    foreach ($text in $texts.Keys) {
        [void]$out.Append("`n" + ('=' * 78) + "`n" + (($texts[$text] | ForEach-Object { "$_`n" }) -join '') + ('-' * 78) + "`n$text`n")
    }
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot $Name), $out.ToString(), $utf8)
    "$Name`: $($Folders.Count) libraries, $($texts.Count) texts, $($without.Count) without a file: $($without -join ', ')"
}

if (-not $RustOnly) {

# --- Single texts ---
Copy-Text "$root\core\direct\LICENSE" 'AGPL-3.0.txt'
Copy-Text "$root\core\direct\NOTICE.md" 'UAC-DIRECT-NOTICE.md'
Copy-Text "$root\core\aether\TRADEMARK.md" 'AETHER-TRADEMARK.md'
Copy-Text "$root\core\quiche\COPYING" 'quiche.txt'
Copy-Text "$root\third_party\xray-LICENSE.txt" 'Xray-MPL-2.0.txt'
Copy-Text "$root\third_party\flag-icons-LICENSE.txt" 'flag-icons.txt'
Copy-Text "$root\third_party\vazirmatn-OFL.txt" 'Vazirmatn-OFL.txt'
Copy-Text "$root\desktop\src\main\resources\font\roboto-OFL.txt" 'Roboto-OFL.txt'
Copy-Text "$root\app\src\main\assets\byedpi-LICENSE.txt" 'ByeDPI.txt'
Copy-Text "$Zig\lib\libc\mingw\COPYING" 'MinGW-w64.txt'
Copy-Text "$Psiphon\LICENSE" 'Psiphon-GPL-3.0.txt'
foreach ($name in 'tor', 'libevent', 'openssl', 'zlib') { Copy-Text "$TorBundle\docs\$name.txt" "Tor-$name.txt" }
$openVpnSource = @(Get-ChildItem $OpenVpn -Directory -Filter 'openvpn-*')[0].FullName
$openSslSource = @(Get-ChildItem $OpenVpn -Directory -Filter 'openssl-*')[0].FullName
Copy-Text "$openVpnSource\COPYING" 'OpenVPN-COPYING.txt'
Copy-Text "$openVpnSource\COPYRIGHT.GPL" 'OpenVPN-GPL-2.0.txt'
Copy-Text "$openSslSource\LICENSE.txt" 'Apache-2.0.txt'

# --- Java libraries, and two texts that are in no package ---
$bouncyCastle = @(Get-ChildItem $App -Filter 'bcprov-*.jar')[0].FullName
$text = (& java -cp $bouncyCastle org.bouncycastle.LICENSE) -join "`n"
if ($text -notmatch 'Legion of the Bouncy Castle') { throw 'The licence of BouncyCastle could not be read' }
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'BouncyCastle.txt'), $text.Trim() + "`n", $utf8)
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead(@(Get-ChildItem $App -Filter 'jna-5*.jar')[0].FullName)
try { [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry('META-INF/LICENSE'), (Join-Path $PSScriptRoot 'JNA.txt'), $true) }
finally { $zip.Dispose() }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest 'https://raw.githubusercontent.com/google/skia/main/LICENSE' -OutFile (Join-Path $PSScriptRoot 'Skia.txt') -UseBasicParsing
Invoke-WebRequest 'https://raw.githubusercontent.com/cloudflare/boringtun/master/LICENSE.md' -OutFile (Join-Path $PSScriptRoot 'boringtun.txt') -UseBasicParsing

$cache = (& go env GOMODCACHE).Trim()
$modules = [ordered]@{ 'The Go standard library and runtime' = (& go env GOROOT).Trim() }
foreach ($program in 'uac-xray', 'uac-pt', 'uac-psiphon') {
    $rows = @(& go version -m "$root\desktop\runtime\windows-x64\$program.exe" | ForEach-Object { , ($_.Trim() -split "`t") })
    for ($i = 0; $i -lt $rows.Count; $i++) {
        $row = $rows[$i]
        if ($row[0] -ne 'dep') { continue }
        if ($program -eq 'uac-psiphon') { $folder = "$Psiphon\vendor\$($row[1].Replace('/', '\'))" }
        else {
            if ($i + 1 -lt $rows.Count -and $rows[$i + 1][0] -eq '=>') { $row = $rows[$i + 1] }
            $folder = [regex]::Replace("$($row[1])@$($row[2])", '[A-Z]', { param($m) '!' + $m.Value.ToLower() }).Replace('/', '\')
            $folder = Join-Path $cache $folder
        }
        if (-not (Test-Path -LiteralPath $folder)) { throw "$program uses $($row[1]) $($row[2]), but $folder does not exist" }
        $modules["$($row[1]) $($row[2])"] = $folder
    }
}
Write-Collection 'Go-libraries.txt' 'Go libraries inside uac-xray.exe, uac-pt.exe and uac-psiphon.exe' $modules

}

# --- Rust ---
$crates = [ordered]@{}
foreach ($crate in 'core\aether', 'core\direct', 'desktop\native\guard', 'desktop\native\tunnel') {
    Push-Location "$root\core\aether"
    try {
        $ErrorActionPreference = 'Continue'
        $json = (& cargo metadata --format-version 1 --locked --filter-platform x86_64-pc-windows-msvc --manifest-path "$root\$crate\Cargo.toml" 2>$null) -join ''
        $names = @(& cargo tree --locked --target x86_64-pc-windows-msvc -e normal --prefix none -f '{p}' --manifest-path "$root\$crate\Cargo.toml" 2>$null)
        $ErrorActionPreference = 'Stop'
    }
    finally { Pop-Location }
    if (-not $names) { throw "cargo tree failed for $crate" }
    $used = @{}; foreach ($name in $names) { if ($name -match '^(\S+) v(\S+)') { $used["$($Matches[1]) $($Matches[2])"] = $true } }
    Add-Type -AssemblyName System.Web.Extensions
    $reader = New-Object Web.Script.Serialization.JavaScriptSerializer; $reader.MaxJsonLength = [int]::MaxValue
    foreach ($package in $reader.DeserializeObject($json)['packages']) {
        $key = "$($package['name']) $($package['version'])"
        if ($used[$key] -and $package['source']) { $crates["$key ($($package['license']))"] = Split-Path $package['manifest_path'] -Parent }
    }
}
Write-Collection 'Rust-libraries.txt' 'Rust libraries inside aether.dll, Direct.dll, uac-guard.exe and uac-tunnel.exe' $crates