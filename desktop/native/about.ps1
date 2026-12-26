$ErrorActionPreference = 'Stop'
$rc = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\rc.exe" | Sort-Object { [version]$_.Directory.Parent.Name } | Select-Object -Last 1
if (-not $rc) { throw 'rc.exe (Windows SDK) is missing' }

function Write-Syso([byte[]]$Res, [string]$File) {
    $size = [BitConverter]::ToInt32($Res, 32); $header = [BitConverter]::ToInt32($Res, 36)
    if ([BitConverter]::ToUInt32($Res, 40) -ne 0x10FFFF -or 32 + $header + $size -gt $Res.Length) { throw "$File must hold nothing but a version" }
    $stream = New-Object IO.MemoryStream; $out = New-Object IO.BinaryWriter $stream
    $length = 88 + $size; while ($length % 4) { $length++ }
    $out.Write([uint16]0x8664); $out.Write([uint16]1); $out.Write([uint32]0); $out.Write([uint32](60 + $length + 10)); $out.Write([uint32]1); $out.Write([uint32]0)
    $name = [Text.Encoding]::ASCII.GetBytes(".rsrc`0`0`0"); $out.Write($name)
    $out.Write([uint32]0); $out.Write([uint32]0); $out.Write([uint32]$length); $out.Write([uint32]60); $out.Write([uint32](60 + $length)); $out.Write([uint32]0)
    $out.Write([uint16]1); $out.Write([uint16]0); $out.Write([uint32]0x40300040)
    $next = 0
    foreach ($id in 16, 1, 0x409) {
        $next += 24
        $out.Write((New-Object byte[] 14)); $out.Write([uint16]1); $out.Write([uint32]$id)
        $out.Write([uint32]$(if ($id -eq 0x409) { $next } else { 2147483648 + $next }))
    }
    $out.Write([uint32]88); $out.Write([uint32]$size); $out.Write([uint32]0); $out.Write([uint32]0)
    $out.Write($Res, 32 + $header, $size); while ($stream.Length -lt 60 + $length) { $out.Write([byte]0) }
    $out.Write([uint32]72); $out.Write([uint32]0); $out.Write([uint16]3)
    $out.Write($name); $out.Write([uint32]0); $out.Write([uint16]1); $out.Write([uint16]0); $out.Write([byte]3); $out.Write([byte]0)
    $out.Write([uint32]4)
    [IO.File]::WriteAllBytes($File, $stream.ToArray())
}

foreach ($source in Get-ChildItem $PSScriptRoot -Directory | ForEach-Object { Get-ChildItem $_.FullName -Filter 'uac-*.rc' }) {
    $res = [IO.Path]::ChangeExtension($source.FullName, '.res')
    # The icon is named relative to the .rc file.
    Push-Location $source.DirectoryName
    try { & $rc.FullName /nologo /fo $res $source.Name; if ($LASTEXITCODE) { throw "rc.exe failed for $($source.Name)" } } finally { Pop-Location }
    if ($source.Directory.Name -in 'xray', 'psiphon', 'pt') {
        Write-Syso ([IO.File]::ReadAllBytes($res)) ([IO.Path]::ChangeExtension($res, '.syso'))
        Remove-Item -LiteralPath $res
    }
    $source.BaseName
}
