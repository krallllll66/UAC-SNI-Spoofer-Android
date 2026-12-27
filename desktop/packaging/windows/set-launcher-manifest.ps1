param([Parameter(Mandatory)][string]$Exe)

$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class UacManifest {
    const int Manifest = 24;
    delegate bool LanguageFound(IntPtr module, IntPtr type, IntPtr name, ushort language, IntPtr parameter);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr LoadLibraryExW(string file, IntPtr reserved, uint flags);
    [DllImport("kernel32", SetLastError = true)] static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32", SetLastError = true)] static extern IntPtr FindResourceExW(IntPtr module, IntPtr type, IntPtr name, ushort language);
    [DllImport("kernel32", SetLastError = true)] static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32", SetLastError = true)] static extern uint SizeofResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32", SetLastError = true)] static extern IntPtr LockResource(IntPtr data);
    [DllImport("kernel32", SetLastError = true)] static extern bool EnumResourceLanguagesW(IntPtr module, IntPtr type, IntPtr name, LanguageFound found, IntPtr parameter);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr BeginUpdateResourceW(string file, bool deleteExisting);
    [DllImport("kernel32", SetLastError = true)] static extern bool UpdateResourceW(IntPtr update, IntPtr type, IntPtr name, ushort language, byte[] data, uint size);
    [DllImport("kernel32", SetLastError = true)] static extern bool EndUpdateResourceW(IntPtr update, bool discard);

    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }

    public static string Read(string file, out ushort language) {
        IntPtr module = LoadLibraryExW(file, IntPtr.Zero, 2);
        Check(module != IntPtr.Zero);
        try {
            ushort first = 0;
            int count = 0;
            LanguageFound found = (m, t, n, l, p) => { first = l; count++; return true; };
            EnumResourceLanguagesW(module, (IntPtr)Manifest, (IntPtr)1, found, IntPtr.Zero);
            if (count != 1) throw new InvalidOperationException(count + " manifests in " + file + ", expected one");
            language = first;
            IntPtr resource = FindResourceExW(module, (IntPtr)Manifest, (IntPtr)1, first);
            Check(resource != IntPtr.Zero);
            byte[] data = new byte[SizeofResource(module, resource)];
            Marshal.Copy(LockResource(LoadResource(module, resource)), data, 0, data.Length);
            return new UTF8Encoding(false).GetString(data);
        } finally { FreeLibrary(module); }
    }

    public static void Write(string file, ushort language, string text) {
        byte[] data = new UTF8Encoding(false).GetBytes(text);
        IntPtr update = BeginUpdateResourceW(file, false);
        Check(update != IntPtr.Zero);
        bool ok = UpdateResourceW(update, (IntPtr)Manifest, (IntPtr)1, language, data, (uint)data.Length);
        Check(EndUpdateResourceW(update, !ok) && ok);
    }
}
"@

$language = [uint16]0
$text = [UacManifest]::Read($Exe, [ref]$language)
if ($text.Contains('activeCodePage')) { exit 0 }
$end = '</asmv3:windowsSettings>'
if (-not $text.Contains($end)) { throw "The manifest of $Exe has no windowsSettings. jpackage changed it, look at this script." }
$entry = '<activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>'
(Get-Item -LiteralPath $Exe).IsReadOnly = $false
[UacManifest]::Write($Exe, $language, $text.Replace($end, $entry + $end))
if (-not [UacManifest]::Read($Exe, [ref]$language).Contains($entry)) { throw "The manifest of $Exe was not changed." }