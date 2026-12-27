# uac-openvpn.exe

OpenVPN 2.7.10 with OpenSSL 3.5.10 linked in, for the VPN Gate and RiseupVPN exits of UAC Direct.
It has no way to use a network adapter: packets go through a named pipe to `core/direct/src/gate_windows.rs`,
and without a pipe in `--dev-node` the program ends with an options error. It needs no admin rights and changes
no adapter, route or DNS setting.

## Build

```
powershell -NoProfile -ExecutionPolicy Bypass -File desktop\native\openvpn\build.ps1 [-Work <folder>]
```

Needs Visual Studio 2022 (C++ x64), CMake 3.21 or newer, Python 3 and Git. The rest, about 215 MB, is downloaded
into `<Work>\dl` and compared with the SHA-256 values in the script. The result goes to
`desktop\runtime\windows-x64\uac-openvpn.exe`. The program contains its build date, so two builds
have different checksums. `core\build-windows.ps1 -Check` notices a program that does not belong to this recipe.

## The patch

`pipe-tun.patch` uses the "afunix" tun type OpenVPN already has (packets go to another program, no adapter) and
gives it a Windows side: `--dev-node \\.\pipe\<name>`, message mode, one message per packet. The first message is
`IFCONFIG <address> <mtu>`. When the pipe breaks, OpenVPN ends.

## A new version

1. Check the signatures of both source archives:
   - OpenVPN: `security@openvpn.net`, primary key `F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7`
     (2.7.10 is signed with subkey `33DA8C9EAE0EAE8C73172C10822F6DF096D04874`)
   - OpenSSL: primary key `B146647E45A7B33947AB226B2A2C87D161692D40` (3.5.10 is signed with subkey
     `C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2`), keys at openssl-library.org/source/pubkeys.asc
2. Change the versions and checksums in `build.ps1` and run it. `git apply` stops when the patch no longer fits.
3. Connect once to each provider.

## Licences

OpenVPN is GPL-2.0 with exceptions for linking OpenSSL and Apache-2.0 libraries; the patch is under the same terms.
OpenSSL 3 is Apache-2.0. Whoever gets the program must also get OpenVPN's `COPYING` and `COPYRIGHT.GPL`,
OpenSSL's `LICENSE.txt`, and the source: both archives, `pipe-tun.patch` and `build.ps1`.
