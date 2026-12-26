# Notices for the Windows version

UAC SNI Spoofer for Windows is free software under the GNU Affero General Public License, version 3
(`licenses/AGPL-3.0.txt`). Source: https://github.com/Floxu1/UAC-SNI-Spoofer-Android, with the additional terms for the
UAC Direct parts in `licenses/UAC-DIRECT-NOTICE.md`.

It contains the work of others. The texts of their licences are in the folder `licenses` beside this file, those of the
Java runtime in `runtime/legal`. All programs named `uac-*.exe` run as separate processes. Paths such as
`desktop/native/...` are in the source repository.

## Engines

| File | Project and version | Licence | Text in `licenses` |
|---|---|---|---|
| `aether.dll`, `aether_jni.dll` | UAC PoW / WARP core, `core/aether`; not affiliated with Aether, see the trademark notice | AGPL-3.0 | `AGPL-3.0.txt`, `AETHER-TRADEMARK.md` |
| `Direct.dll`, `direct_jni.dll` | UAC Direct core, `core/direct` | AGPL-3.0 | `AGPL-3.0.txt`, `UAC-DIRECT-NOTICE.md` |
| inside both | Cloudflare quiche (`core/quiche`) | BSD-2-Clause | `quiche.txt` |
| inside both | BoringSSL, from the crate boring-sys 4.22.0, and the other Rust libraries | see the file | `Rust-libraries.txt`, `boringtun.txt` |
| `uac-guard.exe` | part of this project, `desktop/native/guard`, with Rust libraries | AGPL-3.0 | `AGPL-3.0.txt`, `Rust-libraries.txt` |
| `uac-tunnel.exe` | part of this project, `desktop/native/tunnel`, with Rust libraries (smoltcp and others) | AGPL-3.0 | `AGPL-3.0.txt`, `Rust-libraries.txt` |
| `wintun.dll` | Wintun 0.14.1, Copyright WireGuard LLC, the unchanged signed file from wintun.net; used only by `uac-tunnel.exe` and only through the interface of `wintun.h` | Prebuilt Binaries License, not open source | `Wintun.txt` |
| `uac-psiphon.exe` | Psiphon tunnel-core v2.0.44, commit `97c7eb11de4e7f5ebb3cfe7ee4c823764ca6aa21`, **modified** | GPL-3.0 | `Psiphon-GPL-3.0.txt` |
| `uac-xray.exe` | Xray-core v26.7.28, commit `5ca6f4b7d4dc20a881d4330e498892697627ec0c`, own build with two added files | MPL-2.0 | `Xray-MPL-2.0.txt` |
| `uac-tor.exe` | Tor 0.4.9.11, unchanged, from the Tor expert bundle 15.0.21, with libevent, OpenSSL and zlib | BSD-3-Clause and others | `Tor-*.txt` |
| `uac-pt.exe` | own small program (`third_party/webtunnel-client`) with WebTunnel v0.0.7, lyrebird (obfs4) `0b5d00a0abb2` and Snowflake v2.15.5 of the Tor Project | see the file | `Go-libraries.txt` |
| `uac-byedpi.exe` | ByeDPI v0.17.3, commit `7efde1b1296eaaa187b70e951894dde17527489c`, **modified** | MIT | `ByeDPI.txt` |
| inside `uac-byedpi.exe` | C runtime of mingw-w64, from Zig 0.15.2 | see the file | `MinGW-w64.txt` |
| `uac-openvpn.exe` | **modified** OpenVPN 2.7.10 with OpenSSL 3.5.10 | GPL-2.0 with exceptions; Apache-2.0 | `OpenVPN-COPYING.txt`, `OpenVPN-GPL-2.0.txt`, `Apache-2.0.txt` |

The Go libraries inside `uac-xray.exe`, `uac-pt.exe` and `uac-psiphon.exe` are listed with their versions and licences in
`Go-libraries.txt`.

### Source code of the changed programs

Psiphon, Xray, ByeDPI and the Tor plugin `uac-pt.exe` were changed on 2026-12-22 for the same reason: while the app tunnels the whole
computer, their own connections have to leave by the real network adapter. Without the tunnel they work as the originals.
Our files and the build scripts are in `licenses/changed-engines`; the common part is `underlay/underlay.go`.

- **Psiphon:** https://github.com/Psiphon-Labs/psiphon-tunnel-core at the commit above, together with
  `psiphon` (the program around the library, and the build script, which also makes one change in `psiphon/TCPConn.go`) and `underlay`.
- **OpenVPN:** this is not the original program. It was changed so that it sends its packets to the app and leaves the
  network settings of the PC alone. The source is
  https://github.com/OpenVPN/openvpn/releases/download/v2.7.10/openvpn-2.7.10.tar.gz and
  https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz, with the changes and the
  build script in `licenses/changed-engines/openvpn`. OpenVPN is a trademark of OpenVPN Inc., who have nothing to do with this app.
- **Xray (MPL-2.0):** https://github.com/XTLS/Xray-core at the commit above, not changed itself; added are
  `xray/underlay_xray.go` and `underlay/underlay.go`.
- **ByeDPI (MIT):** https://github.com/hufrea/byedpi at the commit above, with `byedpi/underlay.c` and the call that `byedpi/build.ps1`
  adds to `proxy.c`.

## The program itself

| Part | Version | Licence | Text |
|---|---|---|---|
| Java runtime, Eclipse Temurin (OpenJDK), reduced with jlink | 17.0.19+10 | GPL-2.0 with Classpath Exception | `runtime/legal` |
| Kotlin and kotlinx libraries | 2.0.21, coroutines 1.9.0 | Apache-2.0 | `Apache-2.0.txt` |
| Compose Multiplatform and AndroidX (JetBrains, Google) | 1.7.3 | Apache-2.0 | `Apache-2.0.txt` |
| Skiko (JetBrains) | 0.8.18 | Apache-2.0 | `Apache-2.0.txt` |
| Skia, inside `skiko-windows-x64.dll`, with ICU (`icudtl.dat`), HarfBuzz and other libraries | as in Skiko 0.8.18 | BSD-3-Clause and others | `Skia.txt`; ICU, HarfBuzz, FreeType, libpng and zlib: `runtime/legal` |
| Java Native Access (JNA) | 5.15.0 | Apache-2.0 (chosen) or LGPL-2.1 | `JNA.txt`, `Apache-2.0.txt` |
| Bouncy Castle | 1.78.1 | MIT-style | `BouncyCastle.txt` |
| ZXing core | 3.5.3 | Apache-2.0 | `Apache-2.0.txt` |
| Vazirmatn UI FD | | SIL OFL 1.1 | `Vazirmatn-OFL.txt` |
| Roboto | | SIL OFL 1.1 | `Roboto-OFL.txt` |
| flag-icons / FlagCDN | | MIT | `flag-icons.txt` |

Source of the Java runtime: https://github.com/adoptium/jdk17u, tag `jdk-17.0.19+10`.

The presets of UAC Direct are adapted from https://github.com/patterniha/Serverless-for-Iran and
https://github.com/patterniha/MITM-DomainFronting, both GPL-3.0 (same text as `Psiphon-GPL-3.0.txt`). Their authorship is
retained; AGPL-3.0 section 13 permits the combination.

## Not in the Windows version

The Android notices also name hev-socks5-tunnel, Zeptun and OpenVPN for Android. The Windows version contains none of them.