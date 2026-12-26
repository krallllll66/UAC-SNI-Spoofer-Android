# uac-tunnel.exe: protocol, version 1

This file is the truth for the controller (Kotlin) and the engine binding. Changes are listed here:

- 2026-12-22: first version. Compared with the spec: `start` has the extra optional fields `ip6`, `udp`, `quic`, `fake4`;
  `routes`, `ip4`, `dns4`, `mtu` may be left out; `up` tells the values really used; `flow` may carry `socks`, `udp`, `quic`, `ip6`;
  `failed` has the extra steps `command` and `state`; `stats` has `open`.
- 2026-12-22, night: `ping` is answered (below). No command and no answer has changed; the log line "the last minute" has two more numbers.
- 2026-12-23: a ping to an address without port 443 and 80 is answered too, from port 53 or with the time of the tunnel itself. **This replaces the
  rule "a dead address must time out"**, as the user wishes: a ping shows that the tunnel works and how long it takes. No command and no answer has changed.
- 2026-12-24: **split tunnelling**. `start` and `flow` take `split`, `ready` says `"split":true`, `up` has `"split"`; see "Programs past the tunnel".
  Without `split`, or with mode `all`, nothing has changed. A helper that does not say `"split":true` ignores the field.
- 2026-12-24, after the review: `hold` may carry `split`. With `only`, a connection whose program cannot be found is **dropped** and no longer sent
  directly. A `split` that is already in force is as if it were not there: a `flow` with it ends the connections of the tunnel like every `flow`.
  Direct programs: public DNS servers help when those of the real adapter do not, 5 s for each address of a name, 10 minutes for half-closed connections.
- 2026-12-22, later: `udp` has only `off` and `udp`. The value `tcp` (command 5) is taken as `off`, no engine has it.

## Programs

| Call | Rights | What |
|---|---|---|
| `uac-tunnel.exe run <app pid> <pipe name>` | administrator (verb `runas`) | the tunnel, controlled through the pipe |
| `uac-tunnel.exe check <adapter index> [seconds]` | normal user | loads a small page through the tunnel, for the self-check |
| `uac-tunnel.exe plan` | normal user | prints what `start` would do on this PC, changes nothing |
| `uac-tunnel.exe selftest [folder] [quiet]` | normal user, Windows asks once | the test of `Tunnel-Test.cmd`: builds the tunnel with a stand-in engine, checks every rule, removes it, writes `tunnel-test.txt` |
| `uac-tunnel.exe remove-driver` | administrator | removes the resting Wintun driver from Windows, if nobody uses it |

`wintun.dll` must lie beside `uac-tunnel.exe`. Nothing else is needed.

### Exit codes of `run`

`0` ended by `quit`, by the end of the app or by a closed pipe. `2` wrong command line. `3` the app's process cannot be opened.
`4` the pipe cannot be opened or does not belong to the app. `5` not administrator. `6` no sign of life from the app.
`7` the packet relay hung. The adapter, routes, DNS and filters are gone after every one of them.

### `check`

Prints one JSON line and ends within `seconds` (default 6, 1..30).
Exit code `0` = a page was loaded and the traffic goes to the adapter `<adapter index>`.

`{"ok":true,"ms":412,"host":"cp.cloudflare.com"}`
`{"ok":false,"step":"name|route|connect|page|time","text":"..."}` (exit code 1)

It asks Windows for the name like every other program, so it checks DNS, routes and the relay together. Do not put
`uac-tunnel.exe` in `own`; if it is there, it is ignored.

## The pipe

- The app creates `\\.\pipe\<pipe name>` before it starts the helper: duplex, byte mode, one instance, first-instance flag,
  remote clients rejected. The name is 8 to 100 characters out of `A-Z a-z 0-9 . _ -`; make it random.
- **The app must be able to read and write at the same time.** On a handle without `FILE_FLAG_OVERLAPPED` Windows lets a write
  wait until the running read is finished, and both sides stand still.
- The helper checks that the server of the pipe is `<app pid>`; the app checks that the client is the process it started.
- UTF-8, one JSON object per line, `\n` at the end, at most 1 MB per line. Unknown fields are ignored.
- The helper ends when the pipe breaks, when the app's process ends, or 30 s after the last line of the app (time in which
  the PC sleeps does not count). Any line counts as a sign of life.
## App to helper

`{"do":"start", ...}` builds the tunnel. Answer: `up` or `failed`, normally within 5 s, at most 30 s (the first use on a PC installs the driver).

| Field | Default | Meaning |
|---|---|---|
| `socks` | required | port of the SOCKS5 door on 127.0.0.1, 1..65535. Another address is not possible |
| `own` | `[]` | full paths of our own programs (engines and the app's own `.exe`). They may use port 53 on the real adapter, and are refused in the tunnel |
| `mtu` | 1280 | 1280..9000. Connections end inside the helper, so this has no influence on the packets on the real network |
| `ip4` | `198.18.0.1/30` | address of the adapter. When another adapter already uses that network the helper takes another one |
| `dns4` | the second address of `ip4` | DNS server that Windows gets for this adapter; answers with fake addresses |
| `fake4` | `100.64.0.0/10` | network of the fake addresses. When another adapter uses it, the helper takes `198.19.0.0/16` |
| `routes` | the list of `TunLanBypass` without multicast, and `2000::/3`, `64:ff9b::/32` for IPv6 | networks that go into the tunnel. Private networks, loopback and multicast are always left out |
| `ip6` | `"refuse"` | `"refuse"`: IPv6 is captured and refused at once. `"carry"`: goes to SOCKS5 as an IPv6 address |
| `udp` | `"off"` | `"off"`: refused at once, programs go to TCP. `"udp"`: SOCKS5 UDP ASSOCIATE (command 3). |
| `quic` | `"refuse"` | UDP to port 443 is refused although `udp` is on. `"carry"` lets it through |
| `split` | mode `all` | which programs go past the tunnel: `{"mode":"all"\|"except"\|"only","apps":["C:\\full\\path\\a.exe", ...]}`, see "Programs past the tunnel" |

`start` while the tunnel is up: when only `socks`, `own`, `udp`, `quic`, `ip6` or `split` differ they are changed in place, connections
through the tunnel end and the adapter stays. When only `split` differs, only the connections whose way changes end.
When something else differs the tunnel is rebuilt. All are answered with `up`.

`{"do":"hold"}` keeps the adapter and lets nothing through: open connections end, new ones wait. Answer `held`.
Programs that go past the tunnel are not held. May carry `split`: when `held` comes, both are in force, and direct connections whose way has changed
have ended. During a hold it changes the split and the hold goes on. Without `split` the split stays as it is.
Before `start` the answer is `failed` with step `state`.

`{"do":"flow"}` lets traffic through again; may carry `socks`, `udp`, `quic`, `ip6`, `split`. Answer `up`.
Connections that were tried during the hold are answered at once, the newest 256 of the last 20 s; the others go on
when Windows repeats its first packet.

An answer the app does not take within 5 s is dropped, and so are the following lines until the app's next command;
from then on the helper writes again but waits for nothing until one line got through. After such a gap one empty line
or one unreadable line may come: skip it.

`{"do":"stats"}` answer `stats`. `{"do":"alive"}` no answer; send it every 5 s.

`{"do":"stop"}` removes adapter, routes, DNS and filters. Answer `down`. The helper stays ready for the next `start`,
so Windows does not ask again. `{"do":"quit"}` the same and the helper ends (`down`, then the pipe closes).

## Programs past the tunnel

`start`, `flow` and `hold` take the optional field `"split": {"mode": "all" | "except" | "only", "apps": ["C:\\full\\path\\a.exe", ...]}`.

1. Absent in `start`, or mode `all`: everything goes to SOCKS. Absent in `flow` and `hold`: the split stays as it is.
   `except`: the programs in `apps` go directly to the real network, all others through the tunnel.
   `only`: only the programs in `apps` go through the tunnel, every other program goes directly.
   When the program of a connection is not clear (the same for TCP and UDP):

   | | `except` | `only` |
   |---|---|---|
   | nobody has the port (any more) | tunnel | **dropped, without an answer**: it may have been a program of the list |
   | the program is there, but Windows does not tell its path | tunnel | directly |
   | Windows does not show its list of connections, three times in a row | tunnel | tunnel |

   The second and the third case write a line to the log, at most every 10 s, the second one with a count; no names.
   `apps`: full paths, compared like `own` (without regard to upper and lower case); at most 512 entries, more is a bad value (`failed`, step
   `command`, nothing changed). An unknown or missing `mode` is a bad value too. `apps` may be left out, that is an empty list.
   Only files on a drive letter can be found, as with `own`.
2. `own` always wins: our own programs are refused in the tunnel and never relayed directly, whatever `apps` says. The helper's own process is never
   relayed. Another process with the helper's path (`uac-tunnel.exe check`) always goes through the tunnel, in every mode.
3. A direct program **never** falls back into the tunnel while the split says "direct": when the real adapter cannot be found, the socket cannot be
   bound to it, or the name cannot be resolved, the connection is refused or ends like on a PC without internet. A datagram that cannot be sent to one
   destination is lost, the port and its other destinations go on.
4. Names: fake addresses stay for everybody. For a direct connection to a fake address the helper asks for the A records of the name itself, by UDP
   port 53 at the DNS servers (IPv4, not on this PC) of the real adapter, bound to it: one server at once, all of them again after each second without an
   answer, 5 s in all. The server that has answered is asked first for the next 5 minutes.
   **Public servers**: `8.8.8.8` and `1.1.1.1`, also through the real adapter, are asked at once when the adapter has no usable server or none of its
   servers can tell the name, and from the third round (2 s) on when they are silent. One log line says so, without names. A public server is asked first
   only while no server of the adapter has given a valid answer for 5 minutes. "There is no such name" is a valid answer.
   An address out of `fake4` or out of the network of the tunnel adapter is never valid: a server that has only those cannot tell the name.
   An answer that is cut off and has no address is asked again with EDNS (1232 bytes). **DNS over TCP is missing.**
   Answers are kept for their TTL, but at least 5 s and at most 300 s. When the real adapter or its DNS servers change they are forgotten, and open
   questions are asked anew on the new network. While a split is on, the filters let the helper itself use port 53 beside the tunnel. No name and no
   address goes into a `log` line.5. Direct TCP and UDP use sockets bound (`IP_UNICAST_IF`) to the real adapter of that moment (looked for again after 1 s). When the real network
   changes, new connections use the new adapter. The program's connection is answered only when the direct one is open; a refused one is refused.
   A UDP port is looked at again every 0.1 s while datagrams come. When its program has changed or gone, the way is decided as for a new one, and a flow
   that would go another way ends.
6. UDP of a direct program is always relayed directly, also to port 443, whatever `udp` and `quic` say (those describe the engine). IPv6 of a direct
   program is refused at once in this version, whatever `ip6` says, so the program takes IPv4.
7. `hold`: connections of direct programs go on and new ones are relayed; programs of the tunnel are held. `flow`, and a `start` that changes
   `socks`, `udp`, `quic`, `ip6` or `own` in place, do not end direct connections. What waits for the end of a hold is decided by the `split` and `own`
   that are in force then.
8. A `start` or `flow` in which **only `split` is really different**, while nothing is held, is applied in place, answered with `up`, and **ends only the connections whose way changes**
   (tunnel to direct or direct to tunnel). The adapter, the routes and all other connections stay.
   A `split` that is already in force (the same mode and the same programs, in any order and spelling; for `all` the list does not count) is as if it were
   absent: such a `flow`, and a `start` in which nothing at all differs, end the connections of the tunnel as before. When `split` and something else
   change together, the tunnel is held first, so nothing begins with the old port. A connection in the tunnel whose program is not known stays there.
9. `ready` says `"split":true`; `up` has `"split":"all|except|only"`, the mode in force. `stats` is unchanged and counted since the last `up`, also
   when only the split has changed; direct connections count in `open`. Pings have no program and are always measured through the tunnel.
10. Failures of the direct way never count as trouble of the SOCKS door, and a direct connection that works does not excuse the door. A direct
    connection has 20 s to open, 5 s for each address of the name as long as there are others. It ends after 1 hour without data, or 10 minutes when one side
    has finished; the helper asks a silent server for a sign of life (keep-alive, 2 minutes). The limits of the helper hold for direct ones too: 4096 connections, 1024 of one program, a quarter of that for UDP ports.

Known limits:

- Only the adapter with the best default route counts as the real network. A company VPN that adds only its own networks is not used for direct programs.
- Port 853 (DNS over TLS) stays closed for direct programs.
- A UDP flow always uses the first address of a name.
- A program that takes over a UDP port may use the way of the old one for about 0.15 s.

## Helper to app

| Line | When |
|---|---|
| `{"is":"ready","version":1,"split":true}` | first line, once |
| `{"is":"up","index":42,"luid":"1689399632855040","name":"UAC Tunnel","ip4":"198.18.0.1/30","dns4":"198.18.0.2","fake4":"100.64.0.0/10","ip6":true,"split":"all"}` | traffic is captured and flows. `luid` is a decimal string, `ip6` tells whether IPv6 is captured (false: it is switched off in Windows), `split` is the mode in force |
| `{"is":"held"}` | after `hold` |
| `{"is":"stats","n":[txPackets,txBytes,rxPackets,rxBytes],"open":12}` | tx = from the programs. Counted since the last `up`. `open` = connections |
| `{"is":"down"}` | after `stop` and `quit` |
| `{"is":"failed","step":"...","code":123,"text":"..."}` | the tunnel is **completely removed**, the PC has its normal internet. `start` may be tried again |
| `{"is":"log","text":"..."}` | for the log of the app: every step of building and removing with `ok` or `Windows error <number>`. No sites and no addresses of the user |

`step`: `command` (bad value), `state`, `wintun` (DLL missing, changed or refused; driver), `adapter`, `address`, `route`,
`dns`, `filter`, `relay`. `code` is the Windows error, 0 when there is none. `text` is English, for the log, not for the user.

`failed` also comes without a question, at any time after `up`: the adapter was disabled or removed, the routes cannot be put back,
or the SOCKS door did not take a connection for 15 s. Exception to "removed": `failed` with `state` or `command` changes nothing.

A failure while the kill switch holds: the helper cannot keep an adapter that is gone, so it reports `failed` here too.
The controller decides what the user sees.
## Ping

SOCKS carries no ICMP. For an echo request the helper measures the round trip to that address (for 100.64.x.x: to the name) through the SOCKS
port and sends the echo reply at the moment the server's answer arrives. When the address itself cannot be measured, the round trip of the tunnel
is measured instead. Every reply belongs to an answer that arrived **after** the ping, so there is never an old number.

- Port 443 first: connection and TLS hello in advance, then one wrong record; its alert is the answer. A connection serves for one ping. When 443
  is closed, or silent for 2 s: port 80 with `HEAD /` on a kept connection, then in the same way port 53 with a DNS question (servers of the root) by
  TCP on a kept connection. The time SOCKS takes to connect never counts. The port that works is remembered while the pings go on.
- **The tunnel itself** answers while the ports are being tried, for an address with none of them (they are tried again after 60 s), and when no
  connection to the server is ready: `HEAD /generate_204` to www.google.com, port 80, on a kept connection; when that does not answer www.google.com:443,
  cp.cloudflare.com:80 and 1.1.1.1:443. All addresses share it: a ping that comes while a question is on its way waits for the same answer and then as
  much longer as it came later. When the tunnel carries nothing, there is no answer and no reply.
- An engine may answer port 53 itself (Xray does). An answer more than 4 times faster than the tunnel is not believed.
- **The very first ping gets no reply**, because every connection is only being opened. A ping to a further address is answered at once while the tunnel is measured.
- No reply: a tunnel that carries nothing, private addresses that do not answer on 443 or 80, while held, IPv6 with `ip6` = `refuse`, more than 8192 bytes, more than 10 pings
  a second to one server, more than 32 servers at the same time.
- At most 6 connections to one server and 96 in all, 6 of these for the tunnel itself; closed 15 s after the last ping, and at `hold`, `flow`, `stop`. They are not in `open`.

## What the others must know

0. **Connections from before.** What was open when the tunnel came up probably stays on the real adapter until it ends. When a site stays blocked, restarting
   the browser helps. Our adapter also has `0.0.0.0/0` and `::/0` with metric 9000, so Windows does not call it "no internet": never take the adapter
   `UAC Tunnel` for the real one.
1. **Names.** While the tunnel is up Windows' own resolver answers with fake addresses (100.64.0.0/10), also for our own
   programs: `getaddrinfo`, `InetAddress.getByName` and so on ask a Windows service, not the network. A fake address leads
   nowhere on the real adapter. Everything that connects through the underlay has to ask a DNS server itself (port 53 is open for
   the programs in `own`) with a socket bound to the underlay, or use DNS over HTTPS bound the same way.
   Ask again after about a second without an answer: where another product's network driver decides about each new UDP way, the first
   datagram may get lost although `sendto` reports success.
2. **Binding.** `IP_UNICAST_IF` / `IPV6_UNICAST_IF` with the index of the real adapter, or bind to its address. Without it the
   connection arrives in the tunnel, is refused at once and written to the log as `loop: <program> ...`.
3. `own` compares the full path without regard to upper and lower case. For a JVM started from an IDE or Gradle it is `java.exe`.
4. The SOCKS door has to accept host names (address type 3). `udp` `"udp"` needs command 3 (UDP ASSOCIATE) there; the answer has to name a port on 127.0.0.1.
5. The helper is started with `runas` from the program folder. An elevated program does not see mapped network drives: from there
   the start fails and the controller uses the Windows proxy.