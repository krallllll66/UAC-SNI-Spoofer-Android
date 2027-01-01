// Runs the OpenVPN 2.x client binary built from "OpenVPN for Android" (ics-openvpn, GPLv2) and talks to it over
// its management socket: protects its sockets, hands it the TUN, and reports when the tunnel is up.
package com.uacspoofer.mobile.engine.method

import android.content.Context
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.ParcelFileDescriptor
import android.system.Os
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.FileDescriptor
import java.util.LinkedList

object OpenVpnRunner {
    @Volatile private var proc: Process? = null
    @Volatile private var sock: LocalSocket? = null
    @Volatile private var server: LocalServerSocket? = null
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile var connectMs: Long = -1L
        private set

    fun isRunning(): Boolean = proc?.isAlive == true && tun != null

    fun stop() {
        runCatching { sock?.outputStream?.write("signal SIGTERM\n".toByteArray()) }
        runCatching { sock?.close() }
        runCatching { server?.close() }
        runCatching { proc?.destroy() }
        runCatching { tun?.close() }
        sock = null; server = null; proc = null; tun = null
    }

    private fun cleanConfig(raw: String, mgmtPath: String, socksPort: Int): String {
        val drop = listOf("management", "script-security", "up ", "down ", "route-up", "up-restart", "ipchange", "tls-verify", "learn-address", "auth-user-pass-verify", "log ", "log-append", "daemon", "writepid", "user ", "group ", "chroot")
        val sb = StringBuilder()
        for (line in raw.lineSequence()) {
            val t = line.trim()
            if (drop.any { t.startsWith(it) }) continue
            if (socksPort > 0 && (t.startsWith("socks-proxy") || t.startsWith("http-proxy"))) continue
            sb.append(line).append('\n')
        }
        sb.append("\nmanagement $mgmtPath unix\nmanagement-client\nmanagement-hold\nmanagement-query-passwords\nmachine-readable-output\n")
        sb.append("ifconfig-nowarn\nconnect-retry-max 1\nconnect-timeout 12\nresolv-retry 0\nverb 3\nallow-compression yes\ntls-cert-profile insecure\n")
        sb.append("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC:BF-CBC\ndata-ciphers-fallback AES-128-CBC\n")
        if (socksPort > 0) sb.append("socks-proxy 127.0.0.1 $socksPort\n")
        return sb.toString()
    }

    private fun prefixOf(mask: String): Int = runCatching {
        mask.split('.').sumOf { Integer.bitCount(it.toInt()) }
    }.getOrDefault(24)

    /**
     * Starts OpenVPN for [ovpn]. [socks] > 0: reach the server through that local SOCKS proxy (TCP profiles only).
     * Returns true once the tunnel reports CONNECTED.
     */
    suspend fun connect(
        context: Context,
        ovpn: String,
        socks: Int,
        protect: (Int) -> Boolean,
        openTun: (ip: String, prefix: Int, mtu: Int, dns: List<String>) -> ParcelFileDescriptor?,
        log: (String) -> Unit,
        timeoutMs: Long,
    ): Boolean = withContext(Dispatchers.IO) {
        stop()
        connectMs = -1L
        val mgmtPath = File(context.cacheDir, "ovpn_mgmt").absolutePath
        File(mgmtPath).delete()
        val local = LocalSocket()
        local.bind(LocalSocketAddress(mgmtPath, LocalSocketAddress.Namespace.FILESYSTEM))
        val srv = LocalServerSocket(local.fileDescriptor)
        server = srv
        val exe = File(context.applicationInfo.nativeLibraryDir, "libovpnexec.so")
        if (!exe.exists()) { log("هسته OpenVPN در برنامه نیست"); return@withContext false }
        val pb = ProcessBuilder(exe.path, "--config", "stdin").redirectErrorStream(true)
        pb.environment()["LD_LIBRARY_PATH"] = context.applicationInfo.nativeLibraryDir
        pb.environment()["TMPDIR"] = context.cacheDir.absolutePath
        val p = pb.start()
        proc = p
        val result = CompletableDeferred<Boolean>()
        val t0 = System.nanoTime()
        Thread {
            runCatching { p.outputStream.use { it.write(cleanConfig(ovpn, mgmtPath, socks).toByteArray()) } }
            runCatching {
                p.inputStream.bufferedReader().forEachLine { l ->
                    if (l.contains("AUTH_FAILED") || l.contains("Exiting due to fatal error") || l.contains("TLS Error")) log("OpenVPN: ${l.takeLast(120)}")
                }
            }
            result.complete(false)
        }.start()
        Thread {
            try {
                val s = srv.accept()
                sock = s
                val input = s.inputStream
                val fds = LinkedList<FileDescriptor>()
                var ip = ""; var mask = ""; var mtu = 1500; var topo = "subnet"
                val dns = ArrayList<String>()
                val buf = ByteArray(2048)
                var pending = ""
                fun send(c: String) { runCatching { s.outputStream.write(c.toByteArray()); s.outputStream.flush() } }
                fun protectFd(fd: FileDescriptor?) {
                    if (fd == null) return
                    runCatching {
                        ParcelFileDescriptor.dup(fd).use { protect(it.fd) }
                        Os.close(fd)
                    }
                }
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    runCatching { s.ancillaryFileDescriptors }.getOrNull()?.let { fds.addAll(it) }
                    pending += String(buf, 0, n)
                    while (pending.contains("\n")) {
                        val idx = pending.indexOf('\n')
                        val line = pending.substring(0, idx).trimEnd('\r')
                        pending = pending.substring(idx + 1)
                        if (line.startsWith("PROTECTFD: ")) { protectFd(fds.pollFirst()); continue }
                        if (!line.startsWith(">") || !line.contains(":")) continue
                        val cmd = line.substring(1, line.indexOf(':'))
                        val arg = line.substring(line.indexOf(':') + 1)
                        when (cmd) {
                            "HOLD" -> send("hold release\nbytecount 2\nstate on\n")
                            "PASSWORD" -> if (arg.contains("'Auth'")) {
                                if (arg.contains("Verification Failed")) { log("OpenVPN: ورود رد شد"); result.complete(false) }
                                else send("username \"Auth\" vpn\npassword \"Auth\" vpn\n")
                            }
                            "STATE" -> {
                                val st = arg.split(",").getOrNull(1) ?: ""
                                if (st == "CONNECTED") {
                                    connectMs = (System.nanoTime() - t0) / 1_000_000L
                                    result.complete(true)
                                } else if (st == "EXITING") result.complete(false)
                            }
                            "NEED-OK" -> {
                                val p1 = arg.indexOf('\''); val p2 = arg.indexOf('\'', p1 + 1)
                                if (p1 < 0 || p2 < 0) continue
                                val needed = arg.substring(p1 + 1, p2)
                                val extra = arg.substringAfter(":", "")
                                when (needed) {
                                    "PROTECTFD" -> protectFd(fds.pollFirst())
                                    "DNSSERVER" -> dns += extra.trim()
                                    "IFCONFIG" -> {
                                        val q = extra.trim().split(" ")
                                        if (q.size >= 4) { ip = q[0]; mask = q[1]; mtu = q[2].toIntOrNull() ?: 1500; topo = q[3] }
                                    }
                                    "OPENTUN" -> {
                                        val prefix = when (topo) { "net30" -> 30; "p2p" -> 32; else -> prefixOf(mask) }
                                        val fd = openTun(ip, prefix, mtu, dns.ifEmpty { listOf("1.1.1.1") })
                                        if (fd == null) { send("needok 'OPENTUN' cancel\n"); continue }
                                        tun = fd
                                        runCatching { s.setFileDescriptorsForSend(arrayOf(fd.fileDescriptor)) }
                                        send("needok 'OPENTUN' ok\n")
                                        runCatching { s.setFileDescriptorsForSend(null) }
                                        continue
                                    }
                                }
                                send("needok '$needed' ok\n")
                            }
                        }
                    }
                }
            } catch (_: Throwable) {
            }
            result.complete(false)
        }.start()
        val ok = withTimeoutOrNull(timeoutMs) { result.await() } ?: false
        if (!ok) stop()
        ok
    }
}
