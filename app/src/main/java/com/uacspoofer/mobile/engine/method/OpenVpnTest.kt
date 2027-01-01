package com.uacspoofer.mobile.engine.method

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket

/** Reachability test for an OpenVPN server: TCP connect, or an OpenVPN hard-reset packet for UDP. Direct first, then (TCP only) through WARP. */
internal object OpenVpnTest {
    suspend fun test(context: Context, acc: WarpAccount, ep: Pair<String, Int>?, s: AmzServer): TestResult = withContext(Dispatchers.IO) {
        val hp = VpnGate.hostPort(s.conf) ?: return@withContext TestResult(-2, null, 0)
        val tcp = VpnGate.protoOf(s.conf).startsWith("tcp")
        val direct = if (tcp) tcpConnect(hp, null) else udpProbe(hp)
        if (direct != null) return@withContext TestResult(direct, s.cc, 1)
        if (!tcp || ep == null) return@withContext TestResult(-2, null, 0)
        val port = WarpPlus.startSocks(context, acc, ep) ?: return@withContext TestResult(-2, null, 0)
        try {
            val ms = tcpConnect(hp, Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port)))
            if (ms != null) TestResult(ms, s.cc, 2) else TestResult(-2, null, 0)
        } finally { WarpPlus.stopSocks() }
    }

    private fun tcpConnect(hp: Pair<String, Int>, proxy: Proxy?): Int? = runCatching {
        val t0 = System.nanoTime()
        (if (proxy != null) Socket(proxy) else Socket()).use { it.connect(InetSocketAddress(hp.first, hp.second), 5_000) }
        ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
    }.getOrNull()

    private fun udpProbe(hp: Pair<String, Int>): Int? = runCatching {
        val sid = ByteArray(8).also { java.security.SecureRandom().nextBytes(it) }
        // P_CONTROL_HARD_RESET_CLIENT_V2, key id 0, our session id, no acks, packet id 0
        val pkt = byteArrayOf(0x38) + sid + byteArrayOf(0, 0, 0, 0, 0)
        DatagramSocket().use { d ->
            d.soTimeout = 3_000
            val addr = InetAddress.getByName(hp.first)
            val t0 = System.nanoTime()
            d.send(DatagramPacket(pkt, pkt.size, addr, hp.second))
            val buf = ByteArray(512)
            d.receive(DatagramPacket(buf, buf.size))
            ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
        }
    }.getOrNull()
}
