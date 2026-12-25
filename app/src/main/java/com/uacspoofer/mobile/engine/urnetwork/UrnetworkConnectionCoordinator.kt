// URnetwork engine for SCD-COR. The core program (core/urnetwork) and the event format are ported
// from MLM VPN (GPL-3.0, github.com/mlmvpn/mlmvpn_android); the SDK is URnetwork's (MPL-2.0).
package com.uacspoofer.mobile.engine.urnetwork

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.settings.AdvancedSettingsData
import com.uacspoofer.mobile.settings.CONNECTION_MODE_PROXY
import com.uacspoofer.mobile.settings.TunBackend
import com.uacspoofer.mobile.vpn.SocksTunRelay
import com.uacspoofer.mobile.vpn.TunStats
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

class UrnetworkConnectionCoordinator(private val service: VpnService) {
    private val appContext = service.applicationContext
    private val relay = SocksTunRelay()
    @Volatile private var tunDescriptor: ParcelFileDescriptor? = null

    fun publicSocksPort(): Int = UrnetworkCore.SOCKS_PORT

    suspend fun connect(
        settings: AdvancedSettingsData,
        backend: TunBackend,
        establishTun: (AdvancedSettingsData) -> ParcelFileDescriptor?,
    ) {
        check(UrnetworkCore.available(appContext)) { "URnetwork's core is not in this build (arm64 only)" }
        UrnetworkStatusStore.begin()
        if (!UrnetworkCore.hasAccount(appContext)) {
            AppLogRepository.info(LogSource.URNETWORK, "URnetwork: making the account")
            UrnetworkStatusStore.line("Making the account")
            val failure = withContext(Dispatchers.IO) { UrnetworkCore.createAccount(appContext) }
            if (failure != null) error("URnetwork account: $failure")
        }
        UrnetworkStatusStore.account(UrnetworkCore.accountName(appContext))
        AppLogRepository.info(LogSource.URNETWORK, "URnetwork: starting the core")
        withContext(Dispatchers.IO) { UrnetworkCore.start(appContext) }
        // Wait for the local SOCKS server, then for at least one provider.
        var waited = 0
        while (waited < 60_000) {
            if (!UrnetworkCore.isRunning()) {
                val reason = UrnetworkStatusStore.status.value.error ?: "the core stopped"
                UrnetworkCore.stop()
                error("URnetwork: $reason")
            }
            val s = UrnetworkStatusStore.status.value
            if (s.listening && s.added > 0) break
            delay(300)
            waited += 300
        }
        val ready = UrnetworkStatusStore.status.value
        if (!ready.listening) {
            UrnetworkCore.stop()
            error("URnetwork: the core did not start listening")
        }
        if (ready.added == 0) {
            AppLogRepository.warning(LogSource.URNETWORK, "URnetwork: no provider joined yet, continuing")
        }
        if (settings.connectionMode == CONNECTION_MODE_PROXY) {
            AppLogRepository.info(LogSource.URNETWORK, "URnetwork ready · Proxy SOCKS 127.0.0.1:${UrnetworkCore.SOCKS_PORT}")
            return
        }
        val mtu = settings.tunMtu.coerceIn(1280, 1500)
        val tun = checkNotNull(establishTun(settings)) { "Android could not establish the VPN interface" }
        tunDescriptor = tun
        try {
            relay.start(
                service, backend, tun,
                SocksTunRelay.Config(UrnetworkCore.SOCKS_PORT, mtu, udp = false, fakeDns = "198.18.0.2"),
            ) {
                "urnetwork/hev.yml" to yaml(mtu, UrnetworkCore.SOCKS_PORT, settings.tunAddress)
            }
        } catch (error: Throwable) {
            tunDescriptor = null
            runCatching { tun.close() }
            UrnetworkCore.stop()
            throw error
        }
        AppLogRepository.info(LogSource.URNETWORK, "URnetwork ready · Tunnel VPN through URnetwork")
    }

    private fun yaml(mtu: Int, socksPort: Int, tunIpv4: String): String = """
        tunnel:
          name: tun0
          mtu: ${mtu.coerceIn(1280, 1500)}
          ipv4: '$tunIpv4'
          icmp: 'off'
        socks5:
          port: $socksPort
          address: '127.0.0.1'
          udp: 'udp'
        mapdns:
          address: '198.18.0.2'
          port: 53
          network: '100.64.0.0'
          netmask: '255.192.0.0'
          cache-size: 10000
        misc:
          log-level: warn
          connect-timeout: 20000
          tcp-read-write-timeout: 300000
          udp-read-write-timeout: 60000
          max-session-count: 0
          tcp-buffer-size: 65536
    """.trimIndent() + "\n"

    fun isRunning(): Boolean = UrnetworkCore.isRunning()
    fun isRelayRunning(): Boolean = relay.isRunning()
    fun tunStats(): TunStats = relay.stats()

    fun stop() {
        tunDescriptor?.let { descriptor ->
            runCatching { relay.stop() }
            tunDescriptor = null
            runCatching { descriptor.close() }
        }
        UrnetworkCore.stop()
    }
}
