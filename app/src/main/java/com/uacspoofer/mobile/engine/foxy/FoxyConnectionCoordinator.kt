// Foxy engine glue for SCD-COR. The Foxy transport (account login, connection pass, relay session)
// is ported from MSN-GUARD (AGPL-3.0); TUN handling reuses the app's SocksTunRelay like the Tor engine.
package com.uacspoofer.mobile.engine.foxy

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.settings.AdvancedSettingsData
import com.uacspoofer.mobile.settings.CONNECTION_MODE_PROXY
import com.uacspoofer.mobile.settings.TunBackend
import com.uacspoofer.mobile.vpn.SocksTunRelay
import com.uacspoofer.mobile.vpn.TunStats

internal object FoxyTunRelayConfig {
    const val MAP_DNS = "198.18.0.2"

    fun yaml(mtu: Int, socksPort: Int, tunIpv4: String): String {
        val safeMtu = mtu.coerceIn(1280, 1500)
        return """
            tunnel:
              name: tun0
              mtu: $safeMtu
              ipv4: '$tunIpv4'
              icmp: 'off'
            socks5:
              port: $socksPort
              address: '127.0.0.1'
              udp: 'udp'
            mapdns:
              address: '$MAP_DNS'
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
    }
}

/** Brings a WARP SOCKS5 proxy up/down for the optional Foxy+WARP combination. */
interface FoxyWarpCarrier {
    /** Returns the local SOCKS port of the running WARP leg, or null when it did not come up. */
    suspend fun start(settings: AdvancedSettingsData, backend: TunBackend): Int?
    suspend fun stop()
}

class FoxyConnectionCoordinator(
    private val service: VpnService,
    private val warp: FoxyWarpCarrier? = null,
) {
    @Volatile private var warpUp = false
    private val appContext = service.applicationContext
    private val relay = SocksTunRelay()
    @Volatile private var tunDescriptor: ParcelFileDescriptor? = null

    fun publicSocksPort(): Int = FoxyTunnel.SOCKS_PORT

    suspend fun connect(
        settings: AdvancedSettingsData,
        backend: TunBackend,
        establishTun: (AdvancedSettingsData) -> ParcelFileDescriptor?,
    ) {
        // Sockets Foxy opens itself (control plane, relay dial) must bypass the VPN.
        FoxyControlPlaneHttp.socketProtector = { socket -> runCatching { service.protect(socket) }.getOrDefault(false) }
        FoxyRemoteConfig.init(appContext)
        AppLogRepository.info(LogSource.FOXY, "Foxy: connecting")
        val mode = FoxySettings.warpMode(appContext)
        suspend fun raiseWarp(): Boolean {
            val carrier = warp ?: return false
            AppLogRepository.info(LogSource.FOXY, "Foxy: starting WARP carrier")
            FoxyStatusStore.begin()
            FoxyStatusStore.step(0, "Starting WARP")
            val port = runCatching { carrier.start(settings, backend) }
                .onFailure { AppLogRepository.warning(LogSource.FOXY, "Foxy: WARP carrier failed", it) }
                .getOrNull() ?: return false
            warpUp = true
            FoxyTunnel.upstreamProxy = UpstreamProxyConfig(UpstreamProxyConfig.Type.SOCKS5, "127.0.0.1", port)
            // Login / pass / server list must also reach Mozilla through WARP.
            FoxyControlPlaneHttp.controlProxy = java.net.Proxy(
                java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", port),
            )
            AppLogRepository.info(LogSource.FOXY, "Foxy: WARP carrier ready on 127.0.0.1:$port")
            return true
        }
        FoxyControlPlaneHttp.tlsSplitModeProvider = { FoxySettings.tlsSplitMode(appContext) }
        val manual = FoxySettings.manualProxy(appContext)
        FoxyTunnel.upstreamProxy = manual
        FoxyControlPlaneHttp.controlProxy = manual?.let {
            java.net.Proxy(
                if (it.type == UpstreamProxyConfig.Type.HTTP) java.net.Proxy.Type.HTTP else java.net.Proxy.Type.SOCKS,
                java.net.InetSocketAddress.createUnresolved(it.host, it.port),
            )
        }
        if (mode == "always" && !raiseWarp()) error("Foxy: WARP did not come up")
        try {
            FoxyTunnel.start(appContext)
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (error: Throwable) {
            if (mode != "auto" || warpUp) throw error
            AppLogRepository.warning(LogSource.FOXY, "Foxy blocked directly — retrying through WARP", error)
            runCatching { FoxyTunnel.stop() }
            if (!raiseWarp()) throw error
            FoxyTunnel.start(appContext)
        }
        if (settings.connectionMode == CONNECTION_MODE_PROXY) {
            FoxyStatusStore.done()
            AppLogRepository.info(LogSource.FOXY, "Foxy ready · Proxy SOCKS 127.0.0.1:${FoxyTunnel.SOCKS_PORT}")
            return
        }
        FoxyStatusStore.step(6, "Building VPN interface")
        val mtu = settings.tunMtu.coerceIn(1280, 1500)
        val tun = checkNotNull(establishTun(settings)) { "Android could not establish the VPN interface" }
        tunDescriptor = tun
        try {
            relay.start(
                service, backend, tun,
                SocksTunRelay.Config(FoxyTunnel.SOCKS_PORT, mtu, udp = false, fakeDns = FoxyTunRelayConfig.MAP_DNS),
            ) {
                "foxy/hev.yml" to FoxyTunRelayConfig.yaml(mtu, FoxyTunnel.SOCKS_PORT, settings.tunAddress)
            }
        } catch (error: Throwable) {
            FoxyStatusStore.fail(("VPN: " + (error.message ?: error.javaClass.simpleName)).take(110))
            tunDescriptor = null
            runCatching { tun.close() }
            runCatching { FoxyTunnel.stop() }
            throw error
        }
        FoxyStatusStore.done()
        AppLogRepository.info(LogSource.FOXY, "Foxy ready · Tunnel VPN through Foxy")
    }

    fun isRunning(): Boolean = FoxyTunnel.isRunning
    fun isRelayRunning(): Boolean = relay.isRunning()
    fun tunStats(): TunStats = relay.stats()

    fun stop() {
        tunDescriptor?.let { descriptor ->
            runCatching { relay.stop() }
            tunDescriptor = null
            runCatching { descriptor.close() }
        }
        runCatching { FoxyTunnel.stop() }
        FoxyTunnel.upstreamProxy = null
        FoxyControlPlaneHttp.controlProxy = null
        // The service's stop-all also stops the PoW coordinator that carries WARP.
        warpUp = false
    }
}
