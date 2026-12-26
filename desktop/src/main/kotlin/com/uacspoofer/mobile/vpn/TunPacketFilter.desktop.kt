package com.uacspoofer.mobile.vpn

import android.os.ParcelFileDescriptor
import com.uacspoofer.mobile.settings.NetworkGuardSettings

internal object TunPacketFilter {
    @Volatile
    var isSinkholeEnabled: Boolean = true
        private set

    @Volatile
    var isWebRtcBlockerEnabled: Boolean = true
        private set

    @Volatile
    var isQuicBlockerEnabled: Boolean = false
        private set

    @Volatile
    var isIpv6BlockerEnabled: Boolean = true
        private set

    @Volatile
    var isEngineQuicRejected: Boolean = false
        private set

    private val lock = Any()
    private var realTun: ParcelFileDescriptor? = null

    fun applyFlags(settings: NetworkGuardSettings) {
        isSinkholeEnabled = settings.dnsSinkhole
        isWebRtcBlockerEnabled = settings.webRtcBlock
        isQuicBlockerEnabled = settings.quicBlock
        isIpv6BlockerEnabled = settings.ipv6Block
    }

    fun setEngineQuicRejection(enabled: Boolean) {
        isEngineQuicRejected = enabled
    }

    fun attach(
        tun: ParcelFileDescriptor,
        @Suppress("UNUSED_PARAMETER") mtu: Int,
        rejectQuic: Boolean = false,
    ): ParcelFileDescriptor = synchronized(lock) {
        closeReal()
        setEngineQuicRejection(rejectQuic)
        realTun = tun
        ParcelFileDescriptor.owning(null)
    }

    fun stop() = synchronized(lock) { closeReal() }

    private fun closeReal() {
        realTun?.close()
        realTun = null
    }
}
