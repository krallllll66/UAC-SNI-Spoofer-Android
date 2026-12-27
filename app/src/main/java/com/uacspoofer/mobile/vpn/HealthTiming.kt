package com.uacspoofer.mobile.vpn

internal fun autoReconnectOrder(saved: List<String>, failedUri: String?, keptUri: String?): List<String> =
    listOfNotNull(keptUri) + saved.filter { it != failedUri && it != keptUri }

internal fun autoFailedUri(activeUri: String?, recovering: Boolean, blameServer: Boolean): String? =
    activeUri.takeIf { recovering && blameServer }

internal class XrayTrafficWatch(private var user: TunStats, private var shared: TunStats) {
    var uplink = false
        private set
    var downlink = false
        private set

    fun tick(userNow: TunStats, sharedNow: TunStats) {
        uplink = userNow.hasUplinkGrowthSince(user) || sharedNow.hasUplinkGrowthSince(shared)
        downlink = userNow.hasDownlinkGrowthSince(user) || sharedNow.hasDownlinkGrowthSince(shared)
        user = userNow
        shared = sharedNow
    }

    fun probed(sharedNow: TunStats) {
        shared = sharedNow
    }
}

internal fun xrayNextCheckMs(screenOn: Boolean, uplink: Boolean, normalMs: Long, idleMs: Long): Long =
    if (!screenOn && !uplink) idleMs else normalMs

internal fun xrayIdleWaitOver(waitedMs: Long, screenOn: Boolean, normalMs: Long): Boolean =
    screenOn && waitedMs >= normalMs

internal fun statsWaitMs(screenOn: Boolean, onMs: Long, offMs: Long): Long =
    if (screenOn) onMs else offMs

internal fun notificationWaitMs(screenOn: Boolean, slow: Boolean, fastMs: Long, slowMs: Long, offMs: Long): Long = when {
    !screenOn -> offMs
    slow -> slowMs
    else -> fastMs
}

internal fun networkWatchWaitMs(screenOn: Boolean, mismatchSeen: Boolean, fastMs: Long, offMs: Long): Long =
    if (screenOn || mismatchSeen) fastMs else offMs
