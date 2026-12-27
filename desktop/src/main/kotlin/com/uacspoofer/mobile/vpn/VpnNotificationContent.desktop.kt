package com.uacspoofer.mobile.vpn

import android.content.Context
import androidx.core.app.NotificationCompat

internal data class VpnNotificationCountry(val name: String, val flag: Int?)

internal fun NotificationCompat.Builder.setVpnContent(
    @Suppress("UNUSED_PARAMETER") context: Context,
    status: String,
    country: VpnNotificationCountry?,
    traffic: NotificationTraffic?,
    showRates: Boolean,
): NotificationCompat.Builder {
    setContentTitle(country?.let { "${it.name} · $status" } ?: status)
    if (traffic == null) return this
    val down = NotificationTrafficMeter.downText(traffic, showRates)
    val up = NotificationTrafficMeter.upText(traffic, showRates)
    return setContentText("\u2066$down   $up\u2069")
}
