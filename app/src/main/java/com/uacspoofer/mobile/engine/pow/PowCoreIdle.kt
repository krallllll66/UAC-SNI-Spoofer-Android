package com.uacspoofer.mobile.engine.pow

internal object PowCoreIdle {
    fun isIdle(screenOn: Boolean, activeStreams: Int, trafficMoving: Boolean): Boolean =
        !screenOn && activeStreams <= 0 && !trafficMoving

    fun trafficMoving(
        relayTelemetry: Boolean,
        msSinceLastActivity: Long,
        bytesBefore: Long,
        bytesNow: Long,
    ): Boolean =
        if (relayTelemetry) msSinceLastActivity <= PowQualityPolicy.RECENT_ACTIVITY_MS
        else bytesBefore < 0L || bytesNow != bytesBefore
}
