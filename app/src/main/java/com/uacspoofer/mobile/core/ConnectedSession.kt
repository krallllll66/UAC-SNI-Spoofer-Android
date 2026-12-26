package com.uacspoofer.mobile.core

internal object ConnectedSession {
    fun text(elapsedMs: Long, persian: Boolean): String {
        val seconds = elapsedMs.coerceAtLeast(0L) / 1_000
        val hours = seconds / 3_600
        val minutes = two(seconds / 60 % 60)
        val days = hours / 24
        return when {
            days > 0 -> "$days${if (persian) " روز و" else "d"} ${hours % 24}:$minutes"
            hours > 0 -> "$hours:$minutes:${two(seconds % 60)}"
            else -> "$minutes:${two(seconds % 60)}"
        }
    }

    fun startedAt(since: Long, nowElapsed: Long, nowWall: Long): Long = nowWall - (nowElapsed - since)

    private fun two(value: Long): String = value.toString().padStart(2, '0')
}
