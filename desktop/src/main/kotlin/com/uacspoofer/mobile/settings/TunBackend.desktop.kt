package com.uacspoofer.mobile.settings

import android.content.Context

enum class TunBackend(val id: String, val label: String) {
    HEV("hev", "HEV"),
    ZEPTUN("zeptun", "Zeptun");

    companion object {
        fun fromId(id: String?): TunBackend = entries.firstOrNull { it.id == id } ?: HEV
    }
}

internal class TunBackendStore(@Suppress("UNUSED_PARAMETER") context: Context) {
    fun selected(): TunBackend = TunBackend.HEV

    fun select(@Suppress("UNUSED_PARAMETER") backend: TunBackend) = Unit
}
