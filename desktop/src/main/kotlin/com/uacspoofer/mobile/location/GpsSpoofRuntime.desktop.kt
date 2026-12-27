package com.uacspoofer.mobile.location

import android.content.Context

object GpsSpoofRuntime {
    fun attach(context: Context) = Unit

    fun isMockLocationAllowed(context: Context): Boolean = false

    fun openDeveloperSettings(context: Context) = Unit
}
