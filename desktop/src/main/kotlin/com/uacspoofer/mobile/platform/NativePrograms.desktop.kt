package com.uacspoofer.mobile.platform

import android.content.Context
import java.io.File

internal object NativePrograms {
    private val names = mapOf(
        "libxray.so" to "uac-xray.exe",
        "libtor.so" to "uac-tor.exe",
        "libwebtunnel.so" to "uac-pt.exe",
        "libbyedpi.so" to "uac-byedpi.exe",
        "libovpnexec.so" to "uac-openvpn.exe",
        "libopenvpn.so" to "uac-openvpn.exe",
    )

    fun file(context: Context, library: String): File =
        File(context.applicationInfo.nativeLibraryDir, names[library] ?: error("No Windows program for $library"))
}
