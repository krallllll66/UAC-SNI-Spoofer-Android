package com.uacspoofer.mobile.mci

internal object TcpFastOpenSupport {
    val kernelSupports: Boolean by lazy { supports(System.getProperty("os.name"), System.getProperty("os.version")) }

    fun field(enabled: Boolean): String = if (enabled && kernelSupports) "\"tcpFastOpen\":true," else ""

    internal fun supports(osName: String?, osVersion: String?): Boolean {
        if (osName?.contains("linux", ignoreCase = true) != true) return false
        val parts = osVersion.orEmpty().split('.', '-').mapNotNull { it.toIntOrNull() }
        val major = parts.getOrNull(0) ?: return false
        val minor = parts.getOrNull(1) ?: 0
        return major > 4 || (major == 4 && minor >= 11)
    }
}
