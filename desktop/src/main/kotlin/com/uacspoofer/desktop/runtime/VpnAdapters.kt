package com.uacspoofer.desktop.runtime

internal object VpnAdapters {
    fun isVpn(description: String?, name: String? = null): Boolean {
        val driver = description.orEmpty()
        if (listOf(driver, name.orEmpty()).any { text -> HARMLESS.any { text.contains(it, ignoreCase = true) } }) return false
        return PROGRAMS.any { driver.contains(it, ignoreCase = true) } || WORDS.containsMatchIn(driver)
    }

    private val HARMLESS = listOf(
        "VirtualBox", "Hyper-V", "vEthernet", "VMware", "Virtual Switch", "Parallels", "Docker", "WSL",
        "Bluetooth", "Loopback", "KM-TEST", "Npcap", "Wi-Fi Direct", "Teredo", "ISATAP", "6to4",
    )

    private val PROGRAMS = listOf(
        "TAP-Win", "Wintun", "WireGuard", "OpenVPN", "Windscribe", "Cloudflare WARP", "Fortinet", "AnyConnect",
        "Cisco Secure Client", "PANGP", "SoftEther",
    )

    private val WORDS = Regex("""\b(TAP|VPN)\b""")
}
