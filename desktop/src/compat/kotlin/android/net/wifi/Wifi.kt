package android.net.wifi

import com.uacspoofer.desktop.runtime.WindowsNetworks

class WifiInfo internal constructor(name: String?) {
    val ssid: String = if (name.isNullOrBlank()) "<unknown ssid>" else "\"$name\""
}

class WifiManager internal constructor(private val networks: WindowsNetworks) {
    val connectionInfo: WifiInfo get() = networks.wifiInfo() ?: WifiInfo(null)
}
