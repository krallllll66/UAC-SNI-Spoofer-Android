package com.uacspoofer.mobile.ui

import com.uacspoofer.mobile.engine.tor.TorBootstrapWatch
import com.uacspoofer.mobile.vpn.ClockFault
import com.uacspoofer.mobile.vpn.ConnectFailure

internal object ConnectFailureCopy {
    enum class Family {
        CLOCK, NO_NETWORK, NO_NEW_KEY, NEW_CONFIG, TOR_NOT_STARTED, TOR_NO_BRIDGES, TOR_HANDSHAKE, TOR_STUCK, TOR_NOT_READY, EXIT,
        TIMEOUT, GENERAL,
    }

    const val NEW_CONFIG = "The new config did not connect"

    private val torStuck = Regex("""Tor stuck at (\d+)%""")
    private val noBridges = Regex("""^No (\S+ )?bridges\b""")
    private val noNetwork = listOf(
        "requires an active internet connection", // OpenRungBroker
        "No non-VPN underlying network", // SocketProtector
        "No active underlying network",
    )
    private val exitStarts = listOf(
        "VPN Gate", "RiseupVPN", "No VPN Gate", "No Riseup", // GateExit, GateDirectory, RiseupDirectory
        "Could not verify the selected exit", "Psiphon did not connect to", "Exit country check", // DirectCountryExit
    )
    private val slow = listOf("took too long", "timed out", "timeout", "time budget", "budget expired")

    fun family(raw: String): Family {
        val text = raw.trim()
        return when {
            text.isEmpty() -> Family.GENERAL
            text.startsWith(ClockFault.MARK) -> Family.CLOCK
            text.startsWith(ConnectFailure.NO_NETWORK) || noNetwork.any { text.contains(it, ignoreCase = true) } ->
                Family.NO_NETWORK
            PowStatusCopy.noNewKey(false, text) != null -> Family.NO_NEW_KEY
            text.startsWith(NEW_CONFIG) -> Family.NEW_CONFIG
            text.startsWith(TorBootstrapWatch.NOT_STARTED) -> Family.TOR_NOT_STARTED
            noBridges.containsMatchIn(text) -> Family.TOR_NO_BRIDGES
            text.startsWith("Tor handshake not done") -> Family.TOR_HANDSHAKE
            torStuck.containsMatchIn(text) -> Family.TOR_STUCK
            text.startsWith("Tor not ready") -> Family.TOR_NOT_READY
            exitStarts.any { text.startsWith(it) } -> Family.EXIT
            slow.any { text.contains(it, ignoreCase = true) } -> Family.TIMEOUT
            else -> Family.GENERAL
        }
    }

    fun text(persian: Boolean, raw: String): String {
        val tor = if (persian) homeLtr("Tor") else "Tor"
        val again = if (persian) "دوباره امتحان کن، یا یه موتور دیگه انتخاب کن." else "Try again, or choose another engine."
        return when (family(raw)) {
            Family.CLOCK ->
                if (persian) "تاریخ و ساعت دستگاه درست نیست. اون رو روی خودکار بذار و دوباره وصل شو."
                else "The date and time of this device are wrong. Set them to automatic and connect again."
            Family.NO_NETWORK ->
                if (persian) "دستگاه اینترنت نداره. وای‌فای یا اینترنت همراه رو نگاه کن."
                else "This device has no internet. Check Wi-Fi or mobile data."
            Family.NO_NEW_KEY -> PowStatusCopy.noNewKey(persian, raw).orEmpty()
            Family.NEW_CONFIG ->
                if (persian) "کانفیگ تازه وصل نشد؛ برنامه برگشت روی کانفیگ قبلی."
                else "The new config did not connect, so the app went back to the previous one."
            Family.TOR_NOT_STARTED -> TorBootstrapWatch.notStartedText(persian, tor)
            Family.TOR_NO_BRIDGES ->
                if (persian) "شاید راه‌های $tor روی این اینترنت بسته باشه. $again"
                else "Tor's bridges may be blocked on this line. $again"
            Family.TOR_HANDSHAKE ->
                if (persian) "$tor از این اینترنت جوابی نگرفت. $again" else "Tor got no answer on this line. $again"
            Family.TOR_STUCK -> {
                val percent = torStuck.find(raw)?.groupValues?.get(1).orEmpty() + "%"
                if (persian) "$tor تا ${homeLtr(percent)} رفت و جلوتر نرفت. $again"
                else "Tor stopped at $percent and went no further. $again"
            }
            Family.TOR_NOT_READY ->
                if (persian) "$tor این بار آماده نشد. $again" else "Tor did not get ready this time. $again"
            Family.EXIT ->
                if (persian) "سرویس خروجی‌ای که انتخاب کردی وصل نشد. یه سرویس خروجی دیگه انتخاب کن."
                else "The exit you chose did not connect. Choose another exit."
            Family.TIMEOUT ->
                if (persian) "اینترنت ضعیفه و وصل نشد. $again" else "The line is weak and it did not connect. $again"
            Family.GENERAL -> if (persian) "وصل نشد. $again" else "It did not connect. $again"
        }
    }

    fun knownText(persian: Boolean, raw: String): String? =
        if (family(raw) == Family.GENERAL) null else text(persian, raw)
}
