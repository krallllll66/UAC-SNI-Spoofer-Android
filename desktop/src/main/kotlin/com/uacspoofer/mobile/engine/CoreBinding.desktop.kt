package com.uacspoofer.mobile.engine

internal object CoreBinding {
    private const val NOTHING_BOUND = 0
    private const val NO_NETWORK = -1

    private var used = false

    @Synchronized
    fun apply(environment: Map<String, String>) {
        val index = when (val text = environment["UAC_BIND_INDEX"]) {
            null -> NOTHING_BOUND
            "none" -> NO_NETWORK
            else -> text.toInt()
        }
        if (index == NOTHING_BOUND && !used) return
        used = true
        val ip4 = environment["UAC_BIND_IP4"].orEmpty()
        val ip6 = environment["UAC_BIND_IP6"].orEmpty()
        val dns = environment["UAC_BIND_DNS"].orEmpty()
        if (load("aether", "aether_jni")) tell("PoW") { nativeSetPow(index, ip4, ip6, dns) }
        if (load("Direct", "direct_jni")) tell("Direct") { nativeSetDirect(index, ip4, ip6, dns) }
    }

    private fun load(vararg names: String): Boolean = try {
        names.forEach(System::loadLibrary)
        true
    } catch (error: UnsatisfiedLinkError) {
        android.util.Log.w("UacUnderlay", "${names.first()} is not there: ${error.message}")
        false
    }

    private fun tell(engine: String, set: () -> Int) {
        val result = try {
            set()
        } catch (error: UnsatisfiedLinkError) {
            throw IllegalStateException("The $engine library is older than this app", error)
        }
        check(result == 0) { "The $engine engine did not accept the network adapter" }
    }

    @JvmStatic private external fun nativeSetPow(index: Int, ip4: String, ip6: String, dns: String): Int
    @JvmStatic private external fun nativeSetDirect(index: Int, ip4: String, ip6: String, dns: String): Int
}
