package org.torproject.jni

class TorService {
    init {
        throw UnsatisfiedLinkError("Tor runs as its own process on Windows")
    }

    fun createTorConfiguration(): Boolean = false
    fun mainConfigurationSetCommandLine(args: Array<String>): Boolean = false
    fun mainConfigurationSetupControlSocket(): Boolean = false
    fun runMain(): Int = -1
    fun mainConfigurationFree() = Unit
}
