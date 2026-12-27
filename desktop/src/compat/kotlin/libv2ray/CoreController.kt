package libv2ray

class CoreController internal constructor(
    private val handler: CoreCallbackHandler,
    private val front: XrayFront,
) {
    private val lifecycle = Any()
    @Volatile private var process: XrayProcess? = null
    @Volatile private var counters: XrayCounters? = null
    @Volatile private var running = false
    @Volatile private var stopRequested = false
    private var frontOpen = false

    val isRunning: Boolean get() = running && process?.isAlive == true

    @Suppress("UNUSED_PARAMETER")
    @Throws(Exception::class)
    fun startLoop(configContent: String, tunFd: Int) {
        synchronized(lifecycle) {
            if (isRunning) return
            stopRequested = false
            clear()
            try {
                val config = startCore(configContent)
                counters = config.metricsPort?.let { XrayCounters.ofPort(it) }
                if (config.tunPort != null) {
                    check(front.open(config.tunPort)) { "startup failed: the local proxy port did not open" }
                    frontOpen = true
                }
                running = true
            } catch (error: Throwable) {
                clear()
                throw error
            }
        }
        handler.startup()
        handler.onEmitStatus(0, "Started successfully, running")
    }

    @Throws(Exception::class)
    fun stopLoop() {
        stopRequested = true
        if (!running) process?.kill()
        synchronized(lifecycle) {
            if (!running) return
            clear()
        }
        handler.onEmitStatus(0, "Core stopped")
    }

    fun queryStats(tag: String, direct: String): Long =
        if (isRunning) counters?.take(tag, direct) ?: 0L else 0L

    private fun startCore(configContent: String): WindowsXrayConfig {
        var attempt = 1
        while (true) {
            val config = WindowsXrayConfig.from(configContent)
            val mine = XrayProcess.start(config.json, ::exited)
            process = mine
            if (stopRequested) mine.kill()
            try {
                mine.awaitStarted()
                return config
            } catch (error: IllegalStateException) {
                mine.stop()
                if (stopRequested) throw IllegalStateException("startup failed: stopped", error)
                val ours = listOfNotNull(config.tunPort, config.metricsPort)
                val portTaken = ours.any { error.message.orEmpty().contains("127.0.0.1:$it:") }
                if (!portTaken || attempt++ == PORT_ATTEMPTS) throw error
            }
        }
    }

    private fun exited(which: XrayProcess, code: Int) {
        synchronized(lifecycle) {
            if (!running || process !== which) return
            closeFront()
        }
        handler.onEmitStatus(code.toLong(), "Xray exited unexpectedly with code $code")
    }

    private fun closeFront() {
        if (frontOpen) front.close()
        frontOpen = false
    }

    private fun clear() {
        closeFront()
        running = false
        counters = null
        val current = process
        process = null
        current?.stop()
    }

    private companion object {
        const val PORT_ATTEMPTS = 3
    }
}
