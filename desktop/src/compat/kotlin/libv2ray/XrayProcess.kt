package libv2ray

import android.util.Log
import com.uacspoofer.desktop.net.underlay.Underlay
import java.io.File
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

internal class XrayProcess private constructor(private val process: Process) {
    private val settled = CountDownLatch(1)
    private val tail = ArrayDeque<String>()
    @Volatile private var started = false

    val isAlive: Boolean get() = process.isAlive

    fun awaitStarted() {
        val inTime = settled.await(START_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        if (started && process.isAlive) return
        val reason = if (inTime) failure() else "no answer within $START_TIMEOUT_SECONDS seconds"
        throw IllegalStateException("startup failed: $reason")
    }

    fun kill() {
        process.destroyForcibly()
    }

    fun stop() {
        kill()
        check(process.waitFor(STOP_TIMEOUT_SECONDS, TimeUnit.SECONDS)) { "Xray process did not exit" }
    }

    private fun failure(): String = synchronized(tail) {
        tail.lastOrNull { it.startsWith(FAILED) }?.removePrefix(FAILED)?.trim()
            ?: "Xray exited with code ${if (process.isAlive) "?" else process.exitValue().toString()}" +
            tail.lastOrNull()?.let { ": $it" }.orEmpty()
    }

    private fun follow(onExit: (XrayProcess, Int) -> Unit) {
        try {
            process.inputStream.bufferedReader().forEachLine { line ->
                Log.i(TAG, line)
                synchronized(tail) {
                    if (tail.size == TAIL_LINES) tail.removeFirst()
                    tail.addLast(line)
                }
                if (!started && STARTED.containsMatchIn(line)) {
                    started = true
                    settled.countDown()
                }
            }
        } catch (error: IOException) {
            // Killing a process closes its pipe in the middle of a read.
            if (process.isAlive) Log.w(TAG, "Xray output ended", error)
        }
        val code = process.waitFor()
        settled.countDown()
        onExit(this, code)
    }

    companion object {
        private const val TAG = "GoLog"
        private const val FAILED = "Failed to start:"
        private val STARTED = Regex("""core: Xray \S+ started$""")
        private const val TAIL_LINES = 20
        private const val START_TIMEOUT_SECONDS = 30L
        private const val STOP_TIMEOUT_SECONDS = 3L

        fun start(config: String, onExit: (XrayProcess, Int) -> Unit): XrayProcess {
            val program = Libv2ray.program()
            check(program.isFile) { "core init failed: ${program.name} is missing" }
            val process = try {
                command(program).start()
            } catch (error: IOException) {
                throw IllegalStateException("core init failed: ${error.message}", error)
            }
            val running = XrayProcess(process)
            Thread({ running.follow(onExit) }, "xray-output").apply { isDaemon = true }.start()
            try {
                process.outputStream.use { it.write(config.toByteArray()) }
            } catch (error: IOException) {
                Log.w(TAG, "Xray did not take its config", error)
            }
            return running
        }

        internal fun command(program: File): ProcessBuilder {
            val builder = ProcessBuilder(program.absolutePath, "run", "-config", "stdin:").redirectErrorStream(true)
            Libv2ray.envPath.takeIf { it.isNotEmpty() }?.let { path ->
                builder.directory(File(path))
                builder.environment()[XrayEnvironment.ASSETS] = path
                builder.environment()["XRAY_LOCATION_CERT"] = path
            }
            Libv2ray.xudpKey.takeIf { it.isNotEmpty() }?.let { builder.environment()["XRAY_XUDP_BASEKEY"] = it }
            builder.environment().putAll(Underlay.environment())
            return builder
        }
    }
}