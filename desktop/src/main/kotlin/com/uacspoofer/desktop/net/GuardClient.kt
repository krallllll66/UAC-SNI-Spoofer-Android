package com.uacspoofer.desktop.net

import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

internal class GuardClient(
    private val command: List<String>,
    private val answerMs: Long = 15_000,
    private val retryMs: Long = 5_000,
    private val repair: () -> Boolean = { true },
    private val leadsTo: (Int) -> Boolean = { false },
    private val onLost: () -> Unit = {},
    private val onBack: () -> Unit = {},
    private val log: (String) -> Unit,
) : ProxySwitch, AutoCloseable {
    private inner class Guard(val process: Process) {
        val answers = LinkedBlockingQueue<String>()

        @Volatile
        var helper: ProcessHandle? = null
        val isAlive: Boolean get() = helper?.isAlive == true

        fun end() {
            helper?.destroyForcibly()
            process.destroyForcibly()
            // One that is only starting sees that nobody is there.
            runCatching { process.outputStream.close() }
        }

        fun answer(limitMs: Long = answerMs): String? =
            answers.poll(limitMs, TimeUnit.MILLISECONDS)?.takeIf { it != END }

        fun ask(line: String, limitMs: Long = answerMs): String? = try {
            process.outputStream.run {
                write("$line\n".toByteArray())
                flush()
            }
            answer(limitMs)
        } catch (_: IOException) {
            null
        }
    }

    private val lock = Any()
    private val worker = Executors.newSingleThreadScheduledExecutor { Thread(it, "uac-guard").apply { isDaemon = true } }
    private var guard: Guard? = null
    private var wanted = 0
    private var closed = false

    private var dirty = false
    private var revivals = 0
    private var revivedAt = 0L
    private var takenBackAt: Long? = null

    fun start(): Boolean = synchronized(lock) {
        val started = launch(again = false) != null
        if (!started || dirty) dirty = !repair()
        started
    }

    override fun on(port: Int): Boolean = synchronized(lock) {
        wanted = port
        dirty = true
        send("on $port")
    }

    override fun off(): Boolean = synchronized(lock) {
        wanted = 0
        clean().also { if (!it) cleanLater() }
    }

    private fun clean(): Boolean {
        if (closed) return false
        if (dirty && !send("off")) {
            if (!repair()) return false
            log("guard: the app has put the proxy setting back itself")
        }
        dirty = false
        return true
    }

    private fun cleanLater() {
        if (closed) return
        val again = {
            synchronized(lock) { if (!closed && wanted == 0 && !clean()) cleanLater() }
        }
        worker.schedule(again, retryMs, TimeUnit.MILLISECONDS)
    }

    override fun close() = synchronized(lock) {
        if (closed) return
        closed = true
        worker.shutdownNow()
        if (dirty && guard?.ask("off", CLOSING_MS) != "ok" && !repair()) log("guard: the proxy setting could not be put back")
        guard?.run { runCatching { process.outputStream.close() } }
        guard = null
    }

    private fun send(line: String): Boolean {
        if (closed) return false
        repeat(2) {
            val now = guard?.takeIf { it.isAlive } ?: launch(again = true) ?: return false
            val answer = now.ask(line)
            if (answer == "ok") return true
            if (answer != null) {
                log("guard: $line -> $answer")
                return false
            }
            log("guard: no answer to \"$line\"")
            now.end()
            guard = null
        }
        return false
    }

    private fun launch(again: Boolean): Guard? {
        val process = try {
            ProcessBuilder(if (again) command + "again" else command).redirectErrorStream(true).start()
        } catch (error: IOException) {
            log("guard: could not start: ${error.message}")
            return null
        }
        val next = Guard(process)
        Thread({ listen(next) }, "uac-guard").apply { isDaemon = true }.start()
        val greeting = next.answer()
        val ready = greeting?.let(READY::matchEntire)
        if (ready == null) {
            log("guard: did not start: ${greeting ?: "no answer"}")
            next.end()
            return null
        }
        val (id, more) = ready.destructured
        next.helper = ProcessHandle.of(id.toLong()).orElse(null)
        if (more.isNotEmpty()) log("guard: ready$more")
        if ("could not be restored" in greeting) dirty = true
        guard = next
        return next
    }

    private fun listen(from: Guard) {
        runCatching {
            from.process.inputStream.bufferedReader().forEachLine { line ->
                if (line.startsWith(CHANGED)) runCatching { worker.execute { changed(from, line.removePrefix(CHANGED)) } }
                else from.answers += line
            }
        }
        from.answers += END
        revive(from)
    }

    private fun changed(from: Guard, now: String) {
        val kept = synchronized(lock) {
            if (closed || wanted == 0 || guard !== from) return
            log("guard: the proxy setting of Windows was changed by somebody else ($now)")
            val time = System.nanoTime() / 1_000_000
            val soon = takenBackAt?.let { time - it < TAKE_BACK_MS } == true
            takenBackAt = time
            !soon && send("on $wanted")
        }
        if (kept) onBack() else onLost()
    }

    private fun revive(ended: Guard) {
        val kept = synchronized(lock) {
            if (closed || wanted == 0 || guard !== ended) return
            guard = null
            val now = System.nanoTime() / 1_000_000
            if (now - revivedAt > REVIVAL_WINDOW_MS) revivals = 0
            revivedAt = now
            val revived = if (++revivals > MAX_REVIVALS) {
                log("guard: ended again and again, giving up")
                false
            } else {
                log("guard: ended, starting it again")
                send("on $wanted")
            }
            revived || leadsTo(wanted)
        }
        if (kept) onBack() else onLost()
    }

    private companion object {
        const val END = "\u0000end"
        const val CHANGED = "changed "
        val READY = Regex("""ready (\d+)(.*)""")
        const val CLOSING_MS = 3_000L
        const val MAX_REVIVALS = 5
        const val REVIVAL_WINDOW_MS = 60_000L
        const val TAKE_BACK_MS = 60_000L
    }
}
