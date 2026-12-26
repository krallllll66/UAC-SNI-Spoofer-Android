package com.uacspoofer.desktop.shell

import java.io.File

internal class CrashRestart(
    dataDir: File,
    private val program: File?,
    private val properties: Map<String, String>,
    private val launch: (program: File) -> Unit = ::askWindows,
    private val seen: (program: File, sinceMs: Long) -> Boolean = ::newCopySeen,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private val stamp = File(dataDir, STAMP_FILE)

    fun attempt(wasOn: Boolean): Boolean {
        if (!wasOn) return false
        val own = program?.takeIf { isPackaged(it) } ?: return false
        if (properties.isNotEmpty()) return false
        val time = now()
        val last = read()?.first
        if (last != null && time - last in 0 until GAP_MS) return false
        stamp.parentFile?.mkdirs()
        stamp.writeText(time.toString())
        val came = runCatching { launch(own); seen(own, time) }.getOrDefault(false)
        if (!came) runCatching { stamp.writeText("$time $USED") }
        return came
    }

    fun shouldConnect(): Boolean {
        val (time, used) = read() ?: return false
        if (used) return false
        if (runCatching { stamp.writeText("$time $USED") }.isFailure) return false
        return now() - time in 0 until FRESH_MS
    }

    private fun read(): Pair<Long, Boolean>? = runCatching {
        val words = stamp.readText().trim().split(' ')
        words[0].toLong() to (words.getOrNull(1) == USED)
    }.getOrNull()

    companion object {
        const val GAP_MS = 600_000L
        const val FRESH_MS = 120_000L
        const val STAMP_FILE = "crash-restart.txt"
        const val USED = "used"
        private const val SEEN_MS = 4_000L
        private const val LOOK_MS = 200L
        private val JAVA = setOf("java.exe", "javaw.exe")

        fun isPackaged(program: File): Boolean {
            val name = program.name.lowercase()
            return name.endsWith(".exe") && name !in JAVA
        }

        fun ownProperties(): Map<String, String> = System.getProperties().stringPropertyNames()
            .filter { it.startsWith("uac.") }
            .associateWith { System.getProperty(it).orEmpty() }

        private fun askWindows(program: File) {
            val explorer = File(System.getenv("SystemRoot") ?: "C:\\Windows", "explorer.exe").path
            ProcessBuilder(explorer, "\"${program.path}\"").start()
        }

        private fun newCopySeen(program: File, sinceMs: Long): Boolean {
            val end = System.currentTimeMillis() + SEEN_MS
            while (true) {
                if (runCatching { youngerCopyRuns(program, sinceMs) }.getOrDefault(false)) return true
                if (System.currentTimeMillis() >= end) return false
                Thread.sleep(LOOK_MS)
            }
        }

        private fun youngerCopyRuns(program: File, sinceMs: Long): Boolean {
            val own = ProcessHandle.current().pid()
            return ProcessHandle.allProcesses().anyMatch { process ->
                val info = process.info()
                process.pid() != own &&
                    info.command().map { File(it).path.equals(program.path, ignoreCase = true) }.orElse(false) &&
                    info.startInstant().map { it.toEpochMilli() >= sinceMs }.orElse(false)
            }
        }
    }
}
