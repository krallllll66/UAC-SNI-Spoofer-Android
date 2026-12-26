package com.uacspoofer.desktop.apps

import android.content.Context
import android.content.SharedPreferences
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.WinNT
import com.uacspoofer.desktop.net.tunnel.Split
import com.uacspoofer.desktop.net.tunnel.SplitMode
import java.io.File
import java.util.Locale
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

internal class ProgramRouting(
    private val preferences: SharedPreferences,
    private val always: List<String> = emptyList(),
    private val log: (String) -> Unit = {},
    private val onFound: () -> Unit = {},
    private val everyMs: Long = 60_000,
    private val isLocal: (String) -> Boolean = { Kernel32.INSTANCE.GetDriveType(it) in LOCAL_DRIVES },
    private val names: (File) -> List<String>? = { it.list()?.toList() },
) : AutoCloseable {
    constructor(context: Context, always: List<String>, log: (String) -> Unit, onFound: () -> Unit) :
        this(context.getSharedPreferences(FILE, Context.MODE_PRIVATE), always, log, onFound)

    private val cutLogged = AtomicBoolean()

    @Volatile
    private var found: Map<String, List<String>> = emptyMap()

    private val looking = ScheduledThreadPoolExecutor(1) { Thread(it, "uac-programs").apply { isDaemon = true } }.apply {
        scheduleWithFixedDelay(::lookNow, everyMs, everyMs, TimeUnit.MILLISECONDS)
    }

    var mode: SplitMode
        get() = preferences.getString("mode", null).let { word -> SplitMode.entries.firstOrNull { it.word == word } } ?: SplitMode.ALL
        set(value) {
            preferences.edit().putString("mode", value.word).apply()
            look()
        }

    val selected: Set<String> get() = preferences.getStringSet("programs", null).orEmpty().filterTo(HashSet(), Split::isFullPath)

    val effectiveMode: SplitMode get() = chosen().mode

    private fun chosen() = Split(mode, selected.toList()).normalised()

    @Synchronized
    fun select(path: String, selected: Boolean) {
        if (!Split.isFullPath(path)) return
        val key = Programs.key(path)
        val next = this.selected.filterNotTo(HashSet()) { Programs.key(it) == key }
        if (selected) {
            if (next.size >= MAX_CHOSEN) return log("$MAX_CHOSEN programs are chosen, no more are taken")
            next += path
        }
        preferences.edit().putStringSet("programs", next).apply()
        look()
    }

    fun split(): Split {
        val chosen = chosen()
        if (chosen.mode == SplitMode.ALL) return chosen
        val first = if (chosen.mode == SplitMode.ONLY) always else emptyList()
        val all = (first + chosen.apps + chosen.apps.flatMap { found[it].orEmpty() }).distinctBy { it.lowercase(Locale.ROOT) }
        if (all.size > MAX && cutLogged.compareAndSet(false, true)) log("${all.size} programs are chosen, only $MAX of them count")
        return Split(chosen.mode, all.take(MAX)).normalised()
    }

    fun look(waitMs: Long = 0) {
        if (chosen().apps.none { versionFolder(it) != null }) return
        try {
            val look = looking.submit(::lookNow)
            if (waitMs > 0) look.get(waitMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            log("a folder of the chosen programs does not answer, nobody waits for it")
        } catch (_: InterruptedException) {
            // Whoever starts an engine sees it at the next wait.
            Thread.currentThread().interrupt()
        } catch (_: RejectedExecutionException) {
            // Closed.
        }
    }

    private fun lookNow() {
        try {
            val paths = chosen().apps.filter { versionFolder(it) != null }
            found = found.filterKeys { it in paths }
            for (path in paths) {
                val before = split()
                found = found + (path to (otherVersions(path) ?: continue))
                if (split() != before) onFound()
            }
        } catch (error: Exception) {
            // Thrown on, it would end the looks for good.
            log("the chosen programs could not be looked for: $error")
        }
    }

    private fun versionFolder(path: String): File? = File(path).parentFile?.takeIf { VERSION_FOLDER.matches(it.name) && it.parentFile != null }

    private fun otherVersions(path: String): List<String>? {
        val root = versionFolder(path)?.parentFile ?: return null
        if (!isLocal(ProgramFinder.drive(path) ?: return null)) return null
        val name = File(path).name
        return names(root)?.filter(VERSION_FOLDER::matches)?.map { File(root, it) }
            ?.filter { version -> names(version).orEmpty().any { it.equals(name, ignoreCase = true) } }
            ?.map { File(it, name).path }
    }

    override fun close() {
        looking.shutdownNow()
    }
    companion object {
        const val FILE = "windows_programs"

        const val MAX = 512

        const val MAX_CHOSEN = 400
        private val LOCAL_DRIVES = setOf(WinNT.DRIVE_FIXED, WinNT.DRIVE_REMOVABLE)
        private val VERSION_FOLDER = Regex("app-\\d.*", RegexOption.IGNORE_CASE)
    }
}
