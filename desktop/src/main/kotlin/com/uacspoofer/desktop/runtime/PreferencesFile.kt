package com.uacspoofer.desktop.runtime

import android.content.SharedPreferences
import android.content.SharedPreferences.OnSharedPreferenceChangeListener
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.io.File
import java.io.IOException
import java.util.WeakHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal class PreferencesFile(private val file: File, private val retryMs: Long = RETRY_MS) : SharedPreferences {
    private val backup = File(file.path + ".bak")
    private val temporary = File(file.path + ".tmp")

    private val lock = Any()
    private var fileIsGood = false

    private val unread = mutableListOf<File>()
    private var values: Map<String, Any> = load()
    private var memoryVersion = 0L
    private val listeners = WeakHashMap<OnSharedPreferenceChangeListener, Unit>()

    // Only the holder of writeLock touches the files.
    private val writeLock = Any()
    private var diskVersion = 0L
    private var retryWaits = false

    private fun load(): Map<String, Any> {
        for (candidate in listOf(file, backup)) {
            if (!candidate.exists()) continue
            try {
                val result = PreferencesXml.read(SafeFiles.read(candidate).decodeToString())
                if (candidate == file) fileIsGood = true
                return result
            } catch (error: Exception) {
                val next = if (candidate == file && backup.exists()) "using the backup" else "starting empty"
                val isUnread = error is IOException
                if (isUnread) unread += candidate
                Log.e(TAG, "${if (isUnread) "Unreadable" else "Damaged"} settings file ${candidate.name}, $next (${error.message})")
            }
        }
        return emptyMap()
    }

    private fun current(): Map<String, Any> = synchronized(lock) { values }

    override fun getAll(): MutableMap<String, *> =
        current().mapValuesTo(HashMap()) { (_, value) -> if (value is Set<*>) HashSet(value) else value }

    override fun getString(key: String?, defValue: String?): String? = current()[key] as String? ?: defValue

    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
        (current()[key] as Set<String>?)?.toHashSet() ?: defValues

    override fun getInt(key: String?, defValue: Int): Int = current()[key] as Int? ?: defValue
    override fun getLong(key: String?, defValue: Long): Long = current()[key] as Long? ?: defValue
    override fun getFloat(key: String?, defValue: Float): Float = current()[key] as Float? ?: defValue
    override fun getBoolean(key: String?, defValue: Boolean): Boolean = current()[key] as Boolean? ?: defValue
    override fun contains(key: String?): Boolean = current().containsKey(key)

    override fun registerOnSharedPreferenceChangeListener(listener: OnSharedPreferenceChangeListener) {
        synchronized(lock) { listeners[listener] = Unit }
    }

    override fun unregisterOnSharedPreferenceChangeListener(listener: OnSharedPreferenceChangeListener) {
        synchronized(lock) { listeners.remove(listener) }
    }

    override fun edit(): SharedPreferences.Editor = Edit()

    private inner class Edit : SharedPreferences.Editor {
        private val changes = LinkedHashMap<String?, Any?>()
        private var clear = false

        private fun put(key: String?, value: Any?) = apply { synchronized(changes) { changes[key] = value } }

        override fun putString(key: String?, value: String?) = put(key, value)
        override fun putStringSet(key: String?, values: MutableSet<String>?) = put(key, values?.toHashSet())
        override fun putInt(key: String?, value: Int) = put(key, value)
        override fun putLong(key: String?, value: Long) = put(key, value)
        override fun putFloat(key: String?, value: Float) = put(key, value)
        override fun putBoolean(key: String?, value: Boolean) = put(key, value)
        override fun remove(key: String?) = put(key, null)
        override fun clear() = apply { synchronized(changes) { clear = true } }

        override fun apply() {
            val notify = toMemory()
            writer.execute { save() }
            notify()
        }

        override fun commit(): Boolean {
            val notify = toMemory()
            val saved = save()
            notify()
            return saved
        }

        private fun toMemory(): () -> Unit {
            val changed = mutableListOf<String?>()
            var cleared = false
            val receivers: List<OnSharedPreferenceChangeListener>
            synchronized(lock) {
                val next = LinkedHashMap(values)
                synchronized(changes) {
                    if (clear) {
                        cleared = next.isNotEmpty()
                        next.clear()
                        clear = false
                    }
                    for ((key, value) in changes) {
                        val name = key ?: continue
                        if (value == null) {
                            if (next.remove(name) == null) continue
                        } else {
                            if (next[name] == value) continue
                            next[name] = value
                        }
                        changed += name
                    }
                    changes.clear()
                }
                if (cleared || changed.isNotEmpty()) {
                    values = next
                    memoryVersion++
                }
                receivers = listeners.keys.toList()
            }
            if (receivers.isEmpty() || (!cleared && changed.isEmpty())) return {}
            return {
                onMain {
                    if (cleared) receivers.forEach { it.onSharedPreferenceChanged(this@PreferencesFile, null) }
                    for (key in changed.asReversed()) {
                        receivers.forEach { it.onSharedPreferenceChanged(this@PreferencesFile, key) }
                    }
                }
            }
        }
    }

    fun save(): Boolean = synchronized(writeLock) {
        val (version, content) = synchronized(lock) { memoryVersion to values }
        if (version == diskVersion) return true
        try {
            SafeFiles.write(temporary, PreferencesXml.write(content).toByteArray(Charsets.UTF_8))
            while (unread.isNotEmpty()) {
                if (unread.first().exists()) SafeFiles.move(unread.first(), freeName())
                unread.removeAt(0)
            }
            // A damaged file must not take the place of the good backup.
            if (fileIsGood && file.exists()) SafeFiles.move(file, backup)
            SafeFiles.move(temporary, file)
            fileIsGood = true
            diskVersion = version
            true
        } catch (error: Exception) {
            if (retryWaits) {
                Log.e(TAG, "Settings file ${file.name} still cannot be written (${error.message})")
            } else {
                Log.e(TAG, "Settings file ${file.name} could not be written", error)
            }
            tryAgainLater()
            if (told.compareAndSet(false, true)) runCatching { onSaveFailed?.invoke() }
            false
        }
    }

    private fun tryAgainLater() {
        if (retryWaits) return
        retryWaits = true
        runCatching {
            writer.schedule({
                synchronized(writeLock) { retryWaits = false }
                save()
            }, retryMs, TimeUnit.MILLISECONDS)
        }.onFailure { retryWaits = false }
    }

    private fun freeName(): File =
        generateSequence(1) { it + 1 }.map { File(file.path + ".kept" + if (it == 1) "" else "$it") }.first { !it.exists() }

    companion object {
        private const val TAG = "Preferences"
        private const val RETRY_MS = 30_000L

        @Volatile
        var onSaveFailed: (() -> Unit)? = null
        internal val told = AtomicBoolean()

        private val writer = Executors.newSingleThreadScheduledExecutor { task ->
            Thread(task, "preferences-writer").apply { isDaemon = true }
        }

        private fun onMain(block: () -> Unit) {
            val main = Looper.getMainLooper()
            if (Looper.myLooper() === main) block() else Handler(main).post(block)
        }

        fun awaitWriter(seconds: Long) {
            runCatching { writer.submit {}.get(seconds, TimeUnit.SECONDS) }
                .onFailure { Log.e(TAG, "Settings are still being written") }
        }
    }
}
