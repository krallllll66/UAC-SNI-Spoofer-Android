package android.os

import java.awt.EventQueue
import java.util.PriorityQueue
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class Looper private constructor(private val main: Boolean) {
    internal class Entry(val message: Message, val at: Long, val order: Long) {
        @Volatile var removed = false
    }

    private val lock = Object()
    private val queue = PriorityQueue(compareBy<Entry>({ it.at }, { it.order }))
    private var nextOrder = 0L

    private var nextFrontOrder = -1L
    private var quitting = false

    internal fun enqueue(message: Message, at: Long, front: Boolean = false): Boolean {
        val entry = synchronized(lock) {
            if (quitting) return false
            val entry = if (front) Entry(message, 0L, nextFrontOrder--) else Entry(message, at, nextOrder++)
            queue += entry
            lock.notifyAll()
            entry
        }
        if (main) wakeMainFor(entry)
        return true
    }

    internal fun remove(match: (Message) -> Boolean) {
        synchronized(lock) {
            queue.removeIf { entry -> match(entry.message).also { if (it) entry.removed = true } }
        }
    }

    internal fun has(match: (Message) -> Boolean): Boolean = synchronized(lock) { queue.any { match(it.message) } }

    fun quit() {
        check(!main) { "Main thread not allowed to quit." }
        synchronized(lock) {
            quitting = true
            queue.clear()
            lock.notifyAll()
        }
    }

    fun quitSafely() {
        check(!main) { "Main thread not allowed to quit." }
        synchronized(lock) {
            quitting = true
            val now = SystemClock.uptimeMillis()
            queue.removeIf { it.at > now }
            lock.notifyAll()
        }
    }

    private fun wakeMainFor(entry: Entry) {
        val wake = Runnable { if (!entry.removed) runFirstDue() }
        val delay = entry.at - SystemClock.uptimeMillis()
        if (delay <= 0L) {
            EventQueue.invokeLater(wake)
        } else {
            timer.schedule({ EventQueue.invokeLater(wake) }, delay, TimeUnit.MILLISECONDS)
        }
    }

    private fun runFirstDue() {
        val entry = synchronized(lock) {
            queue.peek()?.takeIf { it.at <= SystemClock.uptimeMillis() }?.also { queue.poll() }
        }
        entry?.message?.dispatch()
    }

    private fun loopUntilQuit() {
        while (true) {
            val entry = synchronized(lock) {
                while (true) {
                    val head = queue.peek()
                    val wait = if (head == null) 0L else head.at - SystemClock.uptimeMillis()
                    if (head != null && wait <= 0L) break
                    if (head == null && quitting) return
                    try {
                        lock.wait(wait)
                    } catch (_: InterruptedException) {
                        // Android's queue does not stop on an interrupt either.
                    }
                }
                queue.poll()
            }
            entry.message.dispatch()
        }
    }

    companion object {
        private val mainLooper = Looper(main = true)
        private val current = ThreadLocal<Looper>()
        private val timer = Executors.newSingleThreadScheduledExecutor { task ->
            Thread(task, "main-looper-timer").apply { isDaemon = true }
        }

        @JvmStatic
        fun getMainLooper(): Looper = mainLooper

        @JvmStatic
        fun myLooper(): Looper? = if (EventQueue.isDispatchThread()) mainLooper else current.get()

        internal fun create(): Looper = Looper(main = false)

        internal fun run(looper: Looper) {
            current.set(looper)
            looper.loopUntilQuit()
        }
    }
}

open class HandlerThread(name: String, private val priority: Int = 0) : Thread(name) {
    private val ownLooper = Looper.create()

    init {
        isDaemon = true
    }

    val looper: Looper get() = ownLooper

    override fun run() {
        Process.setThreadPriority(priority)
        Looper.run(ownLooper)
    }

    fun quit(): Boolean {
        ownLooper.quit()
        return true
    }

    fun quitSafely(): Boolean {
        ownLooper.quitSafely()
        return true
    }
}
