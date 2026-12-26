package com.uacspoofer.desktop.shell

import android.util.Log
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

internal class ExitSequence(
    private val isConnected: () -> Boolean,
    private val disconnect: () -> Unit,
    private val flush: () -> Unit,
    private val stop: () -> Unit,
    private val closeProxy: () -> Unit,
    private val halt: (Int) -> Unit,
    private val disconnectMs: Long = 10_000,
    private val stepMs: Long = 6_000,
    private val quickStepMs: Long = 1_500,
) {
    private val started = AtomicBoolean()
    private val quick = AtomicBoolean()
    private val saved = CountDownLatch(1)

    val running: Boolean get() = started.get()

    fun start() {
        if (!started.compareAndSet(false, true)) return
        thread(name = "uac-exit") {
            try {
                step("disconnect", disconnectMs) {
                    if (isConnected()) {
                        disconnect()
                        while (isConnected()) Thread.sleep(POLL_MS)
                    }
                }
                step("stop", stepMs, stop)
                step("proxy", stepMs, closeProxy)
            } finally {
                halt(0)
            }
        }
    }

    fun saveNow() {
        started.set(true)
        if (!quick.compareAndSet(false, true)) {
            saved.await(2 * quickStepMs, TimeUnit.MILLISECONDS)
            return
        }
        try {
            step("save", quickStepMs, flush)
            step("proxy", quickStepMs, closeProxy)
        } finally {
            saved.countDown()
        }
    }

    private fun step(name: String, limitMs: Long, block: () -> Unit) {
        val worker = thread(name = "uac-exit-$name", isDaemon = true) {
            try {
                block()
            } catch (_: InterruptedException) {
                // Out of time, reported below.
            } catch (error: Throwable) {
                Log.e(TAG, "Exit step $name failed", error)
            }
        }
        worker.join(limitMs)
        if (worker.isAlive) {
            Log.w(TAG, "Exit step $name took longer than $limitMs ms")
            worker.interrupt()
        }
    }

    private companion object {
        const val TAG = "Exit"
        const val POLL_MS = 50L
    }
}
