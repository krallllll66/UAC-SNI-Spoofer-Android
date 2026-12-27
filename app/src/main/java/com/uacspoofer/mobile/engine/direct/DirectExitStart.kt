// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

internal const val EXIT_RECONNECT_WAIT_MS = 15_000L

internal suspend fun awaitOwnReconnect(
    running: () -> Boolean, alive: () -> Boolean, limitMs: Long = EXIT_RECONNECT_WAIT_MS, stepMs: Long = 250L,
): Boolean = withTimeoutOrNull(limitMs) {
    while (!running()) {
        if (!alive()) return@withTimeoutOrNull false
        delay(stepMs)
    }
    true
} == true

internal class MissedExitRetry(
    private val delayMs: Long = 60_000L,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) {
    private var job: Job? = null
    private var used = false

    @Synchronized fun missed(stillMissed: () -> Boolean, retry: () -> Unit) {
        if (used) return
        used = true
        job = scope.launch {
            delay(delayMs)
            if (stillMissed()) retry()
        }
    }

    @Synchronized fun reset() {
        job?.cancel()
        job = null
        used = false
    }
}

internal class DirectExitStart(
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) {
    class Ready(val port: Int, val country: String)

    private class Running(
        val provider: DirectExitProvider, val country: String, val route: Int, val port: Int,
        val result: Deferred<Result<String>>,
    )

    @Volatile private var running: Running? = null

    val onTheWay: Boolean get() = running != null

    suspend fun begin(settings: DirectEngineSettings, route: Int, port: Int, start: suspend () -> String) {
        cancel()
        running = Running(settings.exitProvider, settings.requestedCountry, route, port, scope.async { runCatching { start() } })
    }

    fun isFor(settings: DirectEngineSettings, route: Int): Boolean = running?.let {
        it.provider == settings.exitProvider && it.country == settings.requestedCountry && it.route == route
    } == true

    suspend fun await(limitMs: Long = Long.MAX_VALUE): Ready? {
        val current = running ?: throw IOException("No exit is starting")
        val result = try {
            withTimeoutOrNull(limitMs) { current.result.await() } ?: return null
        } catch (stopped: CancellationException) {
            currentCoroutineContext().ensureActive()
            throw IOException("The start of the exit was stopped", stopped)
        }
        val country = result.getOrElse { error ->
            if (running === current) running = null
            throw if (error is Exception && error !is CancellationException) error else IOException(error.message, error)
        }
        return Ready(current.port, country)
    }

    suspend fun join() { running?.result?.join() }

    fun taken() { running = null }

    suspend fun cancel() {
        val current = running ?: return
        running = null
        withContext(NonCancellable) { current.result.cancelAndJoin() }
    }
}
