package com.uacspoofer.mobile.auto

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

internal data class MirrorRound(
    val connectMs: Int,
    val readMs: Int,
    val startWithinMs: Long,
) {
    companion object {
        val QUICK = MirrorRound(connectMs = 6_000, readMs = 10_000, startWithinMs = Long.MAX_VALUE)
        val PATIENT = MirrorRound(connectMs = 15_000, readMs = 20_000, startWithinMs = 40_000L)
    }
}

internal suspend fun <T : Any> firstFromMirrors(
    mirrors: List<String>,
    round: MirrorRound,
    now: () -> Long,
    fetch: suspend (url: String) -> T?,
): T? {
    val began = now()
    for (mirror in mirrors) {
        currentCoroutineContext().ensureActive()
        if (now() - began >= round.startWithinMs) break
        fetch(mirror)?.let { return it }
    }
    return null
}

internal suspend fun <T> withoutWaiting(block: () -> T): T {
    val request = CoroutineScope(Dispatchers.IO).async { block() }
    try {
        return request.await()
    } finally {
        request.cancel()
    }
}
