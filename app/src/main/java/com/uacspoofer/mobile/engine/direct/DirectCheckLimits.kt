// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct

internal data class DirectCheckLimit(val httpsMs: Int, val dnsMs: Int, val dnsTotalMs: Long)

internal class DirectCheckLimits(
    private val firstMs: Int = 4_000,
    private val grows: Boolean = true,
    private val dnsExtraMs: Long = 3_000L,
) {
    private var learnedMs = firstMs
    private var failedRounds = 0

    @Synchronized
    fun next(): DirectCheckLimit {
        val grown = if (grows) minOf(firstMs * (failedRounds + 1), LONGEST_MS) else firstMs
        val limit = maxOf(learnedMs, grown)
        return DirectCheckLimit(limit, limit, limit + dnsExtraMs)
    }

    @Synchronized
    fun finished(ok: Boolean, httpsLatencyMs: Long?) {
        failedRounds = if (ok) 0 else failedRounds + 1
        httpsLatencyMs?.let { learnedMs = (it * 3).coerceIn(SHORTEST_MS.toLong(), LONGEST_MS.toLong()).toInt() }
    }

    @Synchronized
    fun restart() { failedRounds = 0 }

    private companion object {
        const val SHORTEST_MS = 4_000
        const val LONGEST_MS = 12_000
    }
}
