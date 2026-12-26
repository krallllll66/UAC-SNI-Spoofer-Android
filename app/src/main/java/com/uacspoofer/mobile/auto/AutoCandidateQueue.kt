package com.uacspoofer.mobile.auto

import com.uacspoofer.mobile.profiles.DirectCompatProfileParser
import com.uacspoofer.mobile.profiles.ProfileUriParser

internal object AutoCandidateQueue {
    fun key(uri: String): String = Integer.toHexString(uri.substringBefore('#').hashCode())

    fun isUsable(uri: String): Boolean =
        runCatching { DirectCompatProfileParser.parse(ProfileUriParser.parse(uri)) != null }.getOrDefault(false)

    fun next(usable: List<AutoCandidate>, worked: List<String>, tried: List<String>, limit: Int): List<AutoCandidate> {
        val workedAt = worked.withIndex().associate { (index, uri) -> key(uri) to index }
        val triedAt = tried.withIndex().associate { (index, key) -> key to index }
        return usable.distinctBy { key(it.uri) }
            .sortedWith(
                compareBy(
                    { workedAt[key(it.uri)] ?: Int.MAX_VALUE },
                    { triedAt[key(it.uri)] ?: -1 },
                ),
            )
            .take(limit)
    }

    fun remember(tried: List<String>, failed: List<String>, passed: List<String>): List<String> {
        val failedKeys = failed.map(::key).distinct()
        val gone = failedKeys.toSet() + passed.map(::key)
        return (tried.filter { it !in gone } + failedKeys).takeLast(MAX_REMEMBERED)
    }

    private const val MAX_REMEMBERED = 3_000
}

internal data class AutoTry(val uri: String, val patient: Boolean, val last: Boolean)

internal fun savedServerTries(uris: List<String>): List<AutoTry> =
    uris.mapIndexed { i, uri -> AutoTry(uri, patient = false, last = i > 0) } +
        uris.take(1).map { AutoTry(it, patient = true, last = true) }
