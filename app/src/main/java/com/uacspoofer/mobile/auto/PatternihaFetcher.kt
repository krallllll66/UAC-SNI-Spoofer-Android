package com.uacspoofer.mobile.auto

import android.net.Network
import android.os.SystemClock
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.GZIPInputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class ListPlan { USE_SAVED, USE_SAVED_AND_REFRESH, DOWNLOAD_OR_SAVED, DOWNLOAD }

internal fun listPlan(haveSaved: Boolean, fetchedAt: Long, now: Long): ListPlan = when {
    !haveSaved -> ListPlan.DOWNLOAD
    now - fetchedAt in 0..PatternihaFetcher.REFRESH_MS -> ListPlan.USE_SAVED
    now - fetchedAt in 0..PatternihaFetcher.USE_AT_ONCE_MS -> ListPlan.USE_SAVED_AND_REFRESH
    else -> ListPlan.DOWNLOAD_OR_SAVED
}

class PatternihaFetcher(
    private val store: AutoConfigStore,
    private val network: Network?,
    private val mirrors: List<String> = AutoConfigFeed.MIRRORS,
    private val builtIn: () -> String? = { null },
) {
    data class Result(val text: String, val source: String)

    suspend fun load(now: Long = System.currentTimeMillis()): Result? = withContext(Dispatchers.IO) {
        val cached = store.cachedList()
        when (listPlan(cached != null, store.listFetchedAt(), now)) {
            ListPlan.USE_SAVED -> Result(cached.orEmpty(), "cache")
            ListPlan.USE_SAVED_AND_REFRESH -> {
                refreshLater()
                Result(cached.orEmpty(), "stale-cache")
            }
            ListPlan.DOWNLOAD_OR_SAVED ->
                download(MirrorRound.QUICK, haveCache = true, now) ?: Result(cached.orEmpty(), "stale-cache")
            ListPlan.DOWNLOAD -> download(MirrorRound.QUICK, haveCache = false, now) ?: shipped()
        }
    }

    private fun refreshLater() {
        if (!REFRESHING.compareAndSet(false, true)) return
        REFRESH_SCOPE.launch {
            try {
                delay(REFRESH_DELAY_MS)
                download(MirrorRound.QUICK, haveCache = true, System.currentTimeMillis())
            } catch (_: Exception) {
            } finally {
                REFRESHING.set(false)
            }
        }
    }

    suspend fun loadPatiently(now: Long = System.currentTimeMillis()): Result? = withContext(Dispatchers.IO) {
        download(MirrorRound.PATIENT, haveCache = false, now)
    }

    private suspend fun download(round: MirrorRound, haveCache: Boolean, now: Long): Result? =
        firstFromMirrors(mirrors, round, SystemClock::elapsedRealtime) { url ->
            try {
                withoutWaiting { fetch(url, haveCache, now, round) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                log("Freeport alive list fetch failed via ${host(url)}: ${error.message}")
                null
            }
        }

    fun shipped(): Result? = builtIn()?.takeIf(String::isNotBlank)?.let { Result(it, BUILT_IN) }

    private fun fetch(url: String, haveCache: Boolean, now: Long, round: MirrorRound): Result? {
        val connection = (network?.openConnection(URL(url)) ?: URL(url).openConnection()) as HttpURLConnection
        try {
            connection.connectTimeout = round.connectMs
            connection.readTimeout = round.readMs
            connection.setRequestProperty("Accept-Encoding", "gzip")
            connection.instanceFollowRedirects = true
            connection.setRequestProperty("User-Agent", "UAC-SNI-Spoofer-Android/Auto")
            connection.setRequestProperty(
                "Accept",
                if (url == AutoConfigFeed.API_URL) "application/vnd.github.raw" else "text/plain,*/*",
            )
            if (haveCache) store.listEtag(url)?.let { connection.setRequestProperty("If-None-Match", it) }
            val code = connection.responseCode
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED && haveCache) {
                store.touchList(now)
                log("Freeport alive list unchanged (304) via ${host(url)}")
                return store.cachedList()?.let { Result(it, "304 ${host(url)}") }
            }
            check(code in 200..299) { "HTTP $code" }
            val zipped = connection.contentEncoding.equals("gzip", ignoreCase = true)
            val text = connection.inputStream.let { if (zipped) GZIPInputStream(it) else it }.use { input ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    check(out.size() + n <= MAX_BYTES) { "list too large" }
                    out.write(buffer, 0, n)
                }
                out.toString(Charsets.UTF_8.name())
            }
            check(PatternihaList.parse(text).isNotEmpty()) { "no usable configs in list" }
            store.saveList(text, url, connection.getHeaderField("ETag"), now)
            log("Freeport alive list fetched via ${host(url)} (${text.length} chars)")
            return Result(text, host(url))
        } finally {
            connection.disconnect()
        }
    }

    private fun host(url: String) = url.substringAfter("//").substringBefore('/')

    private fun log(message: String) = runCatching { AppLogRepository.info(LogSource.ADAPTIVE, message) }

    companion object {
        const val BUILT_IN = "built-in"
        const val REFRESH_MS = 3L * 60 * 60 * 1000
        const val USE_AT_ONCE_MS = 3L * 24 * 60 * 60 * 1000
        private const val REFRESH_DELAY_MS = 15_000L
        private val REFRESHING = AtomicBoolean(false)
        private val REFRESH_SCOPE = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private const val MAX_BYTES = 8 * 1024 * 1024
    }
}