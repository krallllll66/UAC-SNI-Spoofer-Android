package com.uacspoofer.mobile.update

import android.content.Context
import com.uacspoofer.mobile.core.ConnectionState
import com.uacspoofer.mobile.core.ConnectionStateStore
import com.uacspoofer.mobile.vpn.LivePing
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.InputStream
import java.util.concurrent.ConcurrentHashMap

internal data class UpdateRoute(val socksHost: String? = null, val socksPort: Int = 0) {
    val direct: Boolean get() = socksHost == null

    companion object {
        val DIRECT = UpdateRoute()
    }
}

internal typealias UpdateOpener = (String) -> HttpURLConnection

internal const val UPDATE_CONNECT_MS = 15_000

internal const val UPDATE_IDLE_MS = 30_000

internal const val UPDATE_FAILED_TRIES = 3

internal fun updateRouteOrder(connected: Boolean, socksHost: String?, socksPort: Int): List<UpdateRoute> {
    if (!connected || socksHost == null || socksPort !in 1..65_535) return listOf(UpdateRoute.DIRECT)
    val host = socksHost.trim().takeUnless { it.isEmpty() || it == "0.0.0.0" || it == "::" } ?: "127.0.0.1"
    return listOf(UpdateRoute(host, socksPort), UpdateRoute.DIRECT)
}

internal fun currentUpdateRoutes(context: Context): List<UpdateRoute> = runCatching {
    if (ConnectionStateStore.state.value != ConnectionState.CONNECTED) return@runCatching listOf(UpdateRoute.DIRECT)
    val endpoint = LivePing.socksEndpoint(context)
    updateRouteOrder(true, endpoint.first, endpoint.second)
}.getOrDefault(listOf(UpdateRoute.DIRECT))

internal fun openUpdateConnection(address: String, route: UpdateRoute, userAgent: String): HttpURLConnection {
    val url = URL(address)
    val connection = route.socksHost
        ?.let { url.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress(it, route.socksPort))) }
        ?: url.openConnection()
    return (connection as HttpURLConnection).apply {
        connectTimeout = UPDATE_CONNECT_MS
        readTimeout = UPDATE_IDLE_MS
        setRequestProperty("User-Agent", userAgent)
    }
}

internal fun <T> firstWorkingRoute(routes: List<UpdateOpener>, use: (UpdateOpener) -> T): T {
    var earlier: Exception? = null
    for ((index, open) in routes.withIndex()) {
        try {
            return use(open)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failed: Exception) {
            if (index == routes.lastIndex) {
                earlier?.let(failed::addSuppressed)
                throw failed
            }
            if (earlier == null) earlier = failed
        }
    }
    throw IllegalStateException("No way to the update server")
}

internal class UpdateHttpException(val status: Int) : IllegalStateException("Download failed (HTTP $status)") {
    val lasting: Boolean get() = status in 400..499 && status != 408 && status != 429
}

internal fun updateRetryPauseMs(failedTries: Int): Long = when {
    failedTries <= 0 -> 300L
    else -> (500L * failedTries).coerceAtMost(2_000L)
}

internal fun updateValidator(etag: String?, lastModified: String?): String? =
    etag?.trim()?.takeIf { it.isNotEmpty() && !it.startsWith("W/") }
        ?: lastModified?.trim()?.takeIf { it.isNotEmpty() }

internal fun updateInfoFile(partial: File) = File(partial.path + ".info")

internal fun discardPartial(partial: File) {
    updateInfoFile(partial).delete()
    partial.delete()
}

internal fun sha256Of(file: File): String = file.inputStream().use { input: InputStream -> sha256Of(input) }

internal fun sha256Of(input: InputStream): String {
    val digest = MessageDigest.getInstance("SHA-256")
    val buffer = ByteArray(64 * 1024)
    while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        digest.update(buffer, 0, count)
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

internal const val UPDATE_MAX_TRIES = 40

private val updateLocks = ConcurrentHashMap<String, Mutex>()

internal suspend fun downloadWithResume(
    url: String,
    partial: File,
    expectedSize: Long,
    routes: List<UpdateOpener>,
    pauseMs: (Int) -> Long = ::updateRetryPauseMs,
    maxFailedTries: Int = UPDATE_FAILED_TRIES,
    whenComplete: suspend () -> Unit = {},
    onProgress: suspend (Int?) -> Unit,
) {
    require(routes.isNotEmpty()) { "No way to the update server" }
    updateLocks.getOrPut(partial.absolutePath) { Mutex() }.withLock {
        downloadLocked(url, partial, expectedSize, routes, pauseMs, maxFailedTries, onProgress)
        whenComplete()
    }
}

private suspend fun downloadLocked(
    url: String,
    partial: File,
    expectedSize: Long,
    routes: List<UpdateOpener>,
    pauseMs: (Int) -> Long,
    maxFailedTries: Int,
    onProgress: suspend (Int?) -> Unit,
) {
    val dead = BooleanArray(routes.size)
    var route = 0
    var failures = 0
    var tries = 0
    var best = resumableLength(partial)
    try {
        while (true) {
            currentCoroutineContext().ensureActive()
            try {
                val total = downloadOnce(url, partial, expectedSize, routes[route], onProgress)
                val onDisk = partial.length()
                if (total > 0L && onDisk != total) {
                    discardPartial(partial)
                    throw IOException("The saved file has $onDisk bytes instead of $total")
                }
                return
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failed: Exception) {
                tries++
                val length = resumableLength(partial)
                val further = length > best
                best = length
                if (further) {
                    failures = 0
                    if (tries >= UPDATE_MAX_TRIES) throw failed
                } else {
                    failures++
                    if (failed is UpdateHttpException && failed.lasting) dead[route] = true
                    val next = (1..routes.size).map { (route + it) % routes.size }.firstOrNull { !dead[it] }
                    if (next == null || failures >= maxFailedTries + routes.size - 1 || tries >= UPDATE_MAX_TRIES) throw failed
                    route = next
                }
            }
            delay(pauseMs(failures))
        }
    } catch (ended: Throwable) {
        if (!updateInfoFile(partial).isFile) partial.delete()
        throw ended
    }
}

private fun resumableLength(partial: File): Long =
    if (updateInfoFile(partial).isFile && partial.isFile) partial.length() else 0L

private val CONTENT_RANGE = Regex("bytes\\s+(\\d+)-(\\d+)/(\\d+|\\*)")
private const val HTTP_RANGE_NOT_SATISFIABLE = 416

private suspend fun downloadOnce(
    url: String,
    partial: File,
    expectedSize: Long,
    open: UpdateOpener,
    onProgress: suspend (Int?) -> Unit,
): Long {
    val info = updateInfoFile(partial)
    val validator = runCatching { info.readText().trim() }.getOrNull()?.takeIf { it.isNotEmpty() }
    var have = if (validator != null) resumableLength(partial) else 0L
    if (expectedSize > 0L && have > expectedSize) have = 0L
    if (have > 0L && have == expectedSize) return expectedSize

    val connection = open(url)
    try {
        // The length has to be the length of the file itself.
        connection.setRequestProperty("Accept-Encoding", "identity")
        if (have > 0L && validator != null) {
            connection.setRequestProperty("Range", "bytes=$have-")
            connection.setRequestProperty("If-Range", validator)
        }
        val status = connection.responseCode
        val range = CONTENT_RANGE.find(connection.getHeaderField("Content-Range").orEmpty())?.groupValues
        when (status) {
            HttpURLConnection.HTTP_PARTIAL -> if (have == 0L || range?.get(1)?.toLongOrNull() != have) {
                discardPartial(partial)
                throw IOException("The server sent another part of the file")
            }
            HttpURLConnection.HTTP_OK -> {
                have = 0L
                discardPartial(partial)
                partial.parentFile?.mkdirs()
                updateValidator(connection.getHeaderField("ETag"), connection.getHeaderField("Last-Modified"))
                    ?.let { info.writeText(it) }
            }
            HTTP_RANGE_NOT_SATISFIABLE -> {
                discardPartial(partial)
                throw IOException("The saved part does not fit the file on the server")
            }
            else -> throw UpdateHttpException(status)
        }
        val total = when {
            expectedSize > 0L -> expectedSize
            status == HttpURLConnection.HTTP_PARTIAL -> range?.get(3)?.toLongOrNull() ?: -1L
            else -> connection.contentLengthLong
        }
        fun percent(written: Long): Int? = if (total > 0L) (written * 100L / total).toInt().coerceIn(0, 100) else null

        var written = have
        var shown = percent(written)
        onProgress(shown)
        connection.inputStream.use { input ->
            FileOutputStream(partial, have > 0L).use { output ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val count = input.read(buffer)
                    if (count < 0) break
                    output.write(buffer, 0, count)
                    written += count
                    check(total <= 0L || written <= total) { "The file is larger than the release states" }
                    val progress = percent(written)
                    if (progress != shown) {
                        shown = progress
                        onProgress(progress)
                    }
                }
                output.fd.sync()
            }
        }
        check(total <= 0L || written == total) { "Download is incomplete ($written of $total bytes)" }
        return total
    } finally {
        connection.disconnect()
    }
}
