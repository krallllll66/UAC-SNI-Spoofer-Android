package com.uacspoofer.mobile.update

import android.content.Context
import com.sun.jna.platform.win32.KnownFolders
import com.sun.jna.platform.win32.Shell32Util
import com.uacspoofer.desktop.runtime.Explorer
import com.uacspoofer.desktop.runtime.SafeFiles
import com.uacspoofer.mobile.BuildConfig
import java.io.File
import java.net.HttpURLConnection
import kotlin.math.max
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal data class AppRelease(
    val version: String,
    val tagName: String,
    val title: String,
    val notes: String,
    val apkName: String,
    val apkUrl: String,
    val releaseUrl: String,
    val size: Long = 0L,
    val sha256: String = "",
)

internal sealed interface UpdateCheckResult {
    data object Current : UpdateCheckResult
    data class Available(val release: AppRelease) : UpdateCheckResult
}

internal sealed interface UpdateUiState {
    data object Idle : UpdateUiState
    data object Checking : UpdateUiState
    data object UpToDate : UpdateUiState
    data class Available(val release: AppRelease) : UpdateUiState
    data class Downloading(val release: AppRelease, val progress: Int?) : UpdateUiState
    data class Ready(val release: AppRelease, val fileName: String) : UpdateUiState
    data class Error(val message: String, val release: AppRelease? = null) : UpdateUiState
}

internal class AppUpdateManager(private val context: Context) {
    suspend fun checkForUpdate(): UpdateCheckResult = withContext(Dispatchers.IO) {
        val json = firstWorkingRoute(openers()) { open ->
            val connection = open(LATEST_RELEASE_API).apply {
                setRequestProperty("Accept", "application/vnd.github+json")
            }
            try {
                val status = connection.responseCode
                if (status != HttpURLConnection.HTTP_OK) error("GitHub Releases returned HTTP $status")
                connection.inputStream.bufferedReader().use { it.readText() }
            } finally {
                connection.disconnect()
            }
        }
        val release = parseWindowsRelease(json)
        if (release != null && isVersionNewer(release.version, BuildConfig.VERSION_NAME)) {
            UpdateCheckResult.Available(release)
        } else {
            UpdateCheckResult.Current
        }
    }

    suspend fun downloadUpdate(release: AppRelease, onProgress: (Int?) -> Unit): String {
        val folder = File(Shell32Util.getKnownFolderPath(KnownFolders.FOLDERID_Downloads))
        val file = downloadUpdateTo(folder, release, onProgress, routes = openers())
        Explorer.show(file)
        return file.name
    }

    private fun openers(): List<UpdateOpener> = currentUpdateRoutes(context).map { route ->
        { address: String -> openUpdateConnection(address, route, USER_AGENT) }
    }

    companion object {
        internal const val REPOSITORY_URL = "https://github.com/Floxu1/UAC-SNI-Spoofer-Android"
        internal const val RELEASES_URL = "$REPOSITORY_URL/releases"
        private const val LATEST_RELEASE_API = "https://api.github.com/repos/Floxu1/UAC-SNI-Spoofer-Android/releases/latest"
        private val USER_AGENT = "UAC-SNI-Spoofer-Windows/${BuildConfig.VERSION_NAME}"

        internal fun open(address: String): HttpURLConnection =
            openUpdateConnection(address, UpdateRoute.DIRECT, USER_AGENT)
    }
}

internal fun parseWindowsRelease(jsonText: String): AppRelease? {
    val root = JSONObject(jsonText)
    val tagName = root.getString("tag_name")
    val version = extractVersion(tagName)
        ?: extractVersion(root.optString("name"))
        ?: error("The latest release has no readable version")
    val assets = root.getJSONArray("assets").let { list -> (0 until list.length()).map(list::getJSONObject) }
    val file = WINDOWS_FILE_TYPES.firstNotNullOfOrNull { type ->
        assets.firstOrNull { it.optString("name").equals("UAC-$version-windows-x64.$type", ignoreCase = true) }
    } ?: return null
    return AppRelease(
        version = version,
        tagName = tagName,
        title = root.optString("name").ifBlank { "UAC SNI Spoofer $version" },
        notes = root.optString("body"),
        apkName = file.getString("name"),
        apkUrl = file.getString("browser_download_url"),
        releaseUrl = root.getString("html_url"),
        size = file.optLong("size"),
        sha256 = file.optString("digest").takeIf { it.startsWith("sha256:") }?.removePrefix("sha256:").orEmpty(),
    )
}

private val WINDOWS_FILE_TYPES = listOf("msi", "exe", "zip")

private val SAVED_PART = Regex("UAC-.+-windows-x64\\.(msi|exe|zip)\\.part(\\.info)?", RegexOption.IGNORE_CASE)

internal suspend fun downloadUpdateTo(
    folder: File,
    release: AppRelease,
    onProgress: (Int?) -> Unit,
    open: (String) -> HttpURLConnection = AppUpdateManager::open,
    routes: List<(String) -> HttpURLConnection> = listOf(open),
    pauseMs: (Int) -> Long = ::updateRetryPauseMs,
): File = withContext(Dispatchers.IO) {
    require(release.apkUrl.startsWith("https://", ignoreCase = true)) { "The release file does not use HTTPS" }
    folder.mkdirs()
    val target = File(folder, release.apkName)
    val partial = File(folder, "${release.apkName}.part")
    // The part of an older version is of no use any more.
    folder.listFiles()
        ?.filter { SAVED_PART.matches(it.name) && !it.name.startsWith(partial.name, ignoreCase = true) }
        ?.forEach { it.delete() }
    suspend fun report(progress: Int?) = withContext(Dispatchers.Main.immediate) { onProgress(progress) }

    report(0)
    val checkAndMove: suspend () -> Unit = {
        try {
            check(release.sha256.isEmpty() || sha256Of(partial).equals(release.sha256, ignoreCase = true)) {
                "Downloaded file is damaged"
            }
            SafeFiles.move(partial, target)
        } finally {
            discardPartial(partial)
        }
    }
    downloadWithResume(release.apkUrl, partial, release.size, routes, pauseMs, whenComplete = checkAndMove) { report(it) }
    target
}

internal fun isVersionNewer(candidate: String, current: String): Boolean {
    val candidateParts = versionParts(candidate)
    val currentParts = versionParts(current)
    if (candidateParts.isEmpty() || currentParts.isEmpty()) return false
    for (index in 0 until max(candidateParts.size, currentParts.size)) {
        val candidatePart = candidateParts.getOrElse(index) { 0 }
        val currentPart = currentParts.getOrElse(index) { 0 }
        if (candidatePart != currentPart) return candidatePart > currentPart
    }
    return false
}

private fun versionParts(raw: String): List<Int> =
    extractVersion(raw)?.split('.')?.mapNotNull(String::toIntOrNull).orEmpty()

private fun extractVersion(raw: String): String? =
    Regex("\\d+(?:\\.\\d+)+").find(raw)?.value
