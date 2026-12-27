package android.content.pm

import android.content.Intent
import com.uacspoofer.mobile.BuildConfig

class ApplicationInfo {
    @JvmField var packageName: String = BuildConfig.APPLICATION_ID
    @JvmField var processName: String? = BuildConfig.APPLICATION_ID
    @JvmField var uid: Int = 0
    @JvmField var dataDir: String = ""
    @JvmField var nativeLibraryDir: String? = null

    @JvmField var sourceDir: String = ""
    @JvmField var splitSourceDirs: Array<String>? = null
}

class PackageInfo {
    @JvmField var packageName: String = BuildConfig.APPLICATION_ID
    @JvmField var versionName: String? = BuildConfig.VERSION_NAME
    @JvmField var versionCode: Int = BuildConfig.VERSION_CODE
    val longVersionCode: Long get() = versionCode.toLong()
}

class ActivityInfo {
    @JvmField var packageName: String = ""
}

class ResolveInfo {
    @JvmField var activityInfo: ActivityInfo? = null

    fun loadLabel(manager: PackageManager): CharSequence = activityInfo?.packageName.orEmpty()
}

object ServiceInfo {
    const val FOREGROUND_SERVICE_TYPE_DATA_SYNC = 1
    const val FOREGROUND_SERVICE_TYPE_SPECIAL_USE = 1 shl 30
}

class PackageManager {
    class NameNotFoundException(name: String) : Exception(name)

    class PackageInfoFlags private constructor() {
        companion object {
            fun of(value: Long): PackageInfoFlags = PackageInfoFlags()
        }
    }

    class ResolveInfoFlags private constructor() {
        companion object {
            fun of(value: Long): ResolveInfoFlags = ResolveInfoFlags()
        }
    }

    fun getPackageInfo(packageName: String, flags: Int): PackageInfo {
        if (packageName != BuildConfig.APPLICATION_ID) throw NameNotFoundException(packageName)
        return PackageInfo()
    }

    fun getPackageInfo(packageName: String, flags: PackageInfoFlags): PackageInfo = getPackageInfo(packageName, 0)

    fun queryIntentActivities(intent: Intent, flags: Int): List<ResolveInfo> = emptyList()

    fun queryIntentActivities(intent: Intent, flags: ResolveInfoFlags): List<ResolveInfo> = emptyList()

    fun hasSystemFeature(name: String): Boolean = false

    companion object {
        const val PERMISSION_GRANTED = 0
        const val PERMISSION_DENIED = -1
        const val MATCH_ALL = 0x00020000
        const val FEATURE_LEANBACK = "android.software.leanback"
    }
}
