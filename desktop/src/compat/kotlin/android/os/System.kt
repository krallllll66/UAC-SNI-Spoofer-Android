package android.os

import android.util.Log
import com.sun.jna.platform.win32.Advapi32Util
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.WinReg
import com.uacspoofer.desktop.runtime.ServiceHost
import java.lang.management.ManagementFactory

object SystemClock {
    private val base = Kernel32.INSTANCE.GetTickCount64() * 1_000_000L - System.nanoTime()

    @JvmStatic
    fun elapsedRealtimeNanos(): Long = base + System.nanoTime()

    @JvmStatic
    fun elapsedRealtime(): Long = elapsedRealtimeNanos() / 1_000_000L

    @JvmStatic
    fun uptimeMillis(): Long = elapsedRealtime()

    @JvmStatic
    fun sleep(ms: Long) = Thread.sleep(ms)
}

object Build {
    @JvmField val MANUFACTURER: String = bios("SystemManufacturer") ?: "PC"
    @JvmField val MODEL: String = bios("SystemProductName") ?: "Windows PC"
    @JvmField val SUPPORTED_ABIS: Array<String> = arrayOf("x86_64")
    @JvmField val SUPPORTED_64_BIT_ABIS: Array<String> = arrayOf("x86_64")

    object VERSION {
        const val SDK_INT = 35
        @JvmField val RELEASE: String = "${System.getProperty("os.name")} ${windowsBuild()}".trim()
    }

    object VERSION_CODES {
        const val O = 26
        const val P = 28
        const val Q = 29
        const val R = 30
        const val S = 31
        const val TIRAMISU = 33
        const val UPSIDE_DOWN_CAKE = 34
    }

    private fun bios(name: String) = registry("HARDWARE\\DESCRIPTION\\System\\BIOS", name)

    private fun windowsBuild() =
        registry("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber").orEmpty()

    private fun registry(path: String, name: String): String? = runCatching {
        Advapi32Util.registryGetStringValue(WinReg.HKEY_LOCAL_MACHINE, path, name).trim().ifEmpty { null }
    }.getOrNull()
}

object Process {
    const val THREAD_PRIORITY_BACKGROUND = 10
    const val THREAD_PRIORITY_FOREGROUND = -2

    private const val APP_UID = 10_000

    @JvmStatic
    fun myUid(): Int = APP_UID

    @JvmStatic
    fun myPid(): Int = ProcessHandle.current().pid().toInt()

    @JvmStatic
    fun killProcess(pid: Int) {
        if (pid != myPid()) return
        if (ServiceHost.isDestroyingService) {
            Log.i("Process", "Service ended; the app keeps running")
            return
        }
        Runtime.getRuntime().halt(1)
    }

    @JvmStatic
    fun setThreadPriority(priority: Int) {
        Thread.currentThread().priority = when {
            priority >= THREAD_PRIORITY_BACKGROUND -> Thread.MIN_PRIORITY + 1
            priority > 0 -> Thread.NORM_PRIORITY - 1
            priority == 0 -> Thread.NORM_PRIORITY
            else -> Thread.NORM_PRIORITY + 1
        }
    }

    @JvmStatic
    fun getElapsedCpuTime(): Long = system.processCpuTime / 1_000_000L
}

class PowerManager {
    val isInteractive: Boolean get() = true
    val isPowerSaveMode: Boolean get() = false
}

object Debug {
    class MemoryInfo {
        @JvmField var dalvikPss: Int = 0
        @JvmField var nativePss: Int = 0
        @JvmField var otherPss: Int = 0
        val totalPss: Int get() = dalvikPss + nativePss + otherPss

        fun getMemoryStat(name: String): String? = null
    }

    @JvmStatic
    fun getNativeHeapAllocatedSize(): Long =
        (system.committedVirtualMemorySize - Runtime.getRuntime().totalMemory()).coerceAtLeast(0L)

    @JvmStatic
    fun getMemoryInfo(info: MemoryInfo) {
        info.dalvikPss = (Runtime.getRuntime().totalMemory() / 1024L).toInt()
        info.nativePss = (getNativeHeapAllocatedSize() / 1024L).toInt()
        info.otherPss = 0
    }
}

internal val system: com.sun.management.OperatingSystemMXBean by lazy {
    ManagementFactory.getOperatingSystemMXBean() as com.sun.management.OperatingSystemMXBean
}
