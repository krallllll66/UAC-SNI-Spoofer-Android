package android.app

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import com.uacspoofer.desktop.runtime.DesktopNotification
import com.uacspoofer.desktop.runtime.DesktopRuntime
import java.util.concurrent.Executor
import java.util.function.Consumer

class Notification(val title: String, val text: String)

class NotificationChannel(val id: String, val name: CharSequence, val importance: Int) {
    var description: String? = null

    fun setShowBadge(show: Boolean) = Unit
}

class NotificationManager {
    fun createNotificationChannel(channel: NotificationChannel) = Unit

    fun notify(id: Int, notification: Notification) =
        DesktopRuntime.publish(DesktopNotification(id, notification.title, notification.text))

    fun cancel(id: Int) = DesktopRuntime.withdraw(id)

    companion object {
        const val IMPORTANCE_LOW = 2
    }
}

class PendingIntent private constructor(private val context: Context, private val intent: Intent, private val service: Boolean) {
    fun send() {
        if (service) context.startService(intent) else context.startActivity(intent)
    }

    companion object {
        const val FLAG_IMMUTABLE = 1 shl 26
        const val FLAG_UPDATE_CURRENT = 1 shl 27

        fun getActivity(context: Context, requestCode: Int, intent: Intent, flags: Int): PendingIntent =
            PendingIntent(context.applicationContext, intent, service = false)

        fun getService(context: Context, requestCode: Int, intent: Intent, flags: Int): PendingIntent =
            PendingIntent(context.applicationContext, intent, service = true)
    }
}

class ActivityManager {
    class MemoryInfo {
        @JvmField var availMem: Long = 0L
        @JvmField var totalMem: Long = 0L
        @JvmField var lowMemory: Boolean = false
    }

    class RunningAppProcessInfo {
        @JvmField var pid: Int = android.os.Process.myPid()
        @JvmField var processName: String = Application.getProcessName()
    }

    class AppTask {
        fun finishAndRemoveTask() = DesktopRuntime.requestClose()
    }

    val appTasks: List<AppTask> get() = listOf(AppTask())
    val runningAppProcesses: List<RunningAppProcessInfo>? get() = listOf(RunningAppProcessInfo())
    val isLowRamDevice: Boolean get() = false

    fun getMemoryInfo(out: MemoryInfo) {
        out.availMem = android.os.system.freeMemorySize
        out.totalMem = android.os.system.totalMemorySize
    }
}

class StatusBarManager {
    fun requestAddTileService(
        tile: ComponentName,
        label: CharSequence,
        icon: Icon,
        executor: Executor,
        result: Consumer<Int>,
    ) = executor.execute { result.accept(TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED) }

    companion object {
        const val TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED = 0
        const val TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED = 1
        const val TILE_ADD_REQUEST_RESULT_TILE_ADDED = 2
    }
}
