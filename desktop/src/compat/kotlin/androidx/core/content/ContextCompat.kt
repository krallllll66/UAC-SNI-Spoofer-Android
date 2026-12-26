package androidx.core.content

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.Uri
import java.io.File
import java.util.concurrent.Executor

object ContextCompat {
    const val RECEIVER_EXPORTED = 2
    const val RECEIVER_NOT_EXPORTED = 4

    fun startForegroundService(context: Context, intent: Intent) {
        context.startForegroundService(intent)
    }

    fun registerReceiver(context: Context, receiver: BroadcastReceiver, filter: IntentFilter, flags: Int): Intent? =
        context.registerReceiver(receiver, filter)

    fun getColor(context: Context, id: Int): Int = context.getColor(id)

    fun getMainExecutor(context: Context): Executor = context.mainExecutor

    fun checkSelfPermission(context: Context, permission: String): Int = PackageManager.PERMISSION_GRANTED
}

open class FileProvider {
    companion object {
        fun getUriForFile(context: Context, authority: String, file: File): Uri = Uri.fromFile(file)

        fun getUriForFile(context: Context, authority: String, file: File, displayName: String): Uri =
            Uri.fromFile(file)
    }
}
