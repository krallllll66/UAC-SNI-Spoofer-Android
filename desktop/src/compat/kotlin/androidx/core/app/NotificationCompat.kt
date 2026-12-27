package androidx.core.app

import android.app.Notification
import android.app.PendingIntent
import android.content.Context

class NotificationCompat {
    class Builder(context: Context, channelId: String) {
        private var title = ""
        private var text = ""

        fun setContentTitle(value: CharSequence?): Builder = apply { title = value?.toString().orEmpty() }
        fun setContentText(value: CharSequence?): Builder = apply { text = value?.toString().orEmpty() }
        fun setSmallIcon(icon: Int): Builder = this
        fun setContentIntent(intent: PendingIntent?): Builder = this
        fun setColor(argb: Int): Builder = this
        fun setPriority(priority: Int): Builder = this
        fun setVisibility(visibility: Int): Builder = this
        fun setCategory(category: String?): Builder = this
        fun setOngoing(ongoing: Boolean): Builder = this
        fun setAutoCancel(autoCancel: Boolean): Builder = this
        fun setOnlyAlertOnce(once: Boolean): Builder = this
        fun setProgress(max: Int, progress: Int, indeterminate: Boolean): Builder = this
        fun setSilent(silent: Boolean): Builder = this
        fun setShowWhen(show: Boolean): Builder = this
        fun setUsesChronometer(use: Boolean): Builder = this
        fun setWhen(time: Long): Builder = this
        fun addAction(icon: Int, title: CharSequence?, intent: PendingIntent?): Builder = this
        fun build(): Notification = Notification(title, text)
    }

    companion object {
        const val PRIORITY_LOW = -1
        const val VISIBILITY_PRIVATE = 0
        const val CATEGORY_PROGRESS = "progress"
        const val CATEGORY_SERVICE = "service"
    }
}
