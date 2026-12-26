package go

import android.content.Context

object Seq {
    @Volatile internal var context: Context? = null
        private set

    @JvmStatic
    fun setContext(context: Context) {
        this.context = context.applicationContext
    }

    @JvmStatic
    fun touch() = Unit
}