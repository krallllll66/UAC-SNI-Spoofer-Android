package android.graphics.drawable

import android.content.Context

class Icon private constructor(val resId: Int) {
    companion object {
        @JvmStatic
        fun createWithResource(@Suppress("UNUSED_PARAMETER") context: Context, resId: Int): Icon = Icon(resId)
    }
}
