package android.widget

import android.content.Context
import com.uacspoofer.desktop.ui.ToastCenter

class Toast private constructor(private val text: String, private val duration: Int) {
    fun show() = ToastCenter.show(text, if (duration == LENGTH_LONG) 3_500L else 2_000L)

    companion object {
        const val LENGTH_SHORT = 0
        const val LENGTH_LONG = 1

        @JvmStatic
        fun makeText(@Suppress("UNUSED_PARAMETER") context: Context, text: CharSequence?, duration: Int): Toast =
            Toast(text?.toString().orEmpty(), duration)
    }
}
