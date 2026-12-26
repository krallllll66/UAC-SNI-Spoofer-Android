package android.view

import android.content.res.Resources
import android.graphics.Point
import android.graphics.Rect

class WindowManager {
    val maximumWindowMetrics: WindowMetrics
        get() = Resources.getSystem().displayMetrics.let { WindowMetrics(Rect(0, 0, it.widthPixels, it.heightPixels)) }

    val defaultDisplay: Display get() = Display()
}

class WindowMetrics internal constructor(val bounds: Rect)

class Display internal constructor() {
    fun getRealSize(size: Point) {
        val metrics = Resources.getSystem().displayMetrics
        size.x = metrics.widthPixels
        size.y = metrics.heightPixels
    }
}
