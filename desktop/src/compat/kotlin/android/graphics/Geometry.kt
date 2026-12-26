package android.graphics

import kotlin.math.max
import kotlin.math.min
import org.jetbrains.skia.Matrix33
import org.jetbrains.skia.Rect as SkRect

class Point(@JvmField var x: Int = 0, @JvmField var y: Int = 0)

class Rect(
    @JvmField var left: Int = 0,
    @JvmField var top: Int = 0,
    @JvmField var right: Int = 0,
    @JvmField var bottom: Int = 0,
) {
    fun width(): Int = right - left
    fun height(): Int = bottom - top
}

class RectF(
    @JvmField var left: Float = 0f,
    @JvmField var top: Float = 0f,
    @JvmField var right: Float = 0f,
    @JvmField var bottom: Float = 0f,
) {
    fun set(left: Float, top: Float, right: Float, bottom: Float) {
        this.left = left
        this.top = top
        this.right = right
        this.bottom = bottom
    }

    fun inset(dx: Float, dy: Float) = set(left + dx, top + dy, right - dx, bottom - dy)

    fun intersect(left: Float, top: Float, right: Float, bottom: Float): Boolean {
        if (this.left >= right || left >= this.right || this.top >= bottom || top >= this.bottom) return false
        set(max(this.left, left), max(this.top, top), min(this.right, right), min(this.bottom, bottom))
        return true
    }

    internal fun toSkia(): SkRect =
        SkRect.makeLTRB(min(left, right), min(top, bottom), max(left, right), max(top, bottom))
}

class Matrix {
    internal var skia: Matrix33 = Matrix33.IDENTITY
        private set

    fun setRotate(degrees: Float, px: Float, py: Float) {
        skia = Matrix33.makeRotate(degrees, px, py)
    }

    fun mapRect(rect: RectF): Boolean {
        val m = skia.mat
        val xs = FloatArray(4)
        val ys = FloatArray(4)
        for (corner in 0 until 4) {
            val x = if (corner and 1 == 0) rect.left else rect.right
            val y = if (corner and 2 == 0) rect.top else rect.bottom
            xs[corner] = m[0] * x + m[1] * y + m[2]
            ys[corner] = m[3] * x + m[4] * y + m[5]
        }
        rect.set(xs.min(), ys.min(), xs.max(), ys.max())
        return true
    }
}
