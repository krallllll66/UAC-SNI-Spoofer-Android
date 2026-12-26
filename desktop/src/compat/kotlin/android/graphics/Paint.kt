package android.graphics

import org.jetbrains.skia.BlendMode
import org.jetbrains.skia.FilterBlurMode
import org.jetbrains.skia.MaskFilter as SkMaskFilter
import org.jetbrains.skia.Paint as SkPaint
import org.jetbrains.skia.PaintMode
import org.jetbrains.skia.PaintStrokeCap
import org.jetbrains.skia.PaintStrokeJoin

object Color {
    const val TRANSPARENT: Int = 0
    const val WHITE: Int = -0x1

    @JvmStatic
    fun argb(alpha: Int, red: Int, green: Int, blue: Int): Int =
        (alpha shl 24) or (red shl 16) or (green shl 8) or blue
}

class PorterDuff private constructor() {
    enum class Mode(internal val skia: BlendMode) {
        ADD(BlendMode.PLUS),
        DST_IN(BlendMode.DST_IN),
    }
}

class PorterDuffXfermode(internal val mode: PorterDuff.Mode)

internal fun blurSigma(radius: Float): Float = if (radius > 0f) 0.57735f * radius + 0.5f else 0f

class BlurMaskFilter(radius: Float, style: Blur) {
    enum class Blur(internal val skia: FilterBlurMode) { NORMAL(FilterBlurMode.NORMAL) }

    internal val skia: SkMaskFilter = SkMaskFilter.makeBlur(style.skia, blurSigma(radius), true)
}

class Paint(flags: Int = 0) {
    enum class Style(internal val skia: PaintMode) { FILL(PaintMode.FILL), STROKE(PaintMode.STROKE) }
    enum class Cap(internal val skia: PaintStrokeCap) { ROUND(PaintStrokeCap.ROUND) }
    enum class Join(internal val skia: PaintStrokeJoin) { ROUND(PaintStrokeJoin.ROUND) }

    private val skia = SkPaint().apply { isAntiAlias = flags and ANTI_ALIAS_FLAG != 0 }

    constructor(source: Paint) : this() {
        skia.isAntiAlias = source.skia.isAntiAlias
        skia.color = source.skia.color
        style = source.style
        strokeWidth = source.strokeWidth
        source.strokeCap?.let { strokeCap = it }
        source.strokeJoin?.let { strokeJoin = it }
        isDither = source.isDither
        isFilterBitmap = source.isFilterBitmap
        xfermode = source.xfermode
        maskFilter = source.maskFilter
        shader = source.shader
    }

    var style: Style = Style.FILL
        set(value) { field = value; skia.mode = value.skia }
    var strokeWidth: Float
        get() = skia.strokeWidth
        set(value) { skia.strokeWidth = value }
    var strokeCap: Cap? = null
        set(value) { field = value; skia.strokeCap = value?.skia ?: PaintStrokeCap.BUTT }
    var strokeJoin: Join? = null
        set(value) { field = value; skia.strokeJoin = value?.skia ?: PaintStrokeJoin.MITER }
    var isDither: Boolean
        get() = skia.isDither
        set(value) { skia.isDither = value }
    var isFilterBitmap: Boolean = false
    var color: Int
        get() = skia.color
        set(value) { skia.color = value }
    var alpha: Int
        get() = skia.alpha
        set(value) { skia.alpha = value }
    var xfermode: PorterDuffXfermode? = null
        set(value) { field = value; skia.blendMode = value?.mode?.skia ?: BlendMode.SRC_OVER }
    var maskFilter: BlurMaskFilter? = null
        set(value) { field = value; skia.maskFilter = value?.skia }
    var shader: Shader? = null

    internal fun forDrawing(): SkPaint = skia.also { it.shader = shader?.forDrawing() }

    companion object {
        const val ANTI_ALIAS_FLAG = 0x01
    }
}
