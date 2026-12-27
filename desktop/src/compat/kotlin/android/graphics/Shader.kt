package android.graphics

import org.jetbrains.skia.FilterMipmap
import org.jetbrains.skia.FilterMode
import org.jetbrains.skia.FilterTileMode
import org.jetbrains.skia.GradientStyle
import org.jetbrains.skia.ImageFilter
import org.jetbrains.skia.Matrix33
import org.jetbrains.skia.MipmapMode
import org.jetbrains.skia.Shader as SkShader

abstract class Shader {
    enum class TileMode(internal val skia: FilterTileMode) {
        CLAMP(FilterTileMode.CLAMP),
        DECAL(FilterTileMode.DECAL),
    }

    private var matrix: Matrix33 = Matrix33.IDENTITY
    private var built: SkShader? = null

    fun setLocalMatrix(matrix: Matrix?) {
        val next = matrix?.skia ?: Matrix33.IDENTITY
        if (next == this.matrix) return
        this.matrix = next
        built = null
    }

    internal open fun forDrawing(): SkShader = built ?: build(matrix).also { built = it }

    internal abstract fun build(matrix: Matrix33): SkShader
}

class SweepGradient(
    private val cx: Float,
    private val cy: Float,
    colors: IntArray,
    positions: FloatArray?,
) : Shader() {
    private val colors = colors.copyOf()
    private val positions = positions?.copyOf()

    override fun build(matrix: Matrix33): SkShader =
        SkShader.makeSweepGradient(cx, cy, colors, positions, GradientStyle(FilterTileMode.CLAMP, true, matrix))
}

class BitmapShader(
    private val bitmap: Bitmap,
    private val tileX: TileMode,
    private val tileY: TileMode,
) : Shader() {
    override fun build(matrix: Matrix33): SkShader =
        bitmap.skia.makeShader(tileX.skia, tileY.skia, FilterMipmap(FilterMode.LINEAR, MipmapMode.NONE), matrix)
}

class ComposeShader(
    private val dst: Shader,
    private val src: Shader,
    private val mode: PorterDuff.Mode,
) : Shader() {
    override fun forDrawing(): SkShader = build(Matrix33.IDENTITY)

    override fun build(matrix: Matrix33): SkShader =
        SkShader.makeBlend(mode.skia, dst.forDrawing(), src.forDrawing())
}

class RenderEffect private constructor(internal val skia: ImageFilter) {
    companion object {
        @JvmStatic
        fun createBlurEffect(radiusX: Float, radiusY: Float, edgeTreatment: Shader.TileMode): RenderEffect =
            RenderEffect(ImageFilter.makeBlur(blurSigma(radiusX), blurSigma(radiusY), edgeTreatment.skia))
    }
}
