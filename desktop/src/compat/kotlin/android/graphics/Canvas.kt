package android.graphics

import org.jetbrains.skia.Canvas as SkCanvas
import org.jetbrains.skia.Paint as SkPaint
import org.jetbrains.skia.Path as SkPath
import org.jetbrains.skia.Picture
import org.jetbrains.skia.PictureRecorder
import org.jetbrains.skia.RRect
import org.jetbrains.skia.Rect as SkRect

class Path {
    internal val skia = SkPath()

    fun rewind() {
        skia.rewind()
    }

    fun addArc(oval: RectF, startAngle: Float, sweepAngle: Float) {
        skia.addArc(oval.toSkia(), startAngle, sweepAngle)
    }

    @Suppress("UNUSED_PARAMETER")
    fun computeBounds(bounds: RectF, exact: Boolean) {
        val tight = skia.computeTightBounds()
        bounds.set(tight.left, tight.top, tight.right, tight.bottom)
    }
}

class Canvas internal constructor(private val skia: SkCanvas, private val target: Bitmap? = null) {
    constructor(bitmap: Bitmap) : this(SkCanvas(bitmap.skia), bitmap)

    fun save(): Int = skia.save()

    fun restore() {
        skia.restore()
    }

    fun restoreToCount(count: Int) {
        skia.restoreToCount(count)
    }

    fun rotate(degrees: Float, px: Float, py: Float) {
        skia.rotate(degrees, px, py)
    }

    fun saveLayer(bounds: RectF?, paint: Paint?): Int = skia.saveLayer(bounds?.toSkia(), paint?.forDrawing())

    fun drawPath(path: Path, paint: Paint) = draw { skia.drawPath(path.skia, paint.forDrawing()) }

    fun drawRect(rect: RectF, paint: Paint) = draw { skia.drawRect(rect.toSkia(), paint.forDrawing()) }

    fun drawRoundRect(rect: RectF, rx: Float, ry: Float, paint: Paint) = draw {
        val bounds = rect.toSkia()
        skia.drawRRect(RRect.makeLTRB(bounds.left, bounds.top, bounds.right, bounds.bottom, rx, ry), paint.forDrawing())
    }

    fun drawCircle(cx: Float, cy: Float, radius: Float, paint: Paint) =
        draw { skia.drawCircle(cx, cy, radius, paint.forDrawing()) }

    fun drawBitmap(bitmap: Bitmap, left: Float, top: Float, paint: Paint?) =
        draw { skia.drawImage(bitmap.image(), left, top, paint?.forDrawing()) }

    fun drawRenderNode(node: RenderNode) = draw { node.drawOn(skia) }

    private inline fun draw(block: () -> Unit) {
        block()
        target?.changed()
    }
}

class RenderNode(@Suppress("UNUSED_PARAMETER") name: String) {
    private var bounds = SkRect.makeWH(1f, 1f)
    private var clip = true
    private var effect: RenderEffect? = null
    private var recorder: PictureRecorder? = null
    private var picture: Picture? = null

    fun setPosition(left: Int, top: Int, right: Int, bottom: Int): Boolean {
        bounds = SkRect.makeLTRB(left.toFloat(), top.toFloat(), right.toFloat(), bottom.toFloat())
        return true
    }

    fun setClipToBounds(clip: Boolean): Boolean {
        this.clip = clip
        return true
    }

    fun setRenderEffect(effect: RenderEffect?): Boolean {
        this.effect = effect
        return true
    }

    fun beginRecording(): Canvas {
        val next = PictureRecorder().also { recorder = it }
        val area = if (clip) SkRect.makeWH(bounds.width, bounds.height) else UNBOUNDED
        return Canvas(next.beginRecording(area))
    }

    fun endRecording() {
        val finished = recorder ?: return
        picture?.close()
        picture = finished.finishRecordingAsPicture()
        finished.close()
        recorder = null
    }

    internal fun drawOn(canvas: SkCanvas) {
        val content = picture ?: return
        val count = canvas.save()
        canvas.translate(bounds.left, bounds.top)
        if (clip) canvas.clipRect(SkRect.makeWH(bounds.width, bounds.height))
        effect?.let { blur -> SkPaint().use { canvas.saveLayer(null, it.apply { imageFilter = blur.skia }) } }
        canvas.drawPicture(content)
        canvas.restoreToCount(count)
    }

    private companion object {
        val UNBOUNDED = SkRect.makeLTRB(-1e5f, -1e5f, 1e5f, 1e5f)
    }
}
