package android.graphics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.jetbrains.skia.Bitmap as SkBitmap
import org.jetbrains.skia.ColorAlphaType
import org.jetbrains.skia.ColorType
import org.jetbrains.skia.Image
import org.jetbrains.skia.ImageInfo
import org.jetbrains.skia.impl.BufferUtil

class Bitmap private constructor(internal val skia: SkBitmap) {
    enum class Config(internal val color: ColorType) {
        ALPHA_8(ColorType.ALPHA_8),
        ARGB_8888(ColorType.BGRA_8888),
    }

    private var image: Image? = null
    private var recycled = false

    val width: Int = skia.width
    val height: Int = skia.height
    val rowBytes: Int = skia.rowBytes
    val isRecycled: Boolean get() = recycled

    fun eraseColor(color: Int) {
        skia.erase(color)
        changed()
    }

    fun recycle() {
        if (recycled) return
        recycled = true
        image?.close()
        image = null
        skia.close()
    }

    fun copyPixelsToBuffer(target: ByteBuffer) {
        target.put(pixels())
    }

    fun copyPixelsFromBuffer(source: ByteBuffer) {
        val pixels = pixels()
        val end = source.limit()
        source.limit(source.position() + pixels.capacity())
        pixels.put(source)
        source.limit(end)
        skia.notifyPixelsChanged()
        changed()
    }

    fun setPixels(pixels: IntArray, offset: Int, stride: Int, x: Int, y: Int, width: Int, height: Int) {
        val target = pixels().order(ByteOrder.LITTLE_ENDIAN).asIntBuffer()
        for (row in 0 until height) for (column in 0 until width) {
            target.put((y + row) * (rowBytes / 4) + x + column, premultiply(pixels[offset + row * stride + column]))
        }
        skia.notifyPixelsChanged()
        changed()
    }

    internal fun changed() {
        image?.close()
        image = null
    }

    internal fun image(): Image = image ?: Image.makeFromBitmap(skia).also { image = it }

    private fun pixels(): ByteBuffer {
        val pixmap = checkNotNull(skia.peekPixels()) { "Bitmap without pixels" }
        return BufferUtil.getByteBufferFromPointer(pixmap.addr, rowBytes * height)
    }

    private fun premultiply(color: Int): Int {
        val alpha = color ushr 24
        if (alpha == 0xFF) return color
        fun part(shift: Int) = (((color ushr shift) and 0xFF) * alpha + 127) / 255 shl shift
        return (alpha shl 24) or part(16) or part(8) or part(0)
    }

    companion object {
        @JvmStatic
        fun createBitmap(width: Int, height: Int, config: Config): Bitmap {
            val pixels = SkBitmap()
            check(pixels.allocPixels(ImageInfo(width, height, config.color, ColorAlphaType.PREMUL))) {
                "No memory for a bitmap of $width x $height"
            }
            pixels.erase(Color.TRANSPARENT)
            return Bitmap(pixels)
        }
    }
}
