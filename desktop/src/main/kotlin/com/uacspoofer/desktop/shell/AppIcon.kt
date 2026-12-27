package com.uacspoofer.desktop.shell

import java.awt.BasicStroke
import java.awt.Color
import java.awt.Graphics2D
import java.awt.Image
import java.awt.RenderingHints
import java.awt.geom.Ellipse2D
import java.awt.geom.Path2D
import java.awt.geom.RoundRectangle2D
import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.imageio.ImageIO

internal object AppIcon {
    val SIZES = listOf(16, 20, 24, 32, 40, 48, 64, 128, 256)

    private val turquoise = Color(0x2AD4DC)
    private val night = Color(0x0A1421)
    private val green = Color(0x12B76A)

    fun windowImages(): List<Image> = SIZES.map { size ->
        checkNotNull(javaClass.getResource("/icon/uac-$size.png")) { "Icon $size is missing" }.let(ImageIO::read)
    }

    fun tray(size: Int, connected: Boolean): BufferedImage = draw(size) { graphics ->
        val shield = shield()
        graphics.color = if (connected) green else night
        graphics.fill(shield)
        graphics.stroke = stroke(if (connected) 1.2 else 1.9)
        graphics.color = if (connected) green else turquoise
        graphics.draw(shield)
        if (connected) {
            graphics.stroke = stroke(2.1)
            graphics.color = Color.WHITE
            graphics.draw(line(4.7 to 7.8, 7.2 to 10.4, 11.4 to 5.4))
        }
    }

    fun small(size: Int): BufferedImage = draw(size) { graphics ->
        graphics.color = night
        graphics.fill(RoundRectangle2D.Double(0.0, 0.0, GRID, GRID, 5.0, 5.0))
        graphics.translate(1.6, 1.6)
        graphics.scale(0.8, 0.8)
        graphics.color = turquoise
        graphics.stroke = stroke(1.9)
        graphics.draw(shield())
        graphics.stroke = stroke(1.7)
        graphics.draw(line(4.2 to 6.6, 8.0 to 9.4, 11.8 to 6.2))
        graphics.fill(Ellipse2D.Double(6.4, 7.8, 3.2, 3.2))
    }

    fun iconBits(image: BufferedImage): ByteArray {
        val size = image.width
        val maskRow = (size + 31) / 32 * 4
        val out = ByteBuffer.allocate(40 + size * size * 4 + maskRow * size).order(ByteOrder.LITTLE_ENDIAN)
        out.putInt(40).putInt(size).putInt(size * 2).putShort(1).putShort(32).putInt(0)
            .putInt(size * size * 4).putInt(0).putInt(0).putInt(0).putInt(0)
        for (y in size - 1 downTo 0) for (x in 0 until size) out.putInt(image.getRGB(x, y))
        for (y in size - 1 downTo 0) {
            val row = ByteArray(maskRow)
            for (x in 0 until size) {
                if (image.getRGB(x, y) ushr 24 == 0) row[x / 8] = (row[x / 8].toInt() or (0x80 shr x % 8)).toByte()
            }
            out.put(row)
        }
        return out.array()
    }

    fun icoFile(images: List<BufferedImage>): ByteArray {
        val parts = images.map { image ->
            if (image.width < 256) {
                iconBits(image)
            } else {
                ByteArrayOutputStream().also { ImageIO.write(image, "png", it) }.toByteArray()
            }
        }
        val out = ByteBuffer.allocate(6 + 16 * parts.size + parts.sumOf { it.size }).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(0).putShort(1).putShort(parts.size.toShort())
        var offset = 6 + 16 * parts.size
        images.zip(parts).forEach { (image, bytes) ->
            out.put(image.width.toByte()).put(image.height.toByte()).put(0).put(0)
                .putShort(1).putShort(32).putInt(bytes.size).putInt(offset)
            offset += bytes.size
        }
        parts.forEach { out.put(it) }
        return out.array()
    }

    private const val GRID = 16.0

    private fun draw(size: Int, block: (Graphics2D) -> Unit): BufferedImage {
        val image = BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB)
        val graphics = image.createGraphics()
        graphics.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        graphics.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE)
        graphics.scale(size / GRID, size / GRID)
        block(graphics)
        graphics.dispose()
        return image
    }

    private fun stroke(width: Double) = BasicStroke(width.toFloat(), BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND)

    private fun shield() = Path2D.Double().apply {
        moveTo(8.0, 1.1)
        curveTo(9.8, 2.4, 12.0, 3.1, 14.4, 3.4)
        curveTo(14.7, 9.0, 12.4, 13.0, 8.0, 14.9)
        curveTo(3.6, 13.0, 1.3, 9.0, 1.6, 3.4)
        curveTo(4.0, 3.1, 6.2, 2.4, 8.0, 1.1)
        closePath()
    }

    private fun line(vararg points: Pair<Double, Double>) = Path2D.Double().apply {
        points.forEachIndexed { index, (x, y) -> if (index == 0) moveTo(x, y) else lineTo(x, y) }
    }
}
