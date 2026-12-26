package com.uacspoofer.desktop.apps

import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import java.awt.RenderingHints
import java.awt.image.BufferedImage
import java.io.File
import javax.swing.Icon
import javax.swing.filechooser.FileSystemView

internal object ProgramIcons {
    private val cache = IconCache(limit = 300) { file ->
        FileSystemView.getFileSystemView().getSystemIcon(file, IconCache.SIZE, IconCache.SIZE)
    }

    fun load(path: String): ImageBitmap? = cache.load(path)
}

internal class IconCache(private val limit: Int, private val icon: (File) -> Icon?) {
    private val pictures = object : LinkedHashMap<String, ImageBitmap>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: Map.Entry<String, ImageBitmap>) = size > limit
    }

    fun load(path: String): ImageBitmap? {
        val key = path.lowercase()
        synchronized(pictures) { pictures[key] }?.let { return it }
        val picture = runCatching { icon(File(path))?.let(::paint) }.getOrNull() ?: return null
        return synchronized(pictures) { pictures.getOrPut(key) { picture } }
    }

    private fun paint(icon: Icon): ImageBitmap {
        val image = BufferedImage(SIZE, SIZE, BufferedImage.TYPE_INT_ARGB)
        val graphics = image.createGraphics()
        try {
            graphics.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC)
            if (icon.iconWidth != SIZE || icon.iconHeight != SIZE) {
                require(icon.iconWidth > 0 && icon.iconHeight > 0)
                graphics.scale(SIZE.toDouble() / icon.iconWidth, SIZE.toDouble() / icon.iconHeight)
            }
            icon.paintIcon(null, graphics, 0, 0)
        } finally {
            graphics.dispose()
        }
        return image.toComposeImageBitmap()
    }

    companion object {
        const val SIZE = 64
    }
}
