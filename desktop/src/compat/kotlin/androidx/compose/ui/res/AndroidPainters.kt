package androidx.compose.ui.res

import android.content.res.AndroidRes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.graphics.vector.rememberVectorPainter
import androidx.compose.ui.platform.LocalDensity
import java.util.concurrent.ConcurrentHashMap
import org.jetbrains.skia.Image
import org.xml.sax.InputSource

@Composable
fun painterResource(id: Int): Painter {
    val path = AndroidRes.file(id)
    if (path.endsWith(".xml")) {
        val density = LocalDensity.current
        val vector = remember(path, density) { AndroidRes.open(path).use { loadXmlImageVector(InputSource(it), density) } }
        return rememberVectorPainter(vector)
    }
    return remember(path) { BitmapPainter(picture(path)) }
}

private val pictures = ConcurrentHashMap<String, ImageBitmap>()

internal fun picture(path: String): ImageBitmap = pictures.computeIfAbsent(path) {
    Image.makeFromEncoded(AndroidRes.open(path).use { it.readBytes() }).use { it.toComposeImageBitmap() }
}
