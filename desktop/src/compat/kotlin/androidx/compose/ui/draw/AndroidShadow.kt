package androidx.compose.ui.draw

import android.content.res.Resources
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.DefaultShadowColor
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.addOutline
import androidx.compose.ui.graphics.asSkiaPath
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.uacspoofer.desktop.ui.ComposeBridge
import org.jetbrains.skia.Point3
import org.jetbrains.skia.ShadowUtils

fun Modifier.shadow(
    elevation: Dp,
    shape: Shape = RectangleShape,
    clip: Boolean = elevation > 0.dp,
    ambientColor: Color = DefaultShadowColor,
    spotColor: Color = DefaultShadowColor,
): Modifier {
    if (elevation <= 0.dp && !clip) return this
    val drawn = drawWithCache {
        val path = Path().apply { addOutline(shape.createOutline(size, layoutDirection, this@drawWithCache)) }.asSkiaPath()
        val height = Point3(0f, 0f, elevation.toPx())
        val ambient = shadowColor(ambientColor, AMBIENT_ALPHA)
        val spot = shadowColor(spotColor, SPOT_ALPHA)
        onDrawBehind {
            if (elevation <= 0.dp) return@onDrawBehind
            val light = Point3(Resources.getSystem().displayMetrics.widthPixels / 2f, 0f, LIGHT_HEIGHT.toPx())
            drawIntoCanvas {
                ShadowUtils.drawShadow(ComposeBridge.skiaCanvas(it), path, height, light, LIGHT_RADIUS.toPx(), ambient, spot, false, false)
            }
        }
    }
    return if (clip) drawn.clip(shape) else drawn
}

internal fun shadowColor(color: Color, strength: Float): Int = color.copy(alpha = color.alpha * strength).toArgb()

internal const val AMBIENT_ALPHA = 0.039f
internal const val SPOT_ALPHA = 0.19f
private val LIGHT_HEIGHT = 600.dp
private val LIGHT_RADIUS = 800.dp
