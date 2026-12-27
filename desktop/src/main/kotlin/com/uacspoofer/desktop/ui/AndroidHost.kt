package com.uacspoofer.desktop.ui

import android.content.res.Configuration
import android.content.res.Resources
import android.util.DisplayMetrics
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.InputModeManager
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEvent
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFontFamilyResolver
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.IntSize
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.uacspoofer.mobile.ui.KeyboardNavigationState
import kotlin.math.min
import kotlin.math.roundToInt

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun AndroidHost(activity: ComponentActivity, content: @Composable () -> Unit) {
    val resolver = LocalFontFamilyResolver.current
    remember(resolver) { PhoneFont.install(resolver) }
    remember { MouseDrag.installed }

    val size = LocalWindowInfo.current.containerSize
    val density = LocalDensity.current
    val dark = isSystemInDarkTheme()
    val configuration = remember(activity, size, density, dark) {
        windowConfiguration(size, density, dark).also { next ->
            val metrics = windowMetrics(size, density)
            Resources.getSystem().updateConfiguration(next, metrics)
            if (activity.resources !== Resources.getSystem()) activity.resources.updateConfiguration(next, metrics)
        }
    }
    CompositionLocalProvider(
        LocalContext provides activity,
        LocalActivity provides activity,
        LocalConfiguration provides configuration,
        LocalLifecycleOwner provides activity,
        LocalInputModeManager provides TouchOnly,
    ) {
        LaunchedEffect(Unit) {
            snapshotFlow { KeyboardNavigationState.value }.collect { if (it) KeyboardNavigationState.value = false }
        }
        content()
        ToastHost()
    }
}

@OptIn(ExperimentalComposeUiApi::class)
private object TouchOnly : InputModeManager {
    override val inputMode = InputMode.Touch

    override fun requestInputMode(inputMode: InputMode) = inputMode == InputMode.Touch
}

fun ComponentActivity.onWindowKey(event: KeyEvent): Boolean =
    event.key == Key.Escape && event.type == KeyEventType.KeyDown && backPress.press()

internal fun windowConfiguration(size: IntSize, density: Density, dark: Boolean) = Configuration().apply {
    screenWidthDp = (size.width / density.density).toInt()
    screenHeightDp = (size.height / density.density).toInt()
    smallestScreenWidthDp = min(screenWidthDp, screenHeightDp)
    densityDpi = (density.density * 160).roundToInt()
    orientation = if (size.width > size.height) Configuration.ORIENTATION_LANDSCAPE else Configuration.ORIENTATION_PORTRAIT
    uiMode = Configuration.UI_MODE_TYPE_NORMAL or
        if (dark) Configuration.UI_MODE_NIGHT_YES else Configuration.UI_MODE_NIGHT_NO
}

private fun windowMetrics(size: IntSize, scale: Density) = DisplayMetrics().apply {
    density = scale.density
    scaledDensity = scale.density
    densityDpi = (scale.density * 160).roundToInt()
    widthPixels = size.width
    heightPixels = size.height
}
