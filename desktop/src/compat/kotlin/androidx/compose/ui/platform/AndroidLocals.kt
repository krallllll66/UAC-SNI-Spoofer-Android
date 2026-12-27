package androidx.compose.ui.platform

import android.content.Context
import android.content.res.Configuration
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.staticCompositionLocalOf

val LocalContext = staticCompositionLocalOf<Context> { error("AndroidHost is missing around the screen") }

val LocalConfiguration = compositionLocalOf<Configuration> { error("AndroidHost is missing around the screen") }
