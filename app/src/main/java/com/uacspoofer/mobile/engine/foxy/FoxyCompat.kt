// Glue between the ported Foxy transport (from MSN-GUARD, AGPL-3.0) and SCD-COR.
package com.uacspoofer.mobile.engine.foxy

import android.content.Context
import android.content.res.Configuration
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource

/** Foxy log lines go to the app's connection log. */
internal object ConnectionLog {
    fun record(message: String) = AppLogRepository.info(LogSource.FOXY, message)
}

/** No translation layer here; the text passes through. */
internal object Strings {
    fun t(text: String): String = text
}

internal object FoxyCompat {
    fun isNight(context: Context): Boolean =
        (context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
}
