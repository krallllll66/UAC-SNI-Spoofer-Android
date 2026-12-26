package android.content.res

import android.util.DisplayMetrics
import java.io.InputStream

class Resources(
    val assets: AssetManager,
    metrics: DisplayMetrics,
    configuration: Configuration,
) {
    val displayMetrics: DisplayMetrics = metrics
    val configuration: Configuration = Configuration(configuration)

    class NotFoundException(message: String) : RuntimeException(message)

    fun getString(id: Int): String = AndroidRes.string(id, configuration.locale.language)

    fun getString(id: Int, vararg args: Any?): String =
        String.format(configuration.locale, getString(id), *args)

    fun getColor(id: Int): Int = AndroidRes.color(id)

    fun openRawResource(id: Int): InputStream = AndroidRes.open(AndroidRes.file(id))

    fun updateConfiguration(config: Configuration, metrics: DisplayMetrics?) {
        configuration.setTo(config)
        if (metrics != null && metrics !== displayMetrics) {
            displayMetrics.density = metrics.density
            displayMetrics.scaledDensity = metrics.scaledDensity
            displayMetrics.densityDpi = metrics.densityDpi
            displayMetrics.widthPixels = metrics.widthPixels
            displayMetrics.heightPixels = metrics.heightPixels
        }
    }

    companion object {
        private val shared by lazy { Resources(AssetManager(), DisplayMetrics(), Configuration()) }

        @JvmStatic
        fun getSystem(): Resources = shared
    }
}
