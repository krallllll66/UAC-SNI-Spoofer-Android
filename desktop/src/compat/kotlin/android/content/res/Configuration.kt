package android.content.res

import java.util.Locale

class Configuration() {
    var fontScale: Float = 1f
    var screenWidthDp: Int = SCREEN_WIDTH_DP_UNDEFINED
    var screenHeightDp: Int = SCREEN_WIDTH_DP_UNDEFINED
    var smallestScreenWidthDp: Int = SCREEN_WIDTH_DP_UNDEFINED
    var densityDpi: Int = 160
    var orientation: Int = ORIENTATION_PORTRAIT
    var uiMode: Int = UI_MODE_TYPE_NORMAL or UI_MODE_NIGHT_NO
    @JvmField var locale: Locale = Locale.getDefault()

    constructor(source: Configuration) : this() {
        setTo(source)
    }

    fun setLocale(locale: Locale) {
        this.locale = locale
    }

    fun setTo(source: Configuration) {
        fontScale = source.fontScale
        screenWidthDp = source.screenWidthDp
        screenHeightDp = source.screenHeightDp
        smallestScreenWidthDp = source.smallestScreenWidthDp
        densityDpi = source.densityDpi
        orientation = source.orientation
        uiMode = source.uiMode
        locale = source.locale
    }

    companion object {
        const val SCREEN_WIDTH_DP_UNDEFINED = 0
        const val ORIENTATION_PORTRAIT = 1
        const val ORIENTATION_LANDSCAPE = 2
        const val UI_MODE_TYPE_MASK = 0x0f
        const val UI_MODE_TYPE_NORMAL = 0x01
        const val UI_MODE_TYPE_TELEVISION = 0x04
        const val UI_MODE_NIGHT_MASK = 0x30
        const val UI_MODE_NIGHT_NO = 0x10
        const val UI_MODE_NIGHT_YES = 0x20
    }
}
