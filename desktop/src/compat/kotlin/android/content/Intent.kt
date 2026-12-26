package android.content

import android.net.Uri
import android.os.Bundle

class Intent() {
    var action: String? = null
        private set
    var data: Uri? = null
    var type: String? = null
    var component: ComponentName? = null
    var clipData: ClipData? = null
    var flags: Int = 0
    val categories = mutableSetOf<String>()
    private val extraValues = Bundle()

    val extras: Bundle get() = Bundle(extraValues)

    constructor(action: String?) : this() {
        this.action = action
    }

    constructor(action: String?, uri: Uri?) : this(action) {
        data = uri
    }

    constructor(context: Context, target: Class<*>) : this() {
        component = ComponentName(context, target)
    }

    constructor(other: Intent) : this() {
        action = other.action
        data = other.data
        type = other.type
        component = other.component
        clipData = other.clipData
        flags = other.flags
        categories += other.categories
        extraValues.putAll(other.extraValues)
    }

    fun setAction(action: String?): Intent = apply { this.action = action }
    fun setClassName(packageName: String, className: String): Intent =
        apply { component = ComponentName(packageName, className) }
    fun setPackage(packageName: String?): Intent = this
    fun addFlags(flags: Int): Intent = apply { this.flags = this.flags or flags }
    fun addCategory(category: String): Intent = apply { categories += category }

    fun putExtra(name: String, value: String?): Intent = apply { extraValues.putString(name, value) }
    fun putExtra(name: String, value: Boolean): Intent = apply { extraValues.putBoolean(name, value) }
    fun putExtra(name: String, value: Int): Intent = apply { extraValues.putInt(name, value) }
    fun putExtra(name: String, value: Long): Intent = apply { extraValues.putLong(name, value) }
    fun putExtra(name: String, value: Uri?): Intent = apply { extraValues.put(name, value) }

    fun hasExtra(name: String): Boolean = extraValues.containsKey(name)
    fun getStringExtra(name: String): String? = extraValues.getString(name)
    fun getBooleanExtra(name: String, default: Boolean): Boolean = extraValues.getBoolean(name, default)
    fun getIntExtra(name: String, default: Int): Int = extraValues.getInt(name, default)
    fun getLongExtra(name: String, default: Long): Long = extraValues.getLong(name, default)

    override fun toString(): String = "Intent { act=$action cmp=$component }"

    companion object {
        const val ACTION_MAIN = "android.intent.action.MAIN"
        const val ACTION_VIEW = "android.intent.action.VIEW"
        const val ACTION_SEND = "android.intent.action.SEND"
        const val ACTION_CHOOSER = "android.intent.action.CHOOSER"
        const val ACTION_SCREEN_ON = "android.intent.action.SCREEN_ON"
        const val CATEGORY_LAUNCHER = "android.intent.category.LAUNCHER"
        const val EXTRA_STREAM = "android.intent.extra.STREAM"
        const val FLAG_GRANT_READ_URI_PERMISSION = 0x00000001
        const val FLAG_ACTIVITY_CLEAR_TOP = 0x04000000
        const val FLAG_ACTIVITY_NEW_TASK = 0x10000000
        const val FLAG_ACTIVITY_SINGLE_TOP = 0x20000000

        fun createChooser(target: Intent, title: CharSequence?): Intent = Intent(target).setAction(ACTION_CHOOSER)
    }
}

class IntentFilter() {
    private val actions = mutableSetOf<String>()

    constructor(action: String) : this() {
        addAction(action)
    }

    fun addAction(action: String) {
        actions += action
    }

    fun hasAction(action: String?): Boolean = action in actions
}

data class ComponentName(val packageName: String, val className: String) {
    constructor(context: Context, target: Class<*>) : this(context.packageName, target.name)

    override fun toString(): String = "ComponentInfo{$packageName/$className}"
}

class ActivityNotFoundException(message: String) : RuntimeException(message)
