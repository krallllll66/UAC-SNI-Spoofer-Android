package android.os

import android.util.Log

class Bundle() {
    private val values = LinkedHashMap<String, Any?>()

    var classLoader: ClassLoader? = null

    constructor(other: Bundle) : this() {
        putAll(other)
    }

    val isEmpty: Boolean get() = values.isEmpty()

    fun size(): Int = values.size
    fun keySet(): Set<String> = values.keys.toSet()
    fun containsKey(key: String): Boolean = values.containsKey(key)
    fun remove(key: String) {
        values.remove(key)
    }

    fun clear() = values.clear()

    fun putAll(other: Bundle) {
        values.putAll(other.values)
    }

    fun putString(key: String, value: String?) = put(key, value)
    fun putBoolean(key: String, value: Boolean) = put(key, value)
    fun putInt(key: String, value: Int) = put(key, value)
    fun putLong(key: String, value: Long) = put(key, value)
    fun putStringArrayList(key: String, value: ArrayList<String>?) = put(key, value?.let { ArrayList(it) })
    fun putParcelable(key: String, value: ParcelFileDescriptor?) = put(key, value)

    fun getString(key: String): String? = typed(key, String::class.java)
    fun getString(key: String, default: String): String = getString(key) ?: default
    fun getBoolean(key: String, default: Boolean = false): Boolean =
        typed(key, Boolean::class.javaObjectType) ?: default
    fun getInt(key: String, default: Int = 0): Int = typed(key, Int::class.javaObjectType) ?: default
    fun getLong(key: String, default: Long = 0L): Long = typed(key, Long::class.javaObjectType) ?: default

    @Suppress("UNCHECKED_CAST")
    fun getStringArrayList(key: String): ArrayList<String>? =
        (typed(key, ArrayList::class.java) as ArrayList<String>?)?.let { ArrayList(it) }

    fun <T> getParcelable(key: String, type: Class<T>): T? = typed(key, type)

    @Suppress("UNCHECKED_CAST")
    fun <T> getParcelable(key: String): T? = values[key] as T?

    internal fun put(key: String, value: Any?) {
        values[key] = value
    }

    private fun <T> typed(key: String, type: Class<T>): T? {
        val value = values[key] ?: return null
        if (type.isInstance(value)) return type.cast(value)
        Log.w("Bundle", "Key $key expected ${type.simpleName} but value was a ${value.javaClass.simpleName}")
        return null
    }

    override fun toString(): String = "Bundle[${values.keys.joinToString()}]"
}
