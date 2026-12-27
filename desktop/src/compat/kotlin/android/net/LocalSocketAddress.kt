package android.net

class LocalSocketAddress(val name: String, val namespace: Namespace = Namespace.ABSTRACT) {
    enum class Namespace { ABSTRACT, RESERVED, FILESYSTEM }

    override fun toString(): String = "$namespace:$name"
}
