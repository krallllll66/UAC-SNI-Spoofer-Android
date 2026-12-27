package android.net

import java.io.Closeable
import java.io.FileDescriptor

class LocalServerSocket : Closeable {
    constructor(name: String) {
        throw LocalSocket.unsupported("listen on $name")
    }

    constructor(descriptor: FileDescriptor) {
        throw LocalSocket.unsupported("listen on $descriptor")
    }

    fun accept(): LocalSocket = throw LocalSocket.unsupported("accept")
    override fun close() = Unit
}
