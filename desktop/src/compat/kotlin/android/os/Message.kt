package android.os

class Message {
    @JvmField var what: Int = 0
    @JvmField var arg1: Int = 0
    @JvmField var arg2: Int = 0
    @JvmField var obj: Any? = null
    @JvmField var replyTo: Messenger? = null

    internal var target: Handler? = null
    internal var task: Runnable? = null
    private var content: Bundle? = null

    var data: Bundle
        get() = content ?: Bundle().also { content = it }
        set(value) {
            content = value
        }

    fun peekData(): Bundle? = content

    fun sendToTarget() {
        checkNotNull(target) { "Message has no target" }.sendMessage(this)
    }

    internal fun dispatch() {
        target?.dispatch(this)
    }

    internal fun copyForSend(): Message = Message().also {
        it.what = what
        it.arg1 = arg1
        it.arg2 = arg2
        it.obj = obj
        it.replyTo = replyTo
        it.content = content?.let(::Bundle)
    }

    companion object {
        fun obtain(): Message = Message()

        fun obtain(target: Handler?, what: Int): Message = Message().also {
            it.target = target
            it.what = what
        }

        fun obtain(target: Handler?, what: Int, arg1: Int, arg2: Int): Message = obtain(target, what).also {
            it.arg1 = arg1
            it.arg2 = arg2
        }
    }
}

open class Binder : IBinder {
    override fun isBinderAlive(): Boolean = true
}

class Messenger private constructor(private val target: HandlerBinder) {
    internal class HandlerBinder(val handler: Handler) : Binder()

    constructor(handler: Handler) : this(HandlerBinder(handler))

    constructor(binder: IBinder?) : this(
        binder as? HandlerBinder ?: throw IllegalArgumentException("Not the binder of a Messenger"),
    )

    val binder: IBinder get() = target

    @Throws(RemoteException::class)
    fun send(message: Message) {
        if (!target.handler.sendMessage(message.copyForSend())) throw DeadObjectException()
    }

    override fun equals(other: Any?): Boolean = other is Messenger && other.target === target

    override fun hashCode(): Int = System.identityHashCode(target)
}

open class RemoteException(message: String? = null) : Exception(message)

class DeadObjectException : RemoteException("The receiver is gone")

class TransactionTooLargeException(message: String? = null) : RemoteException(message)
