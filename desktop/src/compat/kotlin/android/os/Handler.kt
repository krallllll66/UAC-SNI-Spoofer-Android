package android.os

open class Handler(val looper: Looper, private val callback: Callback?) {
    fun interface Callback {
        fun handleMessage(msg: Message): Boolean
    }

    constructor(looper: Looper) : this(looper, null)

    open fun handleMessage(msg: Message) {}

    internal fun dispatch(message: Message) {
        val task = message.task
        if (task != null) {
            task.run()
        } else if (callback?.handleMessage(message) != true) {
            handleMessage(message)
        }
    }

    fun post(task: Runnable): Boolean = postDelayed(task, 0L)

    fun postDelayed(task: Runnable, delayMillis: Long): Boolean =
        sendMessageDelayed(Message().apply { this.task = task }, delayMillis)

    fun postAtFrontOfQueue(task: Runnable): Boolean {
        val message = Message().apply { this.task = task }
        message.target = this
        return looper.enqueue(message, 0L, front = true)
    }

    fun sendMessage(message: Message): Boolean = sendMessageDelayed(message, 0L)

    fun sendEmptyMessage(what: Int): Boolean = sendMessage(Message.obtain(null, what))

    fun sendEmptyMessageDelayed(what: Int, delayMillis: Long): Boolean =
        sendMessageDelayed(Message.obtain(null, what), delayMillis)

    fun sendMessageDelayed(message: Message, delayMillis: Long): Boolean {
        message.target = this
        return looper.enqueue(message, SystemClock.uptimeMillis() + delayMillis.coerceAtLeast(0L))
    }

    fun hasMessages(what: Int): Boolean = looper.has { it.target === this && it.task == null && it.what == what }

    fun removeMessages(what: Int) = looper.remove { it.target === this && it.task == null && it.what == what }

    fun removeCallbacks(task: Runnable) = looper.remove { it.target === this && it.task === task }

    fun removeCallbacksAndMessages(token: Any?) =
        looper.remove { it.target === this && (token == null || it.obj === token) }
}
