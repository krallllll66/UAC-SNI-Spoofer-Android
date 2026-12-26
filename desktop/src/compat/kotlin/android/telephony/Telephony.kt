package android.telephony

import java.util.concurrent.Executor

class TelephonyManager {
    val networkOperator: String get() = ""
    val networkOperatorName: String get() = ""
    val simOperatorName: String get() = ""

    fun createForSubscriptionId(subId: Int): TelephonyManager = this
}

class SubscriptionManager {
    abstract class OnSubscriptionsChangedListener {
        open fun onSubscriptionsChanged() {}
    }

    fun addOnSubscriptionsChangedListener(executor: Executor, listener: OnSubscriptionsChangedListener) {
        executor.execute(listener::onSubscriptionsChanged)
    }

    fun addOnSubscriptionsChangedListener(listener: OnSubscriptionsChangedListener) =
        listener.onSubscriptionsChanged()

    fun removeOnSubscriptionsChangedListener(listener: OnSubscriptionsChangedListener) = Unit

    companion object {
        const val INVALID_SUBSCRIPTION_ID = -1

        fun getActiveDataSubscriptionId(): Int = INVALID_SUBSCRIPTION_ID
        fun getDefaultDataSubscriptionId(): Int = INVALID_SUBSCRIPTION_ID
    }
}
