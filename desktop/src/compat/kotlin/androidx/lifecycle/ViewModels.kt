package androidx.lifecycle

import android.app.Application
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

fun ViewModelProvider(owner: ViewModelStoreOwner): ViewModelProvider = ViewModelProvider.create(owner)

open class AndroidViewModel(private val application: Application) : ViewModel() {
    @Suppress("UNCHECKED_CAST")
    fun <T : Application> getApplication(): T = application as T
}

class SavedStateHandle(initial: Map<String, Any?> = emptyMap()) {
    private val flows = initial.mapValuesTo(HashMap()) { MutableStateFlow(it.value) }

    @Suppress("UNCHECKED_CAST")
    fun <T> getStateFlow(key: String, initialValue: T): StateFlow<T> =
        flows.getOrPut(key) { MutableStateFlow(initialValue) }.asStateFlow() as StateFlow<T>

    operator fun <T> set(key: String, value: T) {
        flows.getOrPut(key) { MutableStateFlow(value) }.value = value
    }
}
