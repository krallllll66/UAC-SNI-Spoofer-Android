package androidx.activity

import android.app.Activity
import android.app.Application
import androidx.lifecycle.HasDefaultViewModelProviderFactory
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import androidx.lifecycle.viewmodel.CreationExtras
import com.uacspoofer.desktop.ui.BackPress
import kotlin.reflect.KClass

open class ComponentActivity :
    Activity(), LifecycleOwner, ViewModelStoreOwner, HasDefaultViewModelProviderFactory {

    private val registry = LifecycleRegistry.createUnsafe(this)
    override val lifecycle: Lifecycle get() = registry
    override val viewModelStore = ViewModelStore()

    val backPress = BackPress()

    fun setWindowVisible(visible: Boolean) {
        if (registry.currentState == Lifecycle.State.DESTROYED) return
        registry.currentState = if (visible) Lifecycle.State.RESUMED else Lifecycle.State.CREATED
    }

    fun destroyWindow() {
        if (registry.currentState == Lifecycle.State.DESTROYED) return
        if (registry.currentState == Lifecycle.State.INITIALIZED) registry.currentState = Lifecycle.State.CREATED
        registry.currentState = Lifecycle.State.DESTROYED
        viewModelStore.clear()
    }

    override val defaultViewModelProviderFactory = object : ViewModelProvider.Factory {
        override fun <T : ViewModel> create(modelClass: KClass<T>, extras: CreationExtras): T {
            for (constructor in modelClass.java.declaredConstructors) {
                val arguments: Array<Any> = when (constructor.parameterTypes.toList()) {
                    emptyList<Class<*>>() -> emptyArray()
                    listOf(Application::class.java) -> arrayOf(application)
                    listOf(SavedStateHandle::class.java) -> arrayOf(SavedStateHandle())
                    else -> continue
                }
                constructor.isAccessible = true
                @Suppress("UNCHECKED_CAST")
                return constructor.newInstance(*arguments) as T
            }
            error("No usable constructor in ${modelClass.java.name}")
        }
    }
}
