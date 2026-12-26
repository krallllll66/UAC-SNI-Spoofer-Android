package androidx.activity.compose

import android.app.Activity
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.staticCompositionLocalOf
import com.uacspoofer.desktop.ui.BackPress
import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

val LocalActivity = staticCompositionLocalOf<Activity?> { null }

@Composable
fun BackHandler(enabled: Boolean = true, onBack: () -> Unit) {
    val dispatcher = (LocalActivity.current as? ComponentActivity)?.backPress ?: return
    val handler = remember { BackPress.Handler(enabled, onBack) }
    SideEffect {
        handler.enabled = enabled
        handler.onBack = onBack
    }
    DisposableEffect(dispatcher) {
        dispatcher.add(handler)
        onDispose { dispatcher.remove(handler) }
    }
}

class ManagedActivityResultLauncher<I, O> internal constructor(
    private val scope: CoroutineScope,
    private val contract: ActivityResultContract<I, O>,
    private val onResult: (O) -> Unit,
) {
    fun launch(input: I) {
        scope.launch {
            val answer = try {
                contract.ask(input)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                Log.e("Dialogs", "A dialog failed and counts as closed by the user", error)
                @Suppress("UNCHECKED_CAST")
                val closed = null as O
                closed
            }
            onResult(answer)
        }
    }
}

@Composable
fun <I, O> rememberLauncherForActivityResult(
    contract: ActivityResultContract<I, O>,
    onResult: (O) -> Unit,
): ManagedActivityResultLauncher<I, O> {
    val currentOnResult by rememberUpdatedState(onResult)
    val scope = rememberCoroutineScope()
    return remember { ManagedActivityResultLauncher(scope, contract) { currentOnResult(it) } }
}
