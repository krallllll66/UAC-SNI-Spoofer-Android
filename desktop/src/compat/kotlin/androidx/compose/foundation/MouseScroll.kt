package androidx.compose.foundation

import androidx.compose.foundation.gestures.FlingBehavior
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.dp
import com.uacspoofer.desktop.ui.ComposeBridge
import kotlin.math.abs
import kotlinx.coroutines.launch

fun Modifier.horizontalScroll(
    state: ScrollState,
    enabled: Boolean = true,
    flingBehavior: FlingBehavior? = null,
    reverseScrolling: Boolean = false,
): Modifier = composed {
    val scope = rememberCoroutineScope()
    val mouse = if (!enabled) {
        Modifier
    } else {
        Modifier
            .pointerInput(state) {
                awaitPointerEventScope {
                    while (true) {
                        val event = awaitPointerEvent(PointerEventPass.Initial)
                        if (event.type != PointerEventType.Scroll) continue
                        val change = event.changes.first()
                        val wheel = change.scrollDelta
                        if (abs(wheel.y) <= abs(wheel.x)) continue
                        if (if (wheel.y > 0) !state.canScrollForward else !state.canScrollBackward) continue
                        change.consume()
                        scope.launch { state.scrollBy(wheel.y * WHEEL_STEP.toPx()) }
                    }
                }
            }
    }
    ComposeBridge.horizontalScroll(this.then(mouse), state, enabled, flingBehavior, reverseScrolling)
}

private val WHEEL_STEP = 48.dp
