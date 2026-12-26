package com.uacspoofer.mobile.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.ContentTransform
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.dp

internal fun DrawerDestination.isEngineSettings(): Boolean = when (this) {
    DrawerDestination.ADVANCED_SETTINGS,
    DrawerDestination.POW_SETTINGS,
    DrawerDestination.TOR_SETTINGS,
    DrawerDestination.DIRECT_SETTINGS -> true
    else -> false
}

internal fun pageDepth(page: DrawerDestination): Int = when {
    page == DrawerDestination.HOME -> 0
    page.isEngineSettings() -> 2
    else -> 1
}

internal fun pageChangeForward(from: DrawerDestination, to: DrawerDestination): Boolean {
    val fromDepth = pageDepth(from)
    val toDepth = pageDepth(to)
    return if (fromDepth != toDepth) toDepth > fromDepth else to.ordinal > from.ordinal
}

internal fun pageSlideSign(forward: Boolean, rtl: Boolean): Int = if (forward != rtl) 1 else -1

internal fun keepsSettingsPage(from: DrawerDestination, to: DrawerDestination): Boolean =
    to == DrawerDestination.SETTINGS || (from == DrawerDestination.SETTINGS && to.isEngineSettings())

internal val LocalPageParked = compositionLocalOf { false }

private class PageTrail(var from: DrawerDestination, var to: DrawerDestination) {
    var settingsShown = false
}

@Composable
internal fun PageHost(
    target: DrawerDestination,
    modifier: Modifier = Modifier,
    content: @Composable (DrawerDestination) -> Unit,
) {
    val rtl = LocalHomePersian.current
    val slidePx = with(LocalDensity.current) { UacMotion.PAGE_SLIDE_DP.dp.roundToPx() }
    val kept = rememberSaveableStateHolder()
    val trail = remember { PageTrail(target, target) }

    LaunchedEffect(target) {
        if (trail.to != target) {
            trail.from = trail.to
            trail.to = target
        }
        if (!trail.settingsShown && !keepsSettingsPage(trail.from, trail.to)) {
            kept.removeState(DrawerDestination.SETTINGS)
        }
    }

    AnimatedContent(
        targetState = target,
        modifier = modifier,
        transitionSpec = {
            val sign = pageSlideSign(pageChangeForward(initialState, targetState), rtl)
            ContentTransform(
                targetContentEnter = UacMotion.pageEnter(sign * slidePx),
                initialContentExit = UacMotion.pageExit,
                sizeTransform = null,
            )
        },
        label = "page",
    ) { page ->
        val leaving = page != target
        if (page == DrawerDestination.SETTINGS) {
            kept.SaveableStateProvider(page) {
                CompositionLocalProvider(
                    LocalPageParked provides (leaving && keepsSettingsPage(page, target)),
                ) {
                    content(page)
                }
                DisposableEffect(Unit) {
                    trail.settingsShown = true
                    onDispose {
                        trail.settingsShown = false
                        if (!keepsSettingsPage(trail.from, trail.to)) kept.removeState(page)
                    }
                }
            }
        } else {
            content(page)
        }
        if (leaving) Box(Modifier.fillMaxSize().pointerInput(Unit) {})
    }
}
