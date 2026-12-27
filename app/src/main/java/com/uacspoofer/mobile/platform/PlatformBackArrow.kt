package com.uacspoofer.mobile.platform

import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

@Composable
@Suppress("UNUSED_PARAMETER")
internal fun PlatformBackArrow(modifier: Modifier = Modifier) = Unit

@Composable
@Suppress("UNUSED_PARAMETER")
internal fun PlatformFullHeader(arrow: Boolean = true, inset: Dp = 0.dp, header: @Composable () -> Unit) = header()
