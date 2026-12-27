package com.uacspoofer.mobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Menu
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.isSpecified
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.uacspoofer.mobile.platform.PlatformBackArrow
import com.uacspoofer.mobile.ui.theme.UacColors

@Composable
internal fun ToolPageBackground(
    accent: Color,
    content: @Composable () -> Unit,
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(
                        UacColors.BackgroundTop,
                        UacColors.BackgroundMiddle,
                        UacColors.BackgroundBottom,
                    ),
                ),
            ),
    ) {
        val pal = com.uacspoofer.mobile.ui.theme.UacThemeState.palette
        if (com.uacspoofer.mobile.ui.theme.UacThemeState.theme == com.uacspoofer.mobile.ui.theme.AppTheme.GLASS) {
            GlassBackdropLayers()
        } else {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(
                        Brush.radialGradient(
                            colors = listOf(accent.copy(alpha = 0.075f), Color.Transparent),
                            radius = 760f,
                        ),
                    ),
            )
        }
        content()
    }
}

@Composable
internal fun ToolPageScaffold(
    accent: Color,
    header: @Composable () -> Unit,
    verticalSpacing: Dp = 12.dp,
    listState: LazyListState = rememberLazyListState(),
    textStyle: TextStyle = homeLocalizedTextStyle(),
    content: LazyListScope.() -> Unit,
) {
    val wide = LocalWideShell.current
    ToolPageBackground(accent) {
        CompositionLocalProvider(LocalTextStyle provides textStyle) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(WindowInsets.safeDrawing.asPaddingValues()),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = if (wide) WideShell.EdgePadding else 18.dp)
                    .padding(top = 10.dp, bottom = 12.dp),
            ) {
                header()
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                contentAlignment = Alignment.TopCenter,
            ) {
                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .fillMaxHeight()
                        .fillMaxWidth()
                        .then(if (wide) Modifier.widthIn(max = WideShell.PageContentMax) else Modifier)
                        .padding(horizontal = 18.dp),
                    verticalArrangement = Arrangement.spacedBy(verticalSpacing),
                    content = content,
                )
            }
        }
        }
    }
}

@Composable
internal fun ToolPageHeader(
    title: String,
    subtitle: String,
    icon: ImageVector,
    accent: Color,
    onMenuClick: () -> Unit,
    modifier: Modifier = Modifier,
    navigationIcon: ImageVector = Icons.Outlined.Menu,
    navigationDescription: String = "Open navigation",
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            modifier = Modifier
                .size(44.dp)
                .background(Color(0x99101C29), CircleShape)
                .border(1.dp, Color.White.copy(alpha = 0.08f), CircleShape)
                .clickable(onClick = onMenuClick)
                .openDrawerOnDpadLeft(onMenuClick),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = navigationIcon,
                contentDescription = navigationDescription,
                tint = UacColors.TextPrimary,
                modifier = Modifier.size(24.dp),
            )
        }
        if (navigationIcon == Icons.Outlined.Menu) PlatformBackArrow()
        Box(
            modifier = Modifier
                .size(44.dp)
                .background(accent.copy(alpha = 0.12f), RoundedCornerShape(14.dp))
                .border(1.dp, accent.copy(alpha = 0.28f), RoundedCornerShape(14.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(23.dp))
        }
        androidx.compose.foundation.layout.Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = UacColors.TextPrimary,
                fontSize = 21.sp,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Start,
            )
            Text(
                text = subtitle,
                color = UacColors.TextSecondary,
                fontSize = 11.sp,
                textAlign = TextAlign.Start,
            )
        }
    }
}

@Composable
internal fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    val persian = LocalHomePersian.current
    Text(
        text = if (persian) text else text.uppercase(),
        color = UacColors.TextSecondary,
        fontSize = 10.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = if (persian) 0.sp else 1.2.sp,
        textAlign = if (persian) TextAlign.End else TextAlign.Start,
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 3.dp),
    )
}

internal val ToolCardShape = RoundedCornerShape(20.dp)
private val GlassToolCardBrush = Brush.linearGradient(
    listOf(Color.White.copy(alpha = 0.16f), Color.White.copy(alpha = 0.06f), Color(0xFF3BD0E3).copy(alpha = 0.10f)),
)
private val DefaultToolCardBrush = Brush.linearGradient(listOf(Color(0xE6142231), Color(0xD90B1724)))
internal val ToolCardBrush: Brush
    get() {
        val custom = UacColors.SurfaceOverride
        if (com.uacspoofer.mobile.ui.theme.UacThemeState.theme == com.uacspoofer.mobile.ui.theme.AppTheme.GLASS) {
            return GlassToolCardBrush
        }
        return if (custom.isSpecified) SolidColor(custom) else DefaultToolCardBrush
    }

/** Our Glass theme page art: faint violet/cyan glow and the big S logo behind frosted cards. */
@Composable
internal fun BoxScope.GlassBackdropLayers(logoAlpha: Float = 0.42f) {
    val pal = com.uacspoofer.mobile.ui.theme.UacThemeState.palette
    Box(
        modifier = Modifier.fillMaxSize().drawBehind {
            val c = androidx.compose.ui.geometry.Offset(size.width / 2f, size.height * 0.46f)
            val r = size.width * 1.0f
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(pal.neonViolet.copy(alpha = 0.24f), pal.neonCyan.copy(alpha = 0.09f), Color.Transparent),
                    center = c,
                    radius = r,
                ),
                radius = r,
                center = c,
            )
        },
    )
    // The S shield sits centred and fully inside the screen, faint behind the content.
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        androidx.compose.foundation.Image(
            painter = androidx.compose.ui.res.painterResource(com.uacspoofer.mobile.R.drawable.glass_bg_logo),
            contentDescription = null,
            contentScale = androidx.compose.ui.layout.ContentScale.Fit,
            modifier = Modifier
                .fillMaxWidth(1.0f)
                .graphicsLayer { alpha = logoAlpha; scaleX = 1.12f; scaleY = 1.12f; translationY = -size.height * 0.03f },
        )
    }
}

/** Frosted card in our Glass theme; every other theme keeps its own fill and border. */
@Composable
internal fun Modifier.glassPanel(
    shape: androidx.compose.ui.graphics.Shape,
    fill: Color,
    border: Color,
    borderWidth: Dp = 1.dp,
    emphasized: Boolean = false,
    backing: Color = Color.Transparent,
): Modifier {
    if (com.uacspoofer.mobile.ui.theme.UacThemeState.theme != com.uacspoofer.mobile.ui.theme.AppTheme.GLASS) {
        return this.background(fill, shape).border(borderWidth, border, shape)
    }
    val pal = com.uacspoofer.mobile.ui.theme.UacThemeState.palette
    return this
        .clip(shape)
        .background(backing)
        .background(
            Brush.linearGradient(
                listOf(
                    Color.White.copy(alpha = 0.17f),
                    Color.White.copy(alpha = 0.06f),
                    pal.neonCyan.copy(alpha = 0.10f),
                ),
            ),
        )
        .then(if (emphasized) Modifier.background(pal.neonViolet.copy(alpha = 0.20f), shape) else Modifier)
        .border(
            if (emphasized) borderWidth + 0.5.dp else borderWidth,
            Brush.linearGradient(
                if (emphasized) {
                    listOf(pal.neonCyan.copy(alpha = 0.95f), pal.neonViolet.copy(alpha = 0.95f))
                } else {
                    listOf(Color.White.copy(alpha = 0.55f), pal.neonCyan.copy(alpha = 0.45f), pal.neonViolet.copy(alpha = 0.55f))
                },
            ),
            shape,
        )
}

/** Progress and success ring colours: the Glass theme's own cyan and violet, other themes keep theirs. */
@Composable
internal fun themeProgressColor(): Color =
    if (com.uacspoofer.mobile.ui.theme.UacThemeState.theme == com.uacspoofer.mobile.ui.theme.AppTheme.GLASS) {
        com.uacspoofer.mobile.ui.theme.UacThemeState.palette.neonCyan
    } else {
        UacColors.ConnectingCyan
    }

@Composable
internal fun themeDoneColor(): Color =
    if (com.uacspoofer.mobile.ui.theme.UacThemeState.theme == com.uacspoofer.mobile.ui.theme.AppTheme.GLASS) {
        com.uacspoofer.mobile.ui.theme.UacThemeState.palette.neonViolet
    } else {
        UacColors.ConnectedGreen
    }
