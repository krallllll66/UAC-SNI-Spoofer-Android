// SCD-COR home screen: Nabznet-style glass/dark look on top of the UAC connection engine.
// The connection logic (UacVpnService, engines, key fetch) is untouched; this only replaces the home UI.
// Engine code: UAC SNI Spoofer by Floxu1, AGPL-3.0.
package com.uacspoofer.mobile.ui

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Menu
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.uacspoofer.mobile.core.ConnectionState
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.colorsFor
import com.uacspoofer.mobile.ui.theme.styleTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

private val ScdGlass = Color(0x1AFFFFFF)
private val ScdGlassBorder = Color(0x33FFFFFF)

private data class ScdIpInfo(val ip: String, val country: String, val flag: String)

private fun flagEmoji(code: String): String {
    if (code.length != 2) return ""
    val up = code.uppercase()
    return String(Character.toChars(0x1F1E6 + (up[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (up[1] - 'A')))
}

private suspend fun fetchIpInfo(): ScdIpInfo? = withContext(Dispatchers.IO) {
    runCatching {
        val c = URL("https://ipwho.is/?fields=ip,country,country_code,success").openConnection() as HttpURLConnection
        c.connectTimeout = 8000
        c.readTimeout = 8000
        c.inputStream.bufferedReader().use { r ->
            val j = JSONObject(r.readText())
            if (!j.optBoolean("success", true)) return@runCatching null
            ScdIpInfo(j.optString("ip"), j.optString("country"), flagEmoji(j.optString("country_code")))
        }
    }.getOrNull()
}

@Composable
internal fun ScdHomeScreen(
    state: ConnectionState,
    onPrimaryAction: () -> Unit,
    onMenuClick: () -> Unit,
    onConfigClick: () -> Unit,
    modeLabel: String,
) {
    val connected = state == ConnectionState.CONNECTED
    val connecting = state == ConnectionState.CONNECTING
    val failed = state == ConnectionState.ERROR
    // Colours follow the theme chosen in Settings (Classic / Neon / Solaris).
    val tokens = styleTokens()
    val accent = colorsFor(state).accent
    val bgColors = if (tokens != null) listOf(tokens.bgTop, tokens.bgMid, tokens.bgBottom)
    else listOf(UacColors.BackgroundTop, UacColors.BackgroundMiddle, UacColors.BackgroundBottom)
    val cardFill = tokens?.cardFillStart?.copy(alpha = 0.55f) ?: ScdGlass
    val cardEdge = tokens?.cardBorderColor?.copy(alpha = 0.6f) ?: ScdGlassBorder
    var ip by remember { mutableStateOf<ScdIpInfo?>(null) }
    LaunchedEffect(state) {
        ip = null
        if (connected) {
            repeat(3) { attempt ->
                if (ip == null) {
                    ip = fetchIpInfo()
                    if (ip == null) kotlinx.coroutines.delay(1500L * (attempt + 1))
                }
            }
        }
    }
    var lastTap by remember { mutableStateOf(0L) }

    Box(
        Modifier
            .fillMaxSize()
            .background(Brush.verticalGradient(bgColors))
    ) {
        // soft state glow behind the orb
        Box(
            Modifier
                .align(Alignment.Center)
                .size(360.dp)
                .background(Brush.radialGradient(listOf(accent.copy(alpha = 0.22f), Color.Transparent)), CircleShape)
        )
        Column(
            Modifier
                .fillMaxSize()
                .padding(WindowInsets.safeDrawing.asPaddingValues())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.size(44.dp).clip(CircleShape).background(ScdGlass)
                        .border(1.dp, ScdGlassBorder, CircleShape).clickable(onClick = onMenuClick),
                    contentAlignment = Alignment.Center,
                ) { Icon(Icons.Rounded.Menu, null, tint = Color.White) }
                Text(
                    "SCD-COR", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center, modifier = Modifier.weight(1f),
                )
                Box(Modifier.size(44.dp))
            }

            Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(18.dp)) {
                    Box(
                        Modifier
                            .size(190.dp)
                            .clip(CircleShape)
                            .background(Brush.verticalGradient(listOf(accent.copy(alpha = 0.28f), Color(0x10FFFFFF))))
                            .border(2.dp, accent, CircleShape)
                            .clickable {
                                // debounce: rapid taps while the tunnel starts/stops caused jumps
                                val now = android.os.SystemClock.elapsedRealtime()
                                if (now - lastTap > 900L) {
                                    lastTap = now
                                    onPrimaryAction()
                                }
                            },
                        contentAlignment = Alignment.Center,
                    ) {
                        if (connecting) {
                            CircularProgressIndicator(
                                modifier = Modifier.fillMaxSize().padding(6.dp), color = accent, strokeWidth = 3.dp,
                            )
                        }
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            ScdPowerIcon(accent, connecting)
                            Text(
                                when (state) {
                                    ConnectionState.CONNECTED -> "متصل"
                                    ConnectionState.CONNECTING -> "در حال اتصال..."
                                    ConnectionState.DISCONNECTING -> "در حال قطع..."
                                    else -> "اتصال"
                                },
                                color = Color.White, fontSize = 17.sp, fontWeight = FontWeight.Bold, maxLines = 1,
                            )
                        }
                    }
                    Text(
                        when (state) {
                            ConnectionState.CONNECTED -> "لمس برای قطع"
                            ConnectionState.CONNECTING -> "لمس برای توقف"
                            ConnectionState.ERROR -> "اتصال ناموفق بود؛ دوباره تلاش کن"
                            else -> "لمس برای اتصال"
                        },
                        color = Color(0xB3FFFFFF), fontSize = 12.sp,
                    )
                }
            }

            // glass cards: method + IP (flag lives here, not inside the button)
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                ScdGlassCard(cardFill, cardEdge, Modifier.clickable(onClick = onConfigClick)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("روش اتصال", color = Color(0x99FFFFFF), fontSize = 11.sp)
                            Text(modeLabel, color = Color.White, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                        Icon(Icons.Rounded.Tune, null, tint = accent)
                    }
                }
                ScdGlassCard(cardFill, cardEdge) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("آی‌پی", color = Color(0x99FFFFFF), fontSize = 11.sp)
                            Text(
                                when {
                                    !connected -> "—"
                                    ip == null -> "در حال تشخیص..."
                                    else -> ip!!.ip
                                },
                                color = Color.White, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, maxLines = 1,
                            )
                            ip?.let { Text(it.country, color = Color(0xB3FFFFFF), fontSize = 12.sp) }
                        }
                        ip?.takeIf { it.flag.isNotEmpty() }?.let { Text(it.flag, fontSize = 30.sp) }
                    }
                }
            }
        }
    }
}

@Composable
private fun ScdPowerIcon(tint: Color, spinning: Boolean) {
    val angle = if (spinning) {
        val t = rememberInfiniteTransition(label = "scdSpin")
        t.animateFloat(
            initialValue = 0f, targetValue = 360f,
            animationSpec = infiniteRepeatable(tween(1100, easing = LinearEasing), RepeatMode.Restart),
            label = "scdSpinAngle",
        ).value
    } else 0f
    Icon(
        Icons.Rounded.PowerSettingsNew, null, tint = tint,
        modifier = Modifier.size(34.dp).graphicsLayer { rotationZ = angle },
    )
}

@Composable
private fun ScdGlassCard(fill: Color, edge: Color, modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Box(
        modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(fill)
            .border(1.dp, edge, RoundedCornerShape(20.dp))
            .padding(horizontal = 16.dp, vertical = 12.dp),
    ) { content() }
}
