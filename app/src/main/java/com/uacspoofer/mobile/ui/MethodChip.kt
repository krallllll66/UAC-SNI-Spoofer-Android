// Home: the connection method in use, one tap to change it.
package com.uacspoofer.mobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.engine.EngineModeStore
import com.uacspoofer.mobile.ui.theme.UacColors

@Composable
internal fun MethodChip(accent: Color, onClick: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val store = remember(context) { EngineModeStore.get(context) }
    val mode by store.mode.collectAsStateWithLifecycle()
    val shape = RoundedCornerShape(50)
    Row(
        Modifier
            .padding(top = 6.dp)
            .clip(shape)
            .background(accent.copy(alpha = 0.12f))
            .border(1.dp, accent.copy(alpha = 0.45f), shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            homeText("Method: ", "روش: ") + mode.displayName(),
            color = UacColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium,
            fontFamily = homeLocalizedFont(),
        )
        Text("  ▾", color = accent, fontSize = 12.sp)
    }
}

@Composable
internal fun com.uacspoofer.mobile.engine.EngineMode.displayName(): String = when (this) {
    com.uacspoofer.mobile.engine.EngineMode.XRAY_CF -> "Xray"
    com.uacspoofer.mobile.engine.EngineMode.TOR_WEBTUNNEL -> "Tor Bridge"
    com.uacspoofer.mobile.engine.EngineMode.UAC_POW -> homeText("PoW (auto)", "PoW (خودکار)")
    com.uacspoofer.mobile.engine.EngineMode.UAC_DIRECT -> "Direct"
    com.uacspoofer.mobile.engine.EngineMode.FOXY -> "Foxy"
    com.uacspoofer.mobile.engine.EngineMode.URNETWORK -> "URnetwork"
    com.uacspoofer.mobile.engine.EngineMode.AMNEZIA -> "Amnezia"
    com.uacspoofer.mobile.engine.EngineMode.WARP -> "WARP"
}
