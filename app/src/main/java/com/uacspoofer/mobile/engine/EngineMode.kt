// SCD-COR Direct integration additions.
// Copyright (c) 2026 Floxu1 (behroozuac) - SCD-COR Direct contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// The license identifier and additional terms cover SCD-COR Direct contributions only.
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Pre-existing and third-party authorship, rights, and licenses are preserved.

package com.uacspoofer.mobile.engine

import com.uacspoofer.mobile.core.ConnectionState

enum class EngineMode(val id: String) {
    XRAY_CF("xray_cf"),
    TOR_WEBTUNNEL("tor_webtunnel"),
    UAC_POW("uac_pow"),
    /** Engine 4: SCD-COR Direct, serverless direct DPI bypass on the bundled Xray core. */
    UAC_DIRECT("uac_direct"),
    /** Engine 5: Foxy, account-backed relay transport (ported from MSN-GUARD, AGPL-3.0). */
    FOXY("foxy"),
    /** Engine 6: URnetwork, provider network on its own SDK core (ported from MLM VPN, GPL-3.0). */
    URNETWORK("urnetwork"),
    /** WARP+: WireGuard servers (Amnezia lists, Proton) chained through a free WARP account on the Xray core. */
    WARP_PLUS("warpplus");

    val isTor: Boolean get() = this == TOR_WEBTUNNEL
    val isXray: Boolean get() = this == XRAY_CF
    val isPow: Boolean get() = this == UAC_POW
    val isDirect: Boolean get() = this == UAC_DIRECT
    val isFoxy: Boolean get() = this == FOXY
    val isUrnetwork: Boolean get() = this == URNETWORK
    /** Methods that run their own tunnel through com.uacspoofer.mobile.engine.method. */
    val isMethod: Boolean get() = this == WARP_PLUS

    fun next(): EngineMode = when (this) {
        XRAY_CF -> TOR_WEBTUNNEL
        TOR_WEBTUNNEL -> UAC_POW
        UAC_POW -> UAC_DIRECT
        UAC_DIRECT -> FOXY
        FOXY -> URNETWORK
        URNETWORK -> WARP_PLUS
        WARP_PLUS -> XRAY_CF
    }

    fun toggled(): EngineMode = next()

    companion object {
        fun fromStored(raw: String?): EngineMode {
            val key = raw?.trim().orEmpty()
            if (key.equals("act_hitch", ignoreCase = true)) return UAC_DIRECT
            return entries.firstOrNull { it.id.equals(key, ignoreCase = true) } ?: XRAY_CF
        }
    }
}

enum class EngineModeChangeResult {
    APPLIED,
    BLOCKED_WHILE_ACTIVE,
}

fun canChangeEngineMode(state: ConnectionState): Boolean =
    state == ConnectionState.DISCONNECTED || state == ConnectionState.ERROR
