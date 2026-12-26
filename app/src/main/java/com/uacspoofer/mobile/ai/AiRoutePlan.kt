package com.uacspoofer.mobile.ai

import com.uacspoofer.mobile.mci.MciEdge
import com.uacspoofer.mobile.profiles.ProxyProfile

data class AiRoutePlan(
    val profile: ProxyProfile,
    val edge: MciEdge,
    val domains: List<String> = AiRouteDomains.RULES,
) {
    val isUsable: Boolean
        get() = domains.isNotEmpty() && profile.id.isNotBlank()
}
