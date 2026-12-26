package com.uacspoofer.mobile.mci

internal object IranDirectRules {
    val DOMAINS = listOf(
        "geosite:category-ir",
        "geosite:category-bank-ir",
        "domain:ir",
        "regexp:\\.ir$",
        "domain:bmi.ir",
        "full:www.bmi.ir",
    )

    val PRIVATE_IPS = listOf(
        "geoip:private",
    )

    val IR_IPS = listOf(
        "geoip:ir",
    )

    private fun q(v: String) = v.replace("\\", "\\\\").replace("\"", "\\\"")
    fun domainsJson(): String = DOMAINS.joinToString(",") { "\"${q(it)}\"" }
    fun ipsJson(): String = PRIVATE_IPS.joinToString(",") { "\"$it\"" }
    fun irIpsJson(): String = IR_IPS.joinToString(",") { "\"$it\"" }
    fun allDirectIpsJson(): String =
        (PRIVATE_IPS + IR_IPS).joinToString(",") { "\"$it\"" }
}
