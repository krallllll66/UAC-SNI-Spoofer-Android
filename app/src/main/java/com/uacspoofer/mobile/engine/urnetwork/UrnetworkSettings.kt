// URnetwork engine for SCD-COR. Choices ported from MLM VPN (GPL-3.0, github.com/mlmvpn/mlmvpn_android).
package com.uacspoofer.mobile.engine.urnetwork

import android.content.Context

/** The URnetwork engine's own choices. */
object UrnetworkSettings {
    private fun prefs(ctx: Context) =
        ctx.applicationContext.getSharedPreferences("urnetwork", Context.MODE_PRIVATE)

    /** URnetwork's own ad and tracker blocker. Off by default. */
    fun blocker(ctx: Context): Boolean = prefs(ctx).getBoolean("blocker", false)
    fun setBlocker(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean("blocker", on).apply()

    /** The chosen location as the core reads it (a ConnectLocation in JSON); "" = the best available. */
    fun location(ctx: Context): String = prefs(ctx).getString("location", "").orEmpty()
    fun locationName(ctx: Context): String? = prefs(ctx).getString("location_name", null)?.ifBlank { null }
    fun locationCode(ctx: Context): String? = prefs(ctx).getString("location_cc", null)?.ifBlank { null }

    fun setLocation(ctx: Context, json: String, name: String, code: String) =
        prefs(ctx).edit().putString("location", json).putString("location_name", name).putString("location_cc", code).apply()

    fun setBest(ctx: Context) =
        prefs(ctx).edit().remove("location").remove("location_name").remove("location_cc").apply()

    /** Resolvers the core itself uses for the few names it resolves; "" = the core's default. */
    fun dns(ctx: Context): String = prefs(ctx).getString("dns", "").orEmpty()
    fun setDns(ctx: Context, value: String) = prefs(ctx).edit().putString("dns", value.trim()).apply()

    /** Destinations that leave on the phone's own connection and never reach a provider. */
    fun directList(ctx: Context): String = prefs(ctx).getString("route_direct", "").orEmpty()
    fun setDirectList(ctx: Context, value: String) = prefs(ctx).edit().putString("route_direct", value).apply()

    /** Destinations that are dropped. */
    fun blockList(ctx: Context): String = prefs(ctx).getString("route_block", "").orEmpty()
    fun setBlockList(ctx: Context, value: String) = prefs(ctx).edit().putString("route_block", value).apply()

    /** Iranian names (.ir) go direct. */
    fun irDirect(ctx: Context): Boolean = prefs(ctx).getBoolean("ir_direct", false)
    fun setIrDirect(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean("ir_direct", on).apply()

    fun cachedUsage(ctx: Context): String? = prefs(ctx).getString("usage", null)
    fun saveUsage(ctx: Context, json: String) = prefs(ctx).edit().putString("usage", json).apply()
    fun clearUsage(ctx: Context) = prefs(ctx).edit().remove("usage").apply()

    fun cachedLocations(ctx: Context): String? = prefs(ctx).getString("locations", null)
    fun saveLocations(ctx: Context, json: String) = prefs(ctx).edit().putString("locations", json).apply()
}
