package com.uacspoofer.desktop.net.tunnel

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.uacspoofer.desktop.net.TrafficWay

internal class TunnelSettings(private val preferences: SharedPreferences) {
    constructor(context: Context) : this(context.getSharedPreferences(FILE, Context.MODE_PRIVATE))

    var wholeComputer: Boolean
        get() = preferences.getBoolean("whole_computer", true)
        set(value) = preferences.edit().putBoolean("whole_computer", value).apply()

    var explained: Boolean
        get() = preferences.getBoolean("question_explained", false)
        set(value) = preferences.edit().putBoolean("question_explained", value).apply()

    companion object {
        const val FILE = "windows_tunnel"
    }
}

internal data class WholeComputerView(
    val on: Boolean = true,
    val way: TrafficWay = TrafficWay.NONE,
    val problem: TunnelProblem? = null,
    val asking: Boolean = false,
    val building: Boolean = false,
    val mode: SplitMode = SplitMode.ALL,
)

internal object WholeComputer {
    var view by mutableStateOf(WholeComputerView())

    @Volatile
    var onSwitch: (Boolean) -> Unit = {}

    @Volatile
    var onAskAgain: () -> Unit = {}

    fun homeText(text: String): String? {
        val persian = when (text) {
            in TunnelTexts.HOME_PERSIAN -> true
            in TunnelTexts.HOME_ENGLISH -> false
            else -> return null
        }
        return TunnelTexts(persian).home(view)
    }
}

internal class TunnelTexts(private val persian: Boolean) {
    private fun say(english: String, fa: String) = if (persian) fa else english

    val title get() = say("Whole computer", "کل کامپیوتر")
    val askAgain get() = say("Try again", "تلاش دوباره")
    fun help(mode: SplitMode = SplitMode.ALL) =
        when (mode) {
            SplitMode.ALL -> say("All programs of this computer go through the app. ", "همهٔ برنامه‌های این کامپیوتر از این اتصال رد می‌شوند. ")
            SplitMode.EXCEPT -> say(
                "The programs of this computer go through the app, but those chosen in App Bypass stay outside. ",
                "برنامه‌های این کامپیوتر از این اتصال رد می‌شوند، ولی آن‌هایی که در «عبور انتخابی برنامه‌ها» انتخاب کرده‌اید بیرون می‌مانند. ",
            )
            SplitMode.ONLY -> say(
                "Only the programs chosen in App Bypass go through the app. ",
                "فقط برنامه‌هایی که در «عبور انتخابی برنامه‌ها» انتخاب کرده‌اید از این اتصال رد می‌شوند. ",
            )
        } + say(
            "Windows asks for your permission once each time you start the app. " +
                "If this is off or Windows does not allow it, only browsers and some programs are connected.",
            "هر بار که برنامه را باز می‌کنید، ویندوز یک بار اجازه می‌خواهد. " +
                "اگر این گزینه خاموش باشد یا ویندوز اجازه ندهد، فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند.",
        )

    val explanation
        get() = say(
            "To connect all programs of this computer, Windows is about to ask for your permission.\n\n" +
                "Please choose \"Yes\" in the next window.\n\n" +
                "If you choose \"No\", the app still works, but only browsers and some programs are connected.",
            "برای اینکه همهٔ برنامه‌های این کامپیوتر وصل شوند، ویندوز از شما اجازه می‌خواهد.\n\n" +
                "لطفاً در پنجرهٔ بعدی «بله» (Yes) را بزنید.\n\n" +
                "اگر «خیر» (No) را بزنید، برنامه باز هم کار می‌کند، ولی فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند.",
        )

    private val asking
        get() = say("Windows is asking for permission. Please choose \"Yes\".", "ویندوز اجازه می‌خواهد. لطفاً «بله» را بزنید.")

    fun reason(problem: TunnelProblem): String = when (problem) {
        TunnelProblem.DENIED -> say(
            "Only browsers and some programs are connected, because Windows was not given permission.",
            "فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند، چون به ویندوز اجازه داده نشد.",
        )
        TunnelProblem.NO_ADMIN -> say(
            "Only browsers and some programs are connected, because this Windows account may not allow more.",
            "فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند، چون این حساب ویندوز اجازهٔ بیشتری ندارد.",
        )
        TunnelProblem.MISSING -> say(
            "Only browsers and some programs are connected, because an antivirus has probably removed a file of the app.",
            "فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند، چون احتمالاً آنتی‌ویروس یک فایل برنامه را پاک کرده است.",
        )
        TunnelProblem.BLOCKED -> say(
            "Only browsers and some programs are connected, because Windows or an antivirus blocked the tunnel.",
            "فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند، چون ویندوز یا آنتی‌ویروس جلوی تونل را گرفت.",
        )
        TunnelProblem.OTHER_VPN -> say(
            "Only browsers and some programs are connected, because another VPN is on. Turn that VPN off, then connect again.",
            "فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند، چون یک VPN دیگر روشن است. آن را خاموش کنید و دوباره وصل شوید.",
        )
        TunnelProblem.NO_TRAFFIC -> say(
            "Only browsers and some programs are connected, because no internet came through the tunnel.",
            "فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند، چون اینترنت از تونل رد نشد.",
        )
        TunnelProblem.LOST -> say(
            "Only browsers and some programs are connected, because the tunnel closed suddenly.",
            "فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند، چون تونل ناگهان بسته شد.",
        )
        TunnelProblem.FAILED -> say(
            "Only browsers and some programs are connected, because the tunnel could not start.",
            "فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند، چون تونل روشن نشد.",
        )
    }

    private fun connected(mode: SplitMode) = when (mode) {
        SplitMode.ALL -> say("On. All programs go through this connection.", "روشن. همهٔ برنامه‌ها از این اتصال رد می‌شوند.")
        SplitMode.EXCEPT -> say(
            "On. The programs chosen in App Bypass stay outside, all others go through this connection.",
            "روشن. برنامه‌هایی که در «عبور انتخابی برنامه‌ها» انتخاب کرده‌اید بیرون می‌مانند و بقیه از این اتصال رد می‌شوند.",
        )
        SplitMode.ONLY -> say(
            "On. Only the programs chosen in App Bypass go through this connection.",
            "روشن. فقط برنامه‌هایی که در «عبور انتخابی برنامه‌ها» انتخاب کرده‌اید از این اتصال رد می‌شوند.",
        )
    }

    private fun building(mode: SplitMode) = when (mode) {
        SplitMode.ALL -> say("Connecting all programs of this computer…", "در حال وصل کردن همهٔ برنامه‌ها…")
        SplitMode.EXCEPT -> say("Connecting the programs, except those chosen in App Bypass…", "در حال وصل کردن برنامه‌ها، به‌جز آن‌هایی که بیرون می‌مانند…")
        SplitMode.ONLY -> say("Connecting the chosen programs…", "در حال وصل کردن برنامه‌های انتخاب‌شده…")
    }

    fun status(view: WholeComputerView): String = when {
        !view.on -> say("Off. Only browsers and some programs are connected.", "خاموش. فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند.")
        view.asking -> asking
        view.way == TrafficWay.TUNNEL -> connected(view.mode)
        view.problem != null -> reason(view.problem)
        view.building -> building(view.mode)
        view.way == TrafficWay.PROXY -> say("On, from the next connection.", "روشن، از اتصال بعدی.")
        else -> say("On", "روشن")
    }

    fun home(view: WholeComputerView): String? = when {
        !view.on || view.way != TrafficWay.PROXY -> null
        view.asking -> asking
        else -> view.problem?.let(::reason)
    }

    companion object {
        val HOME_ENGLISH = setOf(
            "Device VPN is routing through Tor",
            "Device VPN is routing through UAC PoW",
            "Device VPN through OpenDirect",
            "Connected · UAC Direct (simple mode)",
            "Connected · UAC Direct",
            "Direct, no server · IP-blocked sites stay unreachable",
            "Your connection is secure",
        )
        val HOME_PERSIAN = setOf(
            "VPN دستگاه از Tor می‌گذره",
            "VPN دستگاه از UAC PoW می‌گذره",
            "اتصال دستگاه از طریق OpenDirect",
            "اتصال برقرار است · UAC Direct (حالت ساده)",
            "اتصال برقرار است · UAC Direct",
            "مستقیم و بدون سرور · سایت‌هایی که IPشون بسته‌ست باز نمی‌شن",
            "اتصال شما امنه",
        )
    }
}
