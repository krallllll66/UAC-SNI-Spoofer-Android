package com.uacspoofer.desktop.shell

import android.util.Log
import com.uacspoofer.desktop.runtime.DataFolderException
import java.io.File

internal class ShellTexts(persian: Boolean) {
    val open = if (persian) "باز کردن برنامه" else "Open"
    val connect = if (persian) "اتصال" else "Connect"
    val disconnect = if (persian) "قطع اتصال" else "Disconnect"
    val pause = if (persian) "توقف موقت" else "Pause"
    val resume = if (persian) "ادامه" else "Resume"
    val disconnecting = if (persian) "در حال قطع اتصال…" else "Disconnecting…"
    val exit = if (persian) "خروج" else "Exit"
    val notConnected = if (persian) "متصل نیست" else "Not connected"
    val stillRunningTitle = if (persian) "برنامه هنوز روشن است" else "The app is still running"
    val stillRunning =
        if (persian) {
            "اتصال شما قطع نشده است. برای دیدن دوباره‌ی برنامه، روی نشان آن کنار ساعت بزنید."
        } else {
            "Your connection stays on. To see the app again, click its icon next to the clock."
        }

    val connectionLostTitle = if (persian) "اتصال قطع شد" else "Connection lost"
    val connectionLost =
        if (persian) {
            "اتصال شما قطع شد. برای وصل شدن دوباره، برنامه را باز کنید."
        } else {
            "Your connection was lost. Open the app to connect again."
        }

    val connectFailedTitle = if (persian) "وصل نشد" else "Not connected"
    val connectFailed =
        if (persian) {
            "برنامه وصل نشد. برای امتحان دوباره، برنامه را باز کنید."
        } else {
            "The app did not connect. Open the app to try again."
        }

    val settingsNotSaved =
        if (persian) {
            "برنامه نمی‌تواند تنظیمات شما را نگه دارد. شاید جای خالی دیسک تمام شده باشد."
        } else {
            "The app cannot save your settings. Is the disk full?"
        }

    val proxyFailed =
        if (persian) {
            "\u202Bبرنامه نتوانست تنظیم پروکسی ویندوز را عوض کند. برای همین اتصال قطع شد.\u202C\n" +
                "\u202Bشاید آنتی‌ویروس جلوی یکی از فایل‌های برنامه (uac-guard.exe) را گرفته باشد.\u202C\n" +
                "\u202Bلطفاً دوباره وصل شوید.\u202C"
        } else {
            "The app could not change the Windows proxy setting, so it has disconnected.\n" +
                "Perhaps an antivirus program blocks one of its files (uac-guard.exe).\nPlease try to connect again."
        }

    companion object {
        private const val REINSTALL_FA = "\u202Bلطفاً برنامه را دوباره نصب کنید.\u202C"
        private const val REINSTALL_EN = "Please install the app again."

        const val ENGINES_MISSING =
            "\u202Bفایل‌های برنامه پیدا نشدند.\u202C\n$REINSTALL_FA\n\nThe program files were not found.\n$REINSTALL_EN"

        const val CRASHED = "\u202Bبرنامه به خاطر یک خطا بسته شد. لطفاً دوباره بازش کنید.\u202C\n\n" +
            "The app closed because of an error. Please open it again."

        const val START_FAILED = "\u202Bبرنامه باز نشد.\u202C\n\nThe app could not start."

        private const val NO_DATA_FOLDER =
            "\u202Bبرنامه نمی‌تواند در پوشه‌ی خودش چیزی بنویسد. شاید دیسک پر شده یا آنتی‌ویروس جلوی آن را گرفته باشد.\u202C\n\n" +
                "The app cannot write to its own folder. Perhaps the disk is full or an antivirus program blocks it."

        fun startFailed(error: Throwable, data: File?): String {
            val folder = data?.path ?: "?"
            if (generateSequence(error) { it.cause }.take(10).any { it is DataFolderException }) return "$NO_DATA_FOLDER\n\n$folder"
            val words = Log.withoutSecrets(error.message.orEmpty()).take(300)
            return "$START_FAILED\n\n${error.javaClass.simpleName}: $words\n$folder"
        }

        fun someMissing(names: List<String>): String =
            "\u202Bبعضی از فایل‌های برنامه نیستند. شاید آنتی‌ویروس آن‌ها را پاک کرده باشد.\u202C\n$REINSTALL_FA\n\n" +
                "Some program files are missing. An antivirus program may have removed them.\n$REINSTALL_EN\n\n" +
                names.joinToString("\n")
    }
}
