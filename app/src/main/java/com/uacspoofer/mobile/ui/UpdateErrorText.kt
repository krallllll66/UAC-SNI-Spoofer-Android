package com.uacspoofer.mobile.ui

internal fun updateErrorText(message: String, persian: Boolean): String = when {
    message == "Allow storage access to save the APK in Downloads." ->
        if (persian) "برای ذخیرهٔ فایل نصب در پوشهٔ دانلودها، اجازهٔ دسترسی به حافظه را بدهید." else message
    message == "Could not check GitHub Releases" ->
        if (persian) "بررسی نسخه‌های جدید ${supportLtr("GitHub")} انجام نشد" else message
    message == "The update could not be downloaded" ->
        if (persian) "به‌روزرسانی دانلود نشد" else message
    message.startsWith("GitHub Releases returned HTTP ") ->
        if (persian) {
            "${supportLtr("GitHub Releases")} با خطای ${supportLtr("HTTP ${message.substringAfterLast(' ')}")} پاسخ داد"
        } else {
            message
        }
    message.startsWith("Download failed (code ") ->
        if (persian) "دانلود انجام نشد ${supportLtr(message.substringAfter("Download failed "))}" else message
    message == "Download stopped unexpectedly" ->
        if (persian) "دانلود ناگهان متوقف شد" else message
    message == "The latest release has no readable version" ->
        if (persian) "نسخه ${supportLtr("Release")} جدید قابل تشخیص نیست" else message
    message.startsWith("Release ") && "does not include a signed APK" in message ->
        if (persian) "این ${supportLtr("Release")} فایل ${supportLtr("APK")} امضاشده‌ی همین معماری رو نداره" else message
    message == "Downloaded file is damaged" ->
        if (persian) "فایل دانلودشده سالم نرسید. لطفاً دوباره دانلود کن."
        else "The downloaded file was damaged on the way. Please download it again."
    message == "No way to the update server" ->
        if (persian) "از این شبکه به سرور به‌روزرسانی راهی نیست. اول وصل شو، بعد دوباره امتحان کن."
        else "The update server cannot be reached from this network. Connect first, then try again."
    message.startsWith("Download failed (HTTP ") -> {
        val status = message.substringAfter("(HTTP ").substringBefore(')')
        if (persian) "سرور به‌روزرسانی فایل را نداد (خطای ${supportLtr(status)}). کمی بعد دوباره امتحان کن."
        else "The update server refused the download (error $status). Please try again later."
    }
    message.startsWith("Download is incomplete") ||
        message == "The server sent another part of the file" ||
        message == "The saved part does not fit the file on the server" ||
        message == "The file is larger than the release states" ->
        if (persian) "دانلود نیمه‌کاره ماند. دوباره امتحان کن." else "The download stopped before the end. Please try again."
    message == "The file could not be saved" ->
        if (persian) "فایل ذخیره نشد. کمی فضا خالی کن و دوباره امتحان کن."
        else "The file could not be saved. Free some space and try again."
    message == "The Downloads folder is unavailable" || message.endsWith("Download Manager is unavailable") ->
        if (persian) "پوشهٔ دانلودها الان در دسترس نیست. کمی بعد دوباره امتحان کن."
        else "The Downloads folder cannot be used right now. Please try again later."
    message == "Downloaded file is no longer available" ->
        if (persian) "فایل دانلودشده دیگر سر جایش نیست. لطفاً دوباره دانلود کن."
        else "The downloaded file is gone. Please download it again."
    message.startsWith("The release ") && message.endsWith(" does not use HTTPS") ->
        if (persian) "این نسخه را نمی‌شود امن دانلود کرد. منتظر نسخهٔ بعدی بمان."
        else "This release cannot be downloaded safely. Please wait for the next one."
    else -> if (persian) "به‌روزرسانی انجام نشد. دوباره امتحان کن." else "The update did not work. Please try again."
}
