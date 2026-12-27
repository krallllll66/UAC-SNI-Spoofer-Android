package com.uacspoofer.mobile.platform

import com.uacspoofer.desktop.net.tunnel.WholeComputer

internal fun platformText(text: String): String = WholeComputer.homeText(text) ?: PC_TEXTS[text] ?: text

private const val LRI = "\u2068"
private const val LRI_LTR = "\u2066"
private const val PDI = "\u2069"

internal val PC_TEXTS: Map<String, String> = mapOf(
    "Tunnel (VPN)" to "Tunnel (automatic)",
    "تونل (VPN)" to "تونل (خودکار)",
    "Routes device traffic through the VPN, subject to your app routing rules." to
        "All programs on this PC use the connection. If that cannot start, only browsers do.",
    "ترافیک دستگاه طبق تنظیمات مسیریابی برنامه‌ها از VPN عبور می‌کند." to
        "همهٔ برنامه‌های این کامپیوتر وصل می‌شوند. اگر نشد، فقط مرورگرها وصل می‌شوند.",
    "Apps that you configure to use the proxy connect through it." to
        "Windows settings are not touched. Only programs in which you enter the proxy address yourself use it.",
    "برنامه‌هایی که برای استفاده از پروکسی تنظیم کرده‌اید از آن عبور می‌کنند." to
        "به تنظیمات ویندوز دست نمی‌زند. فقط برنامه‌هایی وصل می‌شوند که خودتان آدرس پروکسی را در آن‌ها وارد کنید.",
    "Set apps to 127.0.0.1 and this port. Applies to the next connection." to
        "In your programs, enter 127.0.0.1 and this port. Applies to the next connection.",
    "حالت اتصال برنامه‌ها" to "حالت اتصال",
    "DNS, TUN and transport options" to "DNS, speed and stability options",
    "تنظیمات DNS، تونل و روش انتقال" to "تنظیمات DNS، سرعت و پایداری",
    "Connects after reboot and when the app opens, if VPN permission is already granted." to
        "Connects when you open the app, and again when the internet comes back.",
    "اگر مجوز VPN را داده باشید، پس از روشن شدن دستگاه یا باز کردن برنامه، اتصال به‌طور خودکار برقرار می‌شود." to
        "با باز کردن برنامه، اتصال خودکار برقرار می‌شود. اگر اینترنت قطع شود و برگردد، دوباره وصل می‌شود.",
    "Needs Wi‑Fi" to "Needs a local network",
    "وای‌فای لازم است" to "شبکهٔ محلی لازم است",
    "VPN traffic on this phone. Session resets when you disconnect." to
        "VPN traffic on this PC. Session resets when you disconnect.",

    "Internet access blocked" to "Blocking until you reconnect",
    "دسترسی به اینترنت مسدود است" to "تا اتصال دوباره بسته می‌ماند",
    "If the VPN drops, other apps stay offline until you reconnect or turn this off. Tunnel mode only." to
        "If the connection drops, the internet stays closed until you reconnect or turn this off. Without the whole-computer tunnel this works only for browsers and programs that use the Windows proxy. Tunnel mode only.",
    "اگر VPN قطع شود، دسترسی برنامه‌ها به اینترنت بسته می‌شود. برای برقراری دسترسی، VPN را دوباره وصل کنید یا این گزینه را خاموش کنید. فقط در حالت تونل فعال است." to
        "اگر اتصال قطع شود، اینترنت بسته می‌ماند تا دوباره وصل شوید یا این گزینه را خاموش کنید. بدون تونل کل کامپیوتر، فقط برای مرورگرها و برنامه‌هایی کار می‌کند که از پروکسی ویندوز استفاده می‌کنند. فقط در حالت تونل فعال است.",
    "DNS Sinkhole. Locally blocks known tracker domains to improve speed and privacy." to
        "Known ad and tracker sites do not open in browsers and programs that use this connection.",
    "درخواست‌های DNS برای دامنه‌های شناخته‌شدهٔ تبلیغاتی و ردیاب‌ها روی دستگاه مسدود می‌شوند." to
        "سایت‌های شناخته‌شدهٔ تبلیغاتی و ردیاب، در مرورگرها و برنامه‌هایی که از این اتصال رد می‌شوند، باز نمی‌شوند.",

    // Settings of the engines
    "Keeps the connection alive so it doesn't drop. Lower = fewer drops, a bit more battery." to
        "Keeps the connection alive so it doesn't drop. Lower = fewer drops, a bit more data.",
    "اتصال رو زنده نگه می‌داره تا وسط کار قطع نشه؛ عدد کمتر یعنی قطعی کمتر ولی کمی باتری بیشتر." to
        "اتصال رو زنده نگه می‌داره تا وسط کار قطع نشه؛ عدد کمتر یعنی قطعی کمتر ولی کمی مصرف اینترنت بیشتر.",
    "Reconnects by itself if the link drops; only while the screen is on" to "Reconnects by itself if the link drops",
    "اگه اتصال قطع شد خودش وصلش می‌کنه؛ فقط وقتی صفحه روشنه" to "اگه اتصال قطع شد خودش وصلش می‌کنه",
    "One 256 KB test per session, screen on" to "One 256 KB test per session",
    "Fewer padding cells, less battery" to "Fewer padding cells, less data",
    "ترافیک اضافه کمتر؛ باتری کمتر مصرف می‌شه" to "ترافیک اضافه کمتر؛ اینترنت کمتر مصرف می‌شه",
    "Tor runtime is not bundled. Connect fails until libtor.so is present." to
        "The Tor program is missing. Please install the app again.",
    "موتور Tor در این نسخه نیست؛ تا libtor.so نباشد اتصال برقرار نمی‌شود." to
        "برنامهٔ Tor پیدا نشد. لطفاً برنامه را دوباره نصب کنید.",
    "Tor transport plugin is missing (libwebtunnel.so)." to
        "The program for Tor bridges is missing. Please install the app again.",
    "افزونهٔ پل‌های Tor (libwebtunnel.so) پیدا نشد." to
        "برنامهٔ پل‌های Tor پیدا نشد. لطفاً برنامه را دوباره نصب کنید.",
    "این گوشی از UAC PoW پشتیبانی نمی‌کند." to "UAC PoW روی این کامپیوتر اجرا نمی‌شود.",
    "Psiphon connects on its own; WARP is never started. Lighter on battery, harder through DPI." to
        "Psiphon connects on its own; WARP is never started. Lighter, but harder through DPI.",
    "Psiphon بدون WARP وصل می‌شود. مصرف باتری کمتر، ولی عبور از DPI سخت‌تر." to
        "Psiphon بدون WARP وصل می‌شود. سبک‌تر است، ولی عبور از DPI سخت‌تر.",
    "Lighter checks, less battery" to "Lighter checks",
    "بررسی‌های سبک‌تر؛ باتری کمتر مصرف می‌شه" to "بررسی‌های سبک‌تر",
    "Only the OOB desync (Android: oob-byte0-nottl first, then ttl1 variants; TLS 1.2 then 1.3). Winning method tried first next time. No relay, ECH or split hello." to
        "Only the OOB methods, one at a time. The one that works is tried first next time. No relay, ECH or split hello.",
    "HTTP/2, MTU, tunnels, logs" to "HTTP/2, tunnels, fingerprint",
    "HTTP/2، MTU، تونل، لاگ" to "HTTP/2، تونل، فینگرپرینت",
    "WireGuard over IPv6 only. Skipped quickly if this phone has no IPv6." to
        "WireGuard over IPv6 only. Skipped quickly if this PC has no IPv6.",
    "WireGuard فقط روی IPv6؛ اگر گوشی IPv6 نداشته باشد سریع رد می‌شود." to
        "WireGuard فقط روی IPv6؛ اگر کامپیوتر IPv6 نداشته باشد سریع رد می‌شود.",
    "هویت از گوشی پاک شد. اتصال بعدی هویت جدید می‌گیرد." to
        "هویت از این کامپیوتر پاک شد. اتصال بعدی هویت جدید می‌گیرد.",

    "Tap the button to connect" to "Click the button to connect",
    "Kill switch is on · tap to reconnect" to "Kill switch is on · click to reconnect",
    "Tap here" to "Click here",
    "Tap to dismiss" to "Click to dismiss",
    "Tap to select" to "Click to select",
    "tap to select" to "click to select",
    "برای انتخاب ضربه بزن" to "برای انتخاب کلیک کن",

    // Home screen
    "Creating device VPN interface" to "Preparing the connection",
    "Routing device traffic through UAC PoW" to "Sending traffic through UAC PoW",
    "Routing device traffic through WARP" to "Sending traffic through WARP",
    "Routing device traffic through Tor" to "Sending traffic through Tor",
    "دارم اینترنت گوشیت رو وصل می‌کنم" to "دارم اینترنتت رو وصل می‌کنم",
    "دارم ${LRI}VPN$PDI گوشیت رو می‌سازم" to "دارم اتصال رو آماده می‌کنم",
    "در حال عبور ترافیک دستگاه از ${LRI}Tor$PDI" to "در حال وصل کردن اینترنت از ${LRI}Tor$PDI",
    "ساخت VPN دستگاه" to "آماده کردن اتصال",
    "SIM changed…" to "Network changed…",
    "سیم‌کارت عوض شد…" to "شبکه عوض شد…",
    "SIM changed - reconnecting." to "Network changed - reconnecting.",
    "سیم‌کارت عوض شد؛ دارم دوباره وصل می‌کنم…" to "شبکه عوض شد؛ دارم دوباره وصل می‌کنم…",
    "Local Tor SOCKS only · no device VPN" to "Local Tor SOCKS only · Windows is not changed",
    "فقط SOCKS محلی Tor · بدون VPN دستگاه" to "فقط SOCKS محلی Tor · بدون تغییر در ویندوز",
    "Device VPN is routing through Tor" to "Your traffic goes through Tor",
    "VPN دستگاه از Tor می‌گذره" to "اینترنتت از Tor رد می‌شه",
    "Local UAC PoW SOCKS only · no device VPN" to "Local UAC PoW SOCKS only · Windows is not changed",
    "فقط SOCKS محلی UAC PoW · بدون VPN دستگاه" to "فقط SOCKS محلی UAC PoW · بدون تغییر در ویندوز",
    "Device VPN is routing through UAC PoW" to "Your traffic goes through UAC PoW",
    "VPN دستگاه از UAC PoW می‌گذره" to "اینترنتت از UAC PoW رد می‌شه",
    "Device VPN through OpenDirect" to "Connected through OpenDirect",
    "اتصال دستگاه از طریق OpenDirect" to "اتصال از طریق OpenDirect",
    "Local SOCKS only · no device VPN" to "Local SOCKS only · Windows is not changed",
    "فقط SOCKS محلی · بدون VPN دستگاه" to "فقط SOCKS محلی · بدون تغییر در ویندوز",

    // The Esc key does here what the back button does on a phone
    "Press back again to minimize" to "Press Esc again to minimize",
    "Press back again to exit completely" to "Press Esc again to exit completely",

    "No local Wi-Fi address. Phone and this device must share the same network." to
        "No local network found. The phone and this PC must be on the same network.",
    "وای‌فای محلی پیدا نشد. موبایل و این دستگاه باید روی یک شبکه باشند." to
        "شبکهٔ محلی پیدا نشد. موبایل و این کامپیوتر باید روی یک شبکه باشند.",
    "Scan this QR with a phone on the same Wi-Fi. Paste VLESS, Trojan or VMess on the page." to
        "Scan this QR with a phone on the same network as this PC. Paste VLESS, Trojan or VMess on the page.",
    "با موبایل روی همین وای‌فای این ${LRI_LTR}QR$PDI را اسکن کن. در صفحه، کانفیگ ${LRI_LTR}VLESS$PDI، ${LRI_LTR}Trojan$PDI یا ${LRI_LTR}VMess$PDI را بچسبان." to
        "با موبایلی که روی همین شبکه است این ${LRI_LTR}QR$PDI را اسکن کن. در صفحه، کانفیگ ${LRI_LTR}VLESS$PDI، ${LRI_LTR}Trojan$PDI یا ${LRI_LTR}VMess$PDI را بچسبان.",
    "با لمس دامنه، انتخاب شما برای اتصال بعدی ذخیره می‌شود." to
        "با کلیک روی دامنه، انتخاب شما برای اتصال بعدی ذخیره می‌شود.",

    "Tap Start to detect the network" to "Click Start to detect the network",
    "Tap profiles to mark them" to "Click profiles to mark them",
    "Tap + or the QR icon to import VLESS, Trojan or VMess" to "Click + or the QR icon to import VLESS, Trojan or VMess",
    "Tap + to import VLESS, Trojan or VMess" to "Click + to import VLESS, Trojan or VMess",
    "Tap the download icon to import" to "Click the download icon to import",
    "Tap a domain to save it for your next connection." to "Click a domain to save it for your next connection.",

    // Live path
    "گوشی" to "کامپیوتر",
    "از گوشی تا اینترنت، قدم به قدم" to "از کامپیوتر تا اینترنت، قدم به قدم",
    "Small download, screen on" to "Small download",
    "دانلود کوچک وقتی صفحه روشن است" to "دانلود کوچک",
    "دانلود کوچک وقتی صفحه روشنه" to "دانلود کوچک",
    "سازگاری libwebtunnel با پردازنده" to "سازگاری افزونهٔ پل با پردازنده",
    "every 60 s, screen on" to "every 60 s",
    "first watchdog tick, screen on" to "first watchdog tick",

    "Building Edge × DNS × tuning × MTU candidates" to "Building Edge × DNS × tuning candidates",
    "ترکیب‌های ${LRI_LTR}Edge × DNS × Tuning × MTU$PDI در حال ساخته‌شدنه" to
        "ترکیب‌های ${LRI_LTR}Edge × DNS × Tuning$PDI در حال ساخته‌شدنه",
    "Compare every resolver independently without repeating MTUs that cannot affect proxy traffic." to
        "Compare every resolver independently.",
    "هر ${LRI_LTR}Resolver$PDI مستقل بررسی می‌شه، بدون تکرار ${LRI_LTR}MTU${PDI}هایی که روی ترافیک Proxy اثری ندارن." to
        "هر ${LRI_LTR}Resolver$PDI مستقل بررسی می‌شه.",
    "The best 24 diverse route families are expanded into four real native MTUs." to
        "The best 24 diverse routes move on to the stability test.",
    "۲۴ خانواده برتر و متنوع، برای چهار ${LRI_LTR}MTU$PDI واقعی باز می‌شن." to
        "۲۴ مسیر برتر و متنوع به تست پایداری می‌رن.",

    "Floxu1/UAC-SNI-Spoofer-Android" to "Floxu1/UAC-SNI-Spoofer",

    // Update
    "The APK will be saved in Downloads." to "The file will be saved in your Downloads folder.",
    "To finish the update, open the Downloads folder on your phone and install this file:" to
        "To finish the update, close this app, open your Downloads folder and run this file:",
    "برای نصب نسخهٔ جدید، به پوشهٔ دانلودهای گوشی (${LRI_LTR}Downloads$PDI) برو و این فایل رو نصب کن:" to
        "برای نصب نسخهٔ جدید، این برنامه رو ببند، به پوشهٔ دانلودها (${LRI_LTR}Downloads$PDI) برو و این فایل رو اجرا کن:",
    "Downloaded. Open your Downloads folder and install the file." to
        "Downloaded. Open your Downloads folder and run the file.",
    "دانلود شد. به پوشهٔ دانلودها برو و فایل رو نصب کن." to "دانلود شد. به پوشهٔ دانلودها برو و فایل رو اجرا کن.",
)
