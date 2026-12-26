package com.uacspoofer.desktop.net.tunnel

import com.uacspoofer.mobile.engine.EngineMode

internal fun healsItself(running: EngineMode, before: NetworkPlace, now: NetworkPlace): Boolean =
    running.isPow && before.network != now.network
