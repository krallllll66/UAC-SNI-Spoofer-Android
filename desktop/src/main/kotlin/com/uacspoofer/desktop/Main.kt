package com.uacspoofer.desktop

import com.uacspoofer.desktop.shell.AppShell

fun main() {
    System.setProperty("http.keepAlive", "false")
    System.setProperty("sun.awt.noerasebackground", "true")
    AppShell().run()
}
