package com.uacspoofer.mobile.platform

import android.content.Context
import java.io.File

internal object NativePrograms {
    fun file(context: Context, library: String): File =
        File(context.applicationInfo.nativeLibraryDir, library)
}
