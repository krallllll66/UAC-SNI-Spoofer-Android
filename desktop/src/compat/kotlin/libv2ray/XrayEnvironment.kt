package libv2ray

import com.sun.jna.platform.win32.Kernel32
import java.io.File

object XrayEnvironment {
    internal const val ASSETS = "XRAY_LOCATION_ASSET"

    fun setAssetFolder(folder: File) {
        check(Kernel32.INSTANCE.SetEnvironmentVariable(ASSETS, folder.absolutePath)) {
            "SetEnvironmentVariable failed: ${Kernel32.INSTANCE.GetLastError()}"
        }
    }
}