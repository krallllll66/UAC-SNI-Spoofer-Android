package com.uacspoofer.desktop.shell

import java.io.File

internal class AppFolders(val data: File, val programs: File) {
    fun missing(): List<String> = ENGINES.filterNot { File(programs, it).isFile }

    val noEngines: Boolean get() = missing().size == ENGINES.size

    companion object {
        val ENGINES = listOf(
            "aether.dll", "aether_jni.dll", "Direct.dll", "direct_jni.dll",
            "uac-xray.exe", "uac-psiphon.exe", "uac-tor.exe", "uac-pt.exe", "uac-byedpi.exe",
            "uac-openvpn.exe", "uac-guard.exe",
        )

        fun find(
            property: (String) -> String? = System::getProperty,
            environment: (String) -> String? = System::getenv,
            workingDir: File = File("").absoluteFile,
            program: File? = ProcessHandle.current().info().command().orElse(null)?.let(::File),
        ): AppFolders {
            val data = property("uac.dataDir")?.takeIf { it.isNotBlank() }?.let(::File)
                ?: File(
                    environment("LOCALAPPDATA")?.takeIf { it.isNotBlank() }
                        ?: "${property("user.home")}\\AppData\\Local",
                    "UacSniSpoofer",
                )
            val packaged = property("compose.application.resources.dir")?.let(::File)
            val besideProgram = program?.parentFile?.let { File(it, "app/resources") }
            val fromSources = listOf("runtime/windows-x64", "desktop/runtime/windows-x64").map { File(workingDir, it) }
            val candidates = listOfNotNull(packaged, besideProgram) + fromSources
            val programs = candidates.firstOrNull { folder -> ENGINES.any { File(folder, it).isFile } }
                ?: candidates.first()
            return AppFolders(data.absoluteFile, programs.absoluteFile)
        }
    }
}
