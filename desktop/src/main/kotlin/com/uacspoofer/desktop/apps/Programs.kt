package com.uacspoofer.desktop.apps

import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.WinNT
import com.uacspoofer.desktop.shell.AppFolders
import com.uacspoofer.desktop.shell.CrashRestart
import java.io.File

internal data class Program(val name: String, val path: String)

internal object Programs {
    private val finder by lazy {
        ProgramFinder(
            startMenus = listOf("APPDATA", "ProgramData").mapNotNull(System::getenv)
                .map { File(it, "Microsoft\\Windows\\Start Menu\\Programs") },
            readLinks = ShellLinks::read,
            running = ::runningPrograms,
            describe = FileDescription::read,
            windows = File(System.getenv("SystemRoot") ?: "C:\\Windows"),
            own = ProgramFinder.ownFiles(
                program = ProcessHandle.current().info().command().orElse(null)?.let(::File),
                engines = AppFolders.find().programs,
            ),
            isLocalDrive = { root -> Kernel32.INSTANCE.GetDriveType(root) in LOCAL_DRIVES },
        )
    }

    fun list(): List<Program> = finder.list()

    fun of(path: String): Program = finder.of(path)

    fun key(path: String): String = path.lowercase().replace(VERSION_ABOVE, "\\\\app-*\\\\$1")

    private val VERSION_ABOVE = Regex("\\\\app-\\d[^\\\\]*\\\\([^\\\\]+)$")
    private val LOCAL_DRIVES = setOf(WinNT.DRIVE_REMOVABLE, WinNT.DRIVE_FIXED)

    private fun runningPrograms(): List<String> =
        ProcessHandle.allProcesses().toList().mapNotNull { it.info().command().orElse(null) }
}

internal class ProgramFinder(
    private val startMenus: List<File>,
    private val readLinks: (List<File>) -> List<ShellLink>,
    private val running: () -> List<String>,
    private val describe: (path: String) -> String?,
    private val windows: File,
    private val own: List<File>,
    private val isLocalDrive: (root: String) -> Boolean,
) {
    private val ownPlaces by lazy { own.flatMap { listOf(it, File(real(it))) } }
    private val windowsPlaces by lazy { listOf(windows, File(real(windows))) }

    fun list(): List<Program> {
        val drives = HashMap<String, Boolean>()
        val programs = LinkedHashMap<String, Program>()
        fun add(path: String, name: () -> String) {
            val key = Programs.key(path)
            val known = programs[key]
            if (known == null) {
                programs[key] = Program(name(), path)
            } else if (compareVersions(versionOf(path), versionOf(known.path)) > 0) {
                programs[key] = known.copy(path = path)
            }
        }
        fromStartMenu(drives).forEach { add(it.path) { it.name } }
        fromRunning(drives).forEach { add(it) { describedName(it) } }
        return programs.values.toList()
    }

    fun of(path: String): Program {
        if (!isNear(path, HashMap())) return Program(File(path).nameWithoutExtension, path)
        return (existing(path) ?: path).let { Program(describedName(it), it) }
    }

    private fun fromStartMenu(drives: MutableMap<String, Boolean>): List<Program> {
        val files = startMenus.flatMap { menu ->
            menu.walkTopDown().maxDepth(MAX_DEPTH).filter { it.extension.equals("lnk", ignoreCase = true) && it.isFile }
        }
        return readLinks(files).sortedBy { it.arguments.isNotBlank() }.mapNotNull { program(it, drives) }
    }

    private fun program(link: ShellLink, drives: MutableMap<String, Boolean>): Program? {
        val name = link.file.nameWithoutExtension
        if (name.startsWith("uninstall", ignoreCase = true)) return null
        val hasArguments = link.arguments.isNotBlank()
        if (hasArguments && File(link.target).name.lowercase() in HOSTS) return null
        if (!isNear(link.target, drives)) return null
        val started = PROCESS_START.find(link.arguments)?.takeIf { File(link.target).name.equals("Update.exe", ignoreCase = true) }
        val target = if (started == null) link.target else newestBeside(File(link.target), started.groupValues[1].trim('"')) ?: return null
        val path = existing(target) ?: return null
        val file = File(path).name.lowercase()
        if (file.startsWith("unins") || file == "msiexec.exe") return null
        if (windowsPlaces.any { path.isIn(File(it, "Installer")) } || isOwn(path)) return null
        val isJob = hasArguments && isWindows(path)
        return Program(if (isJob) describedName(path) else name, path)
    }

    private fun newestBeside(updater: File, name: String): String? {
        if (name.any { it in "\\/:" }) return null
        return updater.parentFile?.listFiles().orEmpty()
            .filter { it.name.startsWith(VERSION_FOLDER, ignoreCase = true) && File(it, name).isFile }
            .map { File(it, name).path }
            .maxWithOrNull { a, b -> compareVersions(versionOf(a), versionOf(b)) }
    }

    private fun fromRunning(drives: MutableMap<String, Boolean>): List<String> =
        runCatching(running).getOrDefault(emptyList())
            .distinctBy { it.lowercase() }
            .filter { isNear(it, drives) && !isWindows(it) && !isOwn(it) }
            .mapNotNull(::existing)

    private fun isOwn(path: String) = ownPlaces.any { path.isIn(it) }

    private fun isWindows(path: String) = windowsPlaces.any { path.isIn(it) }

    private fun isNear(path: String, drives: MutableMap<String, Boolean>): Boolean =
        drive(path)?.let { drives.getOrPut(it) { isLocalDrive(it) } } ?: false

    private fun describedName(path: String): String =
        runCatching { describe(path) }.getOrNull()?.trim()?.ifEmpty { null } ?: File(path).nameWithoutExtension

    private fun existing(path: String): String? = runCatching {
        File(path).takeIf { it.isAbsolute && it.extension.equals("exe", ignoreCase = true) && it.isFile }?.let(::real)
    }.getOrNull()

    private fun real(file: File): String =
        runCatching { file.toPath().toRealPath().toString() }.recoverCatching { file.canonicalPath }.getOrDefault(file.path)

    companion object {
        private const val MAX_DEPTH = 20
        private const val VERSION_FOLDER = "app-"
        private val DRIVE = Regex("^([A-Za-z]):[\\\\/]")

        private val HOSTS = setOf(
            "chrome_proxy.exe", "msedge_proxy.exe", "java.exe", "javaw.exe", "python.exe", "pythonw.exe", "cmd.exe", "powershell.exe",
            "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "mmc.exe", "explorer.exe",
        )
        private val PROCESS_START = Regex("--processStart(?:AndWait)?[=\\s]+(\"[^\"]+\"|[^\\s\"]+)", RegexOption.IGNORE_CASE)

        fun ownFiles(program: File?, engines: File): List<File> {
            val folders = program?.takeIf { CrashRestart.isPackaged(it) }?.parentFile?.let { listOf(File(it, "app"), File(it, "runtime")) }
            return listOfNotNull(program, engines) + folders.orEmpty()
        }

        fun drive(path: String): String? = DRIVE.find(path)?.let { "${it.groupValues[1].uppercase()}:\\" }

        private fun versionOf(path: String): String =
            File(path).parentFile?.name.orEmpty().takeIf { it.startsWith(VERSION_FOLDER, ignoreCase = true) }.orEmpty().drop(VERSION_FOLDER.length)

        private fun String.isIn(place: File): Boolean =
            equals(place.path, ignoreCase = true) || startsWith(place.path.trimEnd('\\') + "\\", ignoreCase = true)

        private fun compareVersions(a: String, b: String): Int {
            val main = compareNumbers(a.substringBefore('-'), b.substringBefore('-'))
            if (main != 0) return main
            val (betaA, betaB) = a.substringAfter('-', "") to b.substringAfter('-', "")
            if (betaA.isEmpty() || betaB.isEmpty()) return betaB.length.compareTo(betaA.length)
            return compareNumbers(betaA, betaB)
        }

        private fun compareNumbers(a: String, b: String): Int {
            val (left, right) = numbers(a) to numbers(b)
            for (i in 0 until maxOf(left.size, right.size)) {
                val order = (left.getOrNull(i) ?: 0).compareTo(right.getOrNull(i) ?: 0)
                if (order != 0) return order
            }
            return 0
        }

        private fun numbers(text: String): List<Long> = Regex("\\d+").findAll(text).map { it.value.toLongOrNull() ?: Long.MAX_VALUE }.toList()
    }
}
