import java.io.ByteArrayOutputStream
import java.net.URI
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

val programName = "UacSniSpoofer"
val here = file("${extra["uacPackaging"]}")
val versionName = "${extra["uacVersionName"]}"
val versionCode = "${extra["uacVersionCode"]}"
val installerVersion = versionName.split('.').let { parts ->
    check(parts.size >= 2 && versionCode.toInt() in 1..65535) { "No installer version for $versionName ($versionCode)" }
    "${parts[0].toInt()}.${parts[1].toInt()}.$versionCode"
}

val wixVersion = "3.14.1"
val wixUrl = "https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip"
val wixSha256 = "6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31"
val tools = here.resolve("../tools").normalize()
val out = layout.buildDirectory.dir("windows")
val appFolder = out.map { it.dir(programName) }

fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

fun runTool(what: String, workingDir: File, vararg command: String) {
    val output = ByteArrayOutputStream()
    val result = exec {
        this.workingDir = workingDir
        commandLine(*command)
        standardOutput = output
        errorOutput = output
        isIgnoreExitValue = true
    }
    if (result.exitValue != 0) throw GradleException("$what failed (${result.exitValue}):\n${output.toString(Charsets.UTF_8).takeLast(4000)}")
}

fun imports(bytes: ByteBuffer): List<String> {
    val pe = bytes.order(ByteOrder.LITTLE_ENDIAN).getInt(0x3c)
    check(bytes.getInt(pe) == 0x4550) { "no program file" }
    check(bytes.getShort(pe + 24).toInt() == 0x20b) { "not 64-bit" }
    val sections = pe + 24 + bytes.getShort(pe + 20)
    fun offset(address: Int): Int {
        for (index in 0 until bytes.getShort(pe + 6)) {
            val section = sections + index * 40
            val start = bytes.getInt(section + 12)
            if (address in start until start + bytes.getInt(section + 16)) return address - start + bytes.getInt(section + 20)
        }
        error("address outside of the file")
    }
    fun text(address: Int): String = buildString {
        var at = offset(address)
        while (bytes.get(at) != 0.toByte()) append(bytes.get(at++).toInt().toChar())
    }
    fun table(directory: Int, entrySize: Int, nameAt: Int): List<String> {
        val address = bytes.getInt(pe + 24 + 112 + directory * 8)
        if (address == 0) return emptyList()
        return generateSequence(offset(address)) { it + entrySize }
            .map { bytes.getInt(it + nameAt) }.takeWhile { it != 0 }.map(::text).toList()
    }
    return table(1, 20, 12) + table(13, 32, 4)
}

fun checkImports(folder: File) {
    val inWindows = Regex("api-ms-win-.*|ext-ms-win-.*", RegexOption.IGNORE_CASE)
    val visualC = Regex("(vcruntime|msvcp|msvcr|concrt|vcomp|mfc|vccorlib)\\d.*", RegexOption.IGNORE_CASE)
    val system = File(System.getenv("SystemRoot"), "System32")
    val programs = folder.walk().filter { it.extension.lowercase() in listOf("dll", "exe") }.toList()
    val problems = mutableListOf<String>()
    fun look(name: String, beside: File, bytes: ByteBuffer) {
        val needed = runCatching { imports(bytes) }.getOrElse { problems += "$name: ${it.message}"; return }
        for (dll in needed.distinct()) {
            // Java has loaded jvm.dll before any of the others.
            val inRuntime = beside.startsWith(folder.resolve("runtime")) &&
                listOf("bin", "bin/server").any { File(folder, "runtime/$it/$dll").isFile }
            val shipped = File(beside, dll).isFile || inRuntime
            val windows = inWindows.matches(dll) || !visualC.matches(dll) && File(system, dll).isFile
            // Java has already loaded its own copy when these are loaded.
            val fromJava = visualC.matches(dll) && beside == folder.resolve("app") && File(folder, "runtime/bin/$dll").isFile
            if (!shipped && !windows && !fromJava) problems += "$name needs $dll"
        }
    }
    for (program in programs) {
        look(program.relativeTo(folder).path, program.parentFile, ByteBuffer.wrap(program.readBytes()))
    }
    folder.resolve("app").listFiles { file -> file.extension == "jar" }.orEmpty().forEach { jar ->
        ZipFile(jar).use { zip ->
            zip.entries().asSequence().filter { it.name.endsWith(".dll") && "win32-x86-64" in it.name }.forEach { entry ->
                look("${jar.name}!${entry.name}", folder.resolve("app"), ByteBuffer.wrap(zip.getInputStream(entry).readBytes()))
            }
        }
    }
    check(programs.size > 20) { "Only ${programs.size} programs found in $folder" }
    if (problems.isNotEmpty()) throw GradleException("The package would not run on every PC:\n" + problems.joinToString("\n"))
}

fun checkTunnel(folder: File, expected: Boolean) {
    val resources = folder.resolve("app/resources")
    check(!expected || folder.resolve("Tunnel-Test.cmd").isFile) { "Tunnel-Test.cmd is missing in desktop/native/tunnel/selftest" }
    val program = resources.resolve("uac-tunnel.exe")
    val driver = resources.resolve("wintun.dll")
    if (!expected && !program.exists() && !driver.exists()) return
    check(program.isFile && driver.isFile) { "uac-tunnel.exe and wintun.dll must both be in desktop/runtime/windows-x64" }
    val hash = sha256(driver.readBytes())
    check(hash == "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce") { "wintun.dll is not the official file: $hash" }
}

fun keepUsedIcons(app: File) {
    val icons = app.listFiles().orEmpty().single { it.name.startsWith("material-icons-extended") && it.extension == "jar" }
    val name = Regex("androidx/compose/material/icons/[A-Za-z0-9_/]+")
    val used = HashSet<String>()
    app.listFiles { file -> file.extension == "jar" && file != icons }.orEmpty().forEach { jar ->
        ZipFile(jar).use { zip ->
            zip.entries().asSequence().filter { it.name.endsWith(".class") }.forEach { entry ->
                val text = zip.getInputStream(entry).readBytes().toString(Charsets.ISO_8859_1)
                if ("androidx/compose/material/icons/" in text) name.findAll(text).forEach { used += it.value }
            }
        }
    }
    val small = File(app, "icons.tmp")
    var kept = 0
    ZipFile(icons).use { zip ->
        ZipOutputStream(small.outputStream().buffered()).use { target ->
            zip.entries().asSequence().filter { !it.isDirectory }.forEach { entry ->
                val type = entry.name.removeSuffix(".class")
                if (entry.name.endsWith(".class") && type !in used) return@forEach
                if (entry.name.endsWith(".class")) kept++
                target.putNextEntry(ZipEntry(entry.name).apply { time = entry.time })
                zip.getInputStream(entry).copyTo(target)
            }
        }
    }
    check(kept > 0 || used.isEmpty()) { "No icon was found in ${icons.name}" }
    icons.setWritable(true)
    check(icons.delete() && small.renameTo(icons)) { "${icons.name} could not be replaced" }
    logger.lifecycle("Icons kept: $kept")
}

fun addClassArchive(runtime: File, java: File, work: File) {
    val twin = work.resolve("runtime")
    delete(twin)
    copy { from(runtime); into(twin) }
    val exe = java.copyTo(twin.resolve("bin/java.exe"))
    runTool("The Java class archive", twin, exe.path, "-Xshare:dump")
    twin.resolve("bin/server/classes.jsa").copyTo(runtime.resolve("bin/server/classes.jsa"), overwrite = true)
    delete(twin)
}

val fetchWix = tasks.register("fetchWix") {
    description = "Downloads the WiX tools that make the installer."
    val folder = tools.resolve("wix-$wixVersion")
    outputs.dir(folder)
    inputs.property("sha256", wixSha256)
    onlyIf { !folder.resolve("complete.txt").let { it.isFile && it.readText() == wixSha256 } }
    doLast {
        val zip = tools.resolve("wix-$wixVersion.zip")
        if (!zip.isFile || sha256(zip.readBytes()) != wixSha256) {
            try {
                zip.parentFile.mkdirs()
                URI(wixUrl).toURL().openConnection().apply { connectTimeout = 20_000; readTimeout = 60_000 }
                    .getInputStream().use { input -> zip.outputStream().use(input::copyTo) }
            } catch (error: java.io.IOException) {
                zip.delete()
                throw GradleException("WiX could not be downloaded from $wixUrl ($error). Put the file at $zip and build again.")
            }
            val actual = sha256(zip.readBytes())
            if (actual != wixSha256) { zip.delete(); throw GradleException("The WiX download has the wrong checksum ($actual), it was deleted.") }
        }
        delete(folder)
        copy { from(zipTree(zip)); into(folder) }
        folder.resolve("complete.txt").writeText(wixSha256)
    }
}

val checkEngines = tasks.register("checkEngines") {
    description = "Stops when an engine was built from other sources than the present ones."
    val scripts = listOf("core/build-windows.ps1", "docs/build-all.ps1").map { here.resolve("../../$it").normalize() }.filter { it.isFile }
    val allowed = providers.gradleProperty("uacOldEngines").orNull == "true"
    onlyIf("-PuacOldEngines=true, only for tests of the package") { !allowed }
    doLast {
        for (script in scripts) {
            runTool("The check of the engines", script.parentFile, "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script.path, "-Check")
        }
    }
}

val windowsAppFolder = tasks.register("windowsAppFolder") {
    description = "The program folder that both Windows files contain."
    dependsOn("createDistributable")
    val source = layout.buildDirectory.dir("compose/binaries/main/app/$programName")
    val manifestScript = here.resolve("windows/set-launcher-manifest.ps1")
    val notices = here.resolve("../THIRD_PARTY_NOTICES.md").normalize()
    val licenses = here.resolve("licenses")
    val native = here.resolve("../native").normalize()
    inputs.dir(source)
    inputs.files(manifestScript, notices)
    inputs.dir(licenses)
    val changed = listOf("openvpn", "psiphon", "xray", "byedpi", "underlay")
    changed.forEach { inputs.files(fileTree(native.resolve(it))) }
    inputs.files(fileTree(native.resolve("tunnel/selftest")))
    inputs.property("version", "$versionName/$versionCode")
    outputs.dir(appFolder)
    val work = layout.buildDirectory.dir("windows-tmp")
    doLast {
        val folder = appFolder.get().asFile
        delete(folder)
        copy {
            from(source) { exclude("app/resources/*.sha256", "app/.jpackage.xml", "runtime/lib/jvm.lib") }
            from(notices)
            from(licenses) { into("licenses"); exclude("*.ps1") }
            changed.forEach { name ->
                from(native.resolve(name)) { include("*.patch", "*.go", "*.c", "*.ps1", "*.rc", "*.res", "*.syso"); into("licenses/changed-engines/$name") }
            }
            from(native.resolve("tunnel/selftest"))
            into(folder)
        }
        val exe = folder.resolve("$programName.exe")
        exe.setWritable(true)
        runTool("The launcher manifest", folder, "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", manifestScript.path, exe.path)
        val jna = folder.resolve("app").listFiles().orEmpty().single { it.name.matches(Regex("jna-\\d.*\\.jar")) }
        ZipFile(jna).use { zip ->
            zip.getInputStream(zip.getEntry("com/sun/jna/win32-x86-64/jnidispatch.dll"))
                .use { input -> folder.resolve("app/jnidispatch.dll").outputStream().use(input::copyTo) }
        }
        folder.resolve("app/$programName.cfg").apply { setWritable(true) }.appendText(
            "java-options=-Djava.library.path=\$APPDIR\\resources\n" +
                "java-options=-Djna.boot.library.path=\$APPDIR\njava-options=-Djna.nounpack=true\n",
        )
        keepUsedIcons(folder.resolve("app"))
        addClassArchive(folder.resolve("runtime"), File(System.getProperty("java.home"), "bin/java.exe"), work.get().asFile)
        changed.forEach { name ->
            check(folder.resolve("licenses/changed-engines/$name").list().orEmpty().isNotEmpty()) { "No sources of $name in the package" }
        }
        checkTunnel(folder, expected = native.resolve("tunnel/build.ps1").isFile)
        checkImports(folder)
    }
}

fun fileList(root: File): String {
    fun id(file: File) = "f" + sha256(file.relativeTo(root).invariantSeparatorsPath.toByteArray()).take(40)
    fun text(value: String) = value.replace("&", "&amp;").replace("<", "&lt;").replace("\"", "&quot;")
    val components = mutableListOf<String>()
    fun StringBuilder.folder(directory: File, indent: String) {
        for (file in directory.listFiles().orEmpty().sortedBy { it.name }) {
            if (file.isDirectory) {
                appendLine("$indent<Directory Id=\"${id(file)}\" Name=\"${text(file.name)}\">")
                folder(file, "$indent  ")
                appendLine("$indent</Directory>")
            } else {
                components += id(file)
                appendLine("$indent<Component Id=\"${id(file)}\" Guid=\"*\" Win64=\"yes\"><File Id=\"${id(file)}\" Source=\"${text(file.path)}\" KeyPath=\"yes\" /></Component>")
            }
        }
    }
    return buildString {
        appendLine("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
        appendLine("<Wix xmlns=\"http://schemas.microsoft.com/wix/2006/wi\"><Fragment>")
        appendLine("  <DirectoryRef Id=\"INSTALLDIR\">")
        folder(root, "    ")
        appendLine("  </DirectoryRef>")
        appendLine("  <ComponentGroup Id=\"ProgramFolder\">")
        components.forEach { appendLine("    <ComponentRef Id=\"$it\" />") }
        appendLine("  </ComponentGroup>")
        appendLine("</Fragment></Wix>")
    }
}

val windowsInstaller = tasks.register("windowsInstaller") {
    description = "The installer (.msi)."
    dependsOn(checkEngines, fetchWix, windowsAppFolder)
    val source = here.resolve("windows/installer.wxs")
    val helper = here.resolve("windows/setup-helper.dll")
    val helperSource = here.resolve("windows/setup-helper.cpp")
    val helperStamp = here.resolve("windows/setup-helper.source.sha256")
    val icon = here.resolve("icons/app.ico")
    val msi = out.map { it.file("UAC-$versionName-windows-x64.msi") }
    inputs.dir(appFolder)
    inputs.files(source, helper, helperSource, helperStamp, icon)
    inputs.property("version", installerVersion)
    inputs.property("minimumBuild", providers.gradleProperty("uacMinimumBuild").orElse("18362"))
    outputs.file(msi)
    doLast {
        val sourceHash = sha256(helperSource.readText().replace("\r", "").toByteArray())
        check(helperStamp.readText().trim() == sourceHash) { "setup-helper.dll is older than its source: run desktop/packaging/windows/build-setup-helper.ps1" }
        val work = layout.buildDirectory.dir("windows-tmp/wix").get().asFile
        delete(work)
        work.mkdirs()
        val files = work.resolve("files.wxs").apply { writeText(fileList(appFolder.get().asFile)) }
        val wix = tools.resolve("wix-$wixVersion")
        runTool(
            "candle", work, wix.resolve("candle.exe").path, "-nologo", "-arch", "x64",
            "-dMinimumBuild=${providers.gradleProperty("uacMinimumBuild").orNull ?: "18362"}",
            "-dVersion=$installerVersion", "-dVersionName=$versionName", "-dHelper=${helper.path}", "-dIcon=${icon.path}",
            "-out", work.path + "\\", source.path, files.path,
        )
        out.get().asFile.listFiles { file -> file.extension == "msi" }.orEmpty().forEach { it.delete() }
        runTool(
            "light", work, wix.resolve("light.exe").path, "-nologo", "-spdb", "-sice:ICE38", "-sice:ICE64", "-sice:ICE91",
            "-out", msi.get().asFile.path, work.resolve("installer.wixobj").path, work.resolve("files.wixobj").path,
        )
    }
}

val windowsPortable = tasks.register<Zip>("windowsPortable") {
    description = "The same program folder to unpack anywhere (.zip)."
    dependsOn(checkEngines, windowsAppFolder)
    from(appFolder) { into(programName) }
    archiveFileName.set("UAC-$versionName-windows-x64.zip")
    destinationDirectory.set(out)
}

tasks.register("packageWindows") {
    group = "distribution"
    description = "Makes the Windows installer and the portable zip."
    dependsOn(windowsInstaller, windowsPortable)
}