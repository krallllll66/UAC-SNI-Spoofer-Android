package android.util

import com.uacspoofer.desktop.runtime.SafeFiles
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

class AtomicFile(private val target: File) {
    private val temporary = File(target.path + ".new")

    fun getBaseFile(): File = target

    fun openRead(): FileInputStream = FileInputStream(target)

    fun readFully(): ByteArray = SafeFiles.read(target)

    fun startWrite(): FileOutputStream {
        target.parentFile?.mkdirs()
        return FileOutputStream(temporary)
    }

    fun finishWrite(stream: FileOutputStream?) {
        if (stream == null) return
        stream.fd.sync()
        stream.close()
        SafeFiles.move(temporary, target)
    }

    fun failWrite(stream: FileOutputStream?) {
        if (stream == null) return
        stream.close()
        temporary.delete()
    }

    fun delete() {
        target.delete()
        temporary.delete()
    }
}
