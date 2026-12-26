package android.content

import android.net.Uri
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream

class ContentResolver {
    fun openInputStream(uri: Uri): InputStream? = file(uri).inputStream()

    fun openOutputStream(uri: Uri): OutputStream? = openOutputStream(uri, "w")

    fun openOutputStream(uri: Uri, mode: String): OutputStream? = FileOutputStream(file(uri), mode.contains('a'))

    private fun file(uri: Uri): File {
        if (uri.scheme != "file") throw FileNotFoundException("No content provider for ${uri.scheme}:")
        return File(uri.path ?: throw FileNotFoundException("Uri without a path"))
    }
}
