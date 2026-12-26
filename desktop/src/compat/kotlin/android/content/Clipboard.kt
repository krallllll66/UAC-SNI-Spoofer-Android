package android.content

import android.net.Uri
import android.util.Log
import java.awt.Toolkit
import java.awt.datatransfer.Clipboard
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.awt.datatransfer.UnsupportedFlavorException
import java.io.IOException

class ClipData private constructor(private val items: List<Item>) {
    class Item(val text: CharSequence?, val uri: Uri?) {
        fun coerceToText(context: Context): CharSequence = text ?: uri?.toString().orEmpty()
    }

    val itemCount: Int get() = items.size

    fun getItemAt(index: Int): Item = items[index]

    companion object {
        fun newPlainText(label: CharSequence?, text: CharSequence?): ClipData = ClipData(listOf(Item(text, null)))
        fun newRawUri(label: CharSequence?, uri: Uri): ClipData = ClipData(listOf(Item(null, uri)))
    }
}

class ClipboardManager(private val clipboard: () -> Clipboard = { Toolkit.getDefaultToolkit().systemClipboard }) {
    fun setPrimaryClip(clip: ClipData) {
        val text = clip.takeIf { it.itemCount > 0 }?.getItemAt(0)?.let { it.text ?: it.uri?.toString() } ?: return
        whenFree { clipboard().setContents(StringSelection(text.toString()), null) }
            ?: Log.w("Clipboard", "Windows clipboard is held by another program")
    }

    val primaryClip: ClipData?
        get() = whenFree {
            try {
                ClipData.newPlainText(null, clipboard().getData(DataFlavor.stringFlavor) as String)
            } catch (_: UnsupportedFlavorException) {
                // Empty, or something else than text.
                null
            } catch (error: IOException) {
                Log.w("Clipboard", "The program that copied the text does not deliver it: $error")
                null
            }
        }

    fun hasPrimaryClip(): Boolean = primaryClip != null

    private fun <T> whenFree(block: () -> T): T? {
        repeat(5) {
            try {
                return block()
            } catch (_: IllegalStateException) {
                Thread.sleep(20)
            }
        }
        return null
    }
}
