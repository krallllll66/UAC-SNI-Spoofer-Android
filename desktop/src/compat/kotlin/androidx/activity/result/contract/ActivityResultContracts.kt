package androidx.activity.result.contract

import android.net.Uri
import com.uacspoofer.desktop.ui.FileDialogs

abstract class ActivityResultContract<I, O> {
    internal abstract suspend fun ask(input: I): O
}

class ActivityResultContracts private constructor() {
    class CreateDocument(private val mimeType: String) : ActivityResultContract<String, Uri?>() {
        override suspend fun ask(input: String): Uri? = FileDialogs.save(input, mimeType)?.let(Uri::fromFile)
    }

    class OpenDocument : ActivityResultContract<Array<String>, Uri?>() {
        override suspend fun ask(input: Array<String>): Uri? = FileDialogs.open(input.toList())?.let(Uri::fromFile)
    }

    class RequestPermission : ActivityResultContract<String, Boolean>() {
        override suspend fun ask(input: String): Boolean = true
    }
}
