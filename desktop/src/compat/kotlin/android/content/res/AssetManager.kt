package android.content.res

import java.io.FileNotFoundException
import java.io.InputStream

class AssetManager {
    fun open(fileName: String): InputStream =
        AssetManager::class.java.getResourceAsStream("/android-assets/$fileName")
            ?: throw FileNotFoundException(fileName)
}
