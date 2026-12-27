package android.content.res

import java.io.FileNotFoundException
import java.io.InputStream
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

internal object AndroidRes {
    private const val ROOT = "/android-res/"

    class Entry(val type: String, val name: String, val files: List<String>)

    private val entries: Map<Int, Entry> by lazy {
        open("index.txt").bufferedReader().useLines { lines ->
            lines.filter { it.isNotBlank() }.associate { line ->
                val (id, type, name, files) = line.split(' ', limit = 4)
                id.toInt() to Entry(type, name, files.split('|'))
            }
        }
    }

    private val strings = HashMap<String, Map<String, String>>()
    private val colors: Map<String, Int> by lazy {
        elements("values/colors.xml", "color").mapValues { (_, value) -> parseColor(value.trim()) }
    }

    fun entry(id: Int): Entry =
        entries[id] ?: throw Resources.NotFoundException("Resource #0x${id.toString(16)}")

    fun file(id: Int): String = entry(id).files.maxBy { DENSITIES.indexOf(qualifier(it)) }

    fun open(path: String): InputStream =
        AndroidRes::class.java.getResourceAsStream(ROOT + path) ?: throw FileNotFoundException(path)

    fun string(id: Int, language: String): String {
        val name = entry(id).name
        return strings("values-$language")[name]
            ?: strings("values")[name]
            ?: throw Resources.NotFoundException("String resource $name")
    }

    fun color(id: Int): Int = colors.getValue(entry(id).name)

    private fun strings(folder: String): Map<String, String> = synchronized(strings) {
        strings.getOrPut(folder) {
            val path = "$folder/strings.xml"
            if (AndroidRes::class.java.getResource(ROOT + path) == null) {
                emptyMap()
            } else {
                elements(path, "string").mapValues { (_, value) -> unescape(value) }
            }
        }
    }

    private fun elements(path: String, tag: String): Map<String, String> {
        val document = open(path).use { DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(it) }
        val nodes = document.getElementsByTagName(tag)
        return (0 until nodes.length).associate { index ->
            val element = nodes.item(index) as Element
            element.getAttribute("name") to element.textContent
        }
    }

    private fun parseColor(value: String): Int {
        val digits = value.removePrefix("#")
        val full = when (digits.length) {
            3 -> "ff" + digits.map { "$it$it" }.joinToString("")
            6 -> "ff$digits"
            else -> digits
        }
        return full.toLong(16).toInt()
    }

    private fun qualifier(path: String): String = path.substringBefore('/').substringAfterLast('-', "")

    private val DENSITIES = listOf("ldpi", "", "mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi", "nodpi")

    fun unescape(source: String): String {
        val out = StringBuilder(source.length)
        var quoted = false
        var pendingSpace = false
        var index = 0

        fun add(char: Char) {
            if (pendingSpace && out.isNotEmpty()) out.append(' ')
            pendingSpace = false
            out.append(char)
        }

        while (index < source.length) {
            val char = source[index++]
            when {
                char == '\\' && index < source.length -> when (val next = source[index++]) {
                    'n' -> add('\n')
                    't' -> add('\t')
                    'u' -> {
                        add(source.substring(index, index + 4).toInt(16).toChar())
                        index += 4
                    }
                    else -> add(next)
                }
                char == '"' -> quoted = !quoted
                !quoted && char in " \n\r\t" -> pendingSpace = true
                else -> add(char)
            }
        }
        return out.toString()
    }
}
