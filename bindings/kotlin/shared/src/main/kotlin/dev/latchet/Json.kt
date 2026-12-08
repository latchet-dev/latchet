package dev.latchet

/**
 * A reader for the small JSON objects the native library returns.
 *
 * The binding has no JSON dependency: the library's objects are small and
 * produced by one writer, so a strict reader of about this size is enough. It
 * returns Map, List, String, Long, Double, Boolean and null.
 */
internal object Json {
    fun parse(text: String): Any? {
        val reader = Reader(text)
        reader.skipSpace()
        val value = reader.value(0)
        reader.skipSpace()
        if (!reader.atEnd()) throw reader.fail("unexpected trailing text")
        return value
    }

    // The library never nests deeper; the bound keeps a hostile string from
    // exhausting the stack.
    private const val MAX_DEPTH = 32

    private class Reader(private val text: String) {
        private var pos = 0

        fun atEnd() = pos >= text.length

        fun fail(why: String) = IllegalArgumentException("invalid JSON at $pos: $why")

        fun skipSpace() {
            while (pos < text.length && text[pos].isWhitespace()) pos++
        }

        private fun expect(c: Char) {
            if (pos >= text.length || text[pos] != c) throw fail("expected '$c'")
            pos++
        }

        fun value(depth: Int): Any? {
            if (depth > MAX_DEPTH) throw fail("nesting too deep")
            if (atEnd()) throw fail("unexpected end")
            return when (val c = text[pos]) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"' -> str()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> if (c == '-' || c.isDigit()) num() else throw fail("unexpected '$c'")
            }
        }

        private fun literal(word: String, result: Any?): Any? {
            if (!text.startsWith(word, pos)) throw fail("expected $word")
            pos += word.length
            return result
        }

        private fun obj(depth: Int): Map<String, Any?> {
            expect('{')
            val out = LinkedHashMap<String, Any?>()
            skipSpace()
            if (pos < text.length && text[pos] == '}') {
                pos++
                return out
            }
            while (true) {
                skipSpace()
                val key = str()
                skipSpace()
                expect(':')
                skipSpace()
                out[key] = value(depth + 1)
                skipSpace()
                if (pos < text.length && text[pos] == ',') {
                    pos++
                    continue
                }
                expect('}')
                return out
            }
        }

        private fun arr(depth: Int): List<Any?> {
            expect('[')
            val out = ArrayList<Any?>()
            skipSpace()
            if (pos < text.length && text[pos] == ']') {
                pos++
                return out
            }
            while (true) {
                skipSpace()
                out.add(value(depth + 1))
                skipSpace()
                if (pos < text.length && text[pos] == ',') {
                    pos++
                    continue
                }
                expect(']')
                return out
            }
        }

        private fun str(): String {
            expect('"')
            val sb = StringBuilder()
            while (true) {
                if (atEnd()) throw fail("unterminated string")
                val c = text[pos++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (atEnd()) throw fail("unterminated escape")
                        when (val e = text[pos++]) {
                            '"', '\\', '/' -> sb.append(e)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000c')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > text.length) throw fail("short unicode escape")
                                sb.append(text.substring(pos, pos + 4).toInt(16).toChar())
                                pos += 4
                            }
                            else -> throw fail("bad escape")
                        }
                    }
                    else -> sb.append(c)
                }
            }
        }

        private fun num(): Any {
            val start = pos
            if (text[pos] == '-') pos++
            while (pos < text.length && (text[pos].isDigit() || text[pos] in ".eE+-")) pos++
            val token = text.substring(start, pos)
            return token.toLongOrNull() ?: token.toDoubleOrNull() ?: throw fail("bad number")
        }
    }
}

@Suppress("UNCHECKED_CAST")
internal fun Any?.asObject(): Map<String, Any?> = (this as? Map<String, Any?>) ?: emptyMap()

internal fun Any?.asList(): List<Any?> = (this as? List<Any?>) ?: emptyList()

internal fun Any?.asText(): String = this as? String ?: ""

internal fun Any?.asLong(): Long = (this as? Number)?.toLong() ?: 0L
