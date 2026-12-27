package `in`.shieldedge.companion

// Python's character classes (str.isalnum plus "_", str.isspace, str.isdecimal)
private const val W = "\\p{L}\\p{N}_"
private const val S = "\\x09-\\x0D\\x1C-\\x20\\x85\\xA0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000"

/**
 * Compiles a Python pattern so that \w \s \S \d \b . and $ match exactly what they match in Python.
 * Desktop Java and Android disagree with Python, and with each other, about all of them.
 */
fun py(pattern: String, ignoreCase: Boolean = false): Regex {
    val out = StringBuilder()
    var inClass = false
    var i = 0
    while (i < pattern.length) {
        val c = pattern[i]
        if (c == '\\') {
            val e = pattern[i + 1]
            out.append(when (e) {
                'w' -> if (inClass) W else "[$W]"
                's' -> if (inClass) S else "[$S]"
                'd' -> "\\p{Nd}"
                'S' -> { require(!inClass); "[^$S]" }
                'b' -> { require(!inClass); "(?:(?<![$W])(?=[$W])|(?<=[$W])(?![$W]))" }
                else -> "\\$e"
            })
            i += 2
            continue
        }
        if (c == '[') inClass = true else if (c == ']') inClass = false
        out.append(when {
            c == '.' && !inClass -> "[^\\n]"
            c == '$' && !inClass -> "(?=\\n?\\z)"
            else -> c.toString()
        })
        i++
    }
    return if (ignoreCase) Regex(out.toString(), RegexOption.IGNORE_CASE) else Regex(out.toString())
}
