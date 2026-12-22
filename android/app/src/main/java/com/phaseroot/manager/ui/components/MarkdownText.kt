// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens

sealed class MarkdownBlock {
    data class Heading(val level: Int, val text: String) : MarkdownBlock()
    data class BulletItem(val indent: Int, val text: String) : MarkdownBlock()
    data class OrderedItem(val number: Int, val text: String) : MarkdownBlock()
    data class Quote(val text: String) : MarkdownBlock()
    data class CodeBlock(val code: String) : MarkdownBlock()
    data class Paragraph(val text: String) : MarkdownBlock()
    data object Divider : MarkdownBlock()
}

internal data class MarkdownInlineSpec(
    val text: String,
    val bold: Boolean = false,
    val italic: Boolean = false,
    val code: Boolean = false,
    val strike: Boolean = false,
    val link: Boolean = false,
)

internal fun parseInlineMarkdownSpecs(raw: String): List<MarkdownInlineSpec> {
    val out = mutableListOf<MarkdownInlineSpec>()
    val plain = StringBuilder()
    fun flushPlain() {
        if (plain.isNotEmpty()) {
            out += MarkdownInlineSpec(plain.toString())
            plain.clear()
        }
    }

    var i = 0
    val n = raw.length
    while (i < n) {
        val c = raw[i]
        when {
            c == '\\' && i + 1 < n && raw[i + 1] in charArrayOf('*', '_', '`', '~', '[', ']', '(', ')', '#', '-', '>', '\\') -> {
                plain.append(raw[i + 1])
                i += 2
            }
            c == '`' -> {
                val end = raw.indexOf('`', i + 1)
                if (end > i + 1) {
                    flushPlain()
                    out += MarkdownInlineSpec(raw.substring(i + 1, end), code = true)
                    i = end + 1
                } else {
                    plain.append(c)
                    i++
                }
            }
            c == '[' -> {
                val closeBracket = raw.indexOf(']', i + 1)
                if (closeBracket > i + 1 && closeBracket + 1 < n && raw[closeBracket + 1] == '(') {
                    val closeParen = raw.indexOf(')', closeBracket + 2)
                    if (closeParen > closeBracket + 1) {
                        val label = raw.substring(i + 1, closeBracket)
                        flushPlain()
                        val nested = parseInlineMarkdownSpecs(label)
                        if (nested.isEmpty()) {
                            out += MarkdownInlineSpec(label, link = true)
                        } else {
                            nested.forEach { spec ->
                                out += spec.copy(link = true)
                            }
                        }
                        i = closeParen + 1
                    } else {
                        plain.append(c)
                        i++
                    }
                } else {
                    plain.append(c)
                    i++
                }
            }
            (c == '*' || c == '_') && i + 1 < n && raw[i + 1] == c -> {
                val delim = "" + c + c
                val end = raw.indexOf(delim, i + 2)
                if (end > i + 2) {
                    val inner = raw.substring(i + 2, end)
                    flushPlain()
                    val nested = parseInlineMarkdownSpecs(inner)
                    if (nested.isEmpty()) {
                        out += MarkdownInlineSpec(inner, bold = true)
                    } else {
                        nested.forEach { spec ->
                            out += spec.copy(bold = true)
                        }
                    }
                    i = end + 2
                } else {
                    plain.append(c)
                    i++
                }
            }
            c == '~' && i + 1 < n && raw[i + 1] == '~' -> {
                val end = raw.indexOf("~~", i + 2)
                if (end > i + 2) {
                    val inner = raw.substring(i + 2, end)
                    flushPlain()
                    val nested = parseInlineMarkdownSpecs(inner)
                    if (nested.isEmpty()) {
                        out += MarkdownInlineSpec(inner, strike = true)
                    } else {
                        nested.forEach { spec ->
                            out += spec.copy(strike = true)
                        }
                    }
                    i = end + 2
                } else {
                    plain.append(c)
                    i++
                }
            }
            c == '*' -> {
                val end = findClosingSingleStar(raw, i + 1)
                if (end > i + 1) {
                    val inner = raw.substring(i + 1, end)
                    flushPlain()
                    val nested = parseInlineMarkdownSpecs(inner)
                    if (nested.isEmpty()) {
                        out += MarkdownInlineSpec(inner, italic = true)
                    } else {
                        nested.forEach { spec ->
                            out += spec.copy(italic = true)
                        }
                    }
                    i = end + 1
                } else {
                    plain.append(c)
                    i++
                }
            }
            else -> {
                plain.append(c)
                i++
            }
        }
    }
    flushPlain()
    return out
}

private fun findClosingSingleStar(s: String, start: Int): Int {
    if (start >= s.length || s[start].isWhitespace()) return -1
    var i = start
    while (i < s.length) {
        val c = s[i]
        if (c == '\\' && i + 1 < s.length) {
            i += 2
            continue
        }
        if (c == '`') {
            val end = s.indexOf('`', i + 1)
            if (end > i) {
                i = end + 1
                continue
            }
        }
        if (c == '*') {
            // Ignore '**' bold markers while looking for a closing single '*'
            if (i + 1 < s.length && s[i + 1] == '*') {
                i += 2
                continue
            }
            if (i > start && !s[i - 1].isWhitespace()) return i
        }
        i++
    }
    return -1
}

internal fun markdownInlineToPlainText(raw: String): String =
    parseInlineMarkdownSpecs(raw).joinToString("") { it.text }

internal fun parseInlineMarkdown(
    text: String,
    textColor: Color,
    secondaryColor: Color,
    accentColor: Color,
    codeBgColor: Color,
): AnnotatedString {
    val specs = parseInlineMarkdownSpecs(text)
    return buildAnnotatedString {
        for (spec in specs) {
            val start = length
            append(spec.text)
            val end = length
            if (end > start) {
                val color = when {
                    spec.link -> accentColor
                    spec.code -> textColor
                    else -> textColor
                }
                val weight = when {
                    spec.bold || spec.link -> FontWeight.SemiBold
                    else -> null
                }
                val decoration = if (spec.strike) TextDecoration.LineThrough else null
                addStyle(
                    SpanStyle(
                        color = color,
                        fontWeight = weight,
                        fontStyle = if (spec.italic) FontStyle.Italic else null,
                        fontFamily = if (spec.code) FontFamily.Monospace else null,
                        textDecoration = decoration,
                        background = if (spec.code) codeBgColor else Color.Unspecified,
                    ),
                    start,
                    end,
                )
            }
        }
        if (text.isEmpty()) {
            append("")
        }
    }
}

internal fun parseMarkdownBlocks(raw: String): List<MarkdownBlock> {
    val lines = raw.replace("\r\n", "\n").replace('\r', '\n').split('\n')
    val blocks = mutableListOf<MarkdownBlock>()
    val paragraph = mutableListOf<String>()

    fun flushParagraph() {
        if (paragraph.isNotEmpty()) {
            blocks += MarkdownBlock.Paragraph(paragraph.joinToString(" "))
            paragraph.clear()
        }
    }

    var i = 0
    while (i < lines.size) {
        val trimmed = lines[i].trim()
        if (trimmed.isEmpty()) {
            flushParagraph()
            i++
            continue
        }
        if (trimmed.startsWith("```")) {
            flushParagraph()
            val code = StringBuilder()
            i++
            while (i < lines.size && !lines[i].trim().startsWith("```")) {
                if (code.isNotEmpty()) code.append('\n')
                code.append(lines[i])
                i++
            }
            if (i < lines.size) i++ // skip closing fence
            blocks += MarkdownBlock.CodeBlock(code.toString())
            continue
        }
        if (trimmed.matches(Regex("^([-*_])(?:\\s*\\1){2,}$"))) {
            flushParagraph()
            blocks += MarkdownBlock.Divider
            i++
            continue
        }
        val headingMatch = Regex("^(#{1,6})\\s+(.+?)\\s*#*$").matchEntire(trimmed)
        if (headingMatch != null) {
            flushParagraph()
            blocks += MarkdownBlock.Heading(
                level = headingMatch.groupValues[1].length,
                text = headingMatch.groupValues[2].trim(),
            )
            i++
            continue
        }
        val quoteMatch = Regex("^>\\s?(.*)$").matchEntire(trimmed)
        if (quoteMatch != null) {
            flushParagraph()
            val quoteLines = mutableListOf(quoteMatch.groupValues[1].trim())
            i++
            while (i < lines.size) {
                val qm = Regex("^>\\s?(.*)$").matchEntire(lines[i].trim())
                if (qm != null) {
                    quoteLines += qm.groupValues[1].trim()
                    i++
                } else {
                    break
                }
            }
            blocks += MarkdownBlock.Quote(quoteLines.filter { it.isNotEmpty() }.joinToString(" "))
            continue
        }
        val bulletMatch = Regex("^(\\s*)[-*•+]\\s+(.+)$").matchEntire(lines[i])
        if (bulletMatch != null) {
            flushParagraph()
            val indent = bulletMatch.groupValues[1].length
            blocks += MarkdownBlock.BulletItem(indent, bulletMatch.groupValues[2].trim())
            i++
            continue
        }
        val orderedMatch = Regex("^(\\s*)(\\d+)[.)]\\s+(.+)$").matchEntire(lines[i])
        if (orderedMatch != null) {
            flushParagraph()
            blocks += MarkdownBlock.OrderedItem(
                number = orderedMatch.groupValues[2].toIntOrNull() ?: 1,
                text = orderedMatch.groupValues[3].trim(),
            )
            i++
            continue
        }
        paragraph += trimmed
        i++
    }
    flushParagraph()
    return blocks
}

@Composable
fun MarkdownText(
    markdown: String,
    modifier: Modifier = Modifier,
    textColor: Color? = null,
    secondaryColor: Color? = null,
    accentColor: Color? = null,
) {
    val colors = PhaseRootThemeTokens.colors
    val resolvedText = textColor ?: colors.textPrimary
    val resolvedSecondary = secondaryColor ?: colors.textSecondary
    val resolvedAccent = accentColor ?: colors.statusActive
    val codeBg = colors.surface1
    val blocks = remember(markdown) { parseMarkdownBlocks(markdown.trim()) }

    if (blocks.isEmpty()) {
        Text(
            text = "该版本未附带更新说明，可前往发布页查看。",
            style = MaterialTheme.typography.bodySmall,
            color = resolvedSecondary,
            modifier = modifier,
        )
        return
    }

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        for (block in blocks) {
            when (block) {
                is MarkdownBlock.Heading -> {
                    val style = when (block.level) {
                        1, 2 -> MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold)
                        3 -> MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold)
                        else -> MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold)
                    }
                    Text(
                        text = parseInlineMarkdown(
                            block.text,
                            textColor = resolvedText,
                            secondaryColor = resolvedSecondary,
                            accentColor = resolvedAccent,
                            codeBgColor = codeBg,
                        ),
                        style = style,
                        color = resolvedText,
                    )
                }
                is MarkdownBlock.BulletItem -> {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = (block.indent / 2 * 10).coerceAtMost(30).dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Text(
                            text = "•",
                            style = MaterialTheme.typography.bodySmall,
                            color = resolvedAccent,
                            modifier = Modifier.padding(top = 1.dp),
                        )
                        Text(
                            text = parseInlineMarkdown(
                                block.text,
                                textColor = resolvedText,
                                secondaryColor = resolvedSecondary,
                                accentColor = resolvedAccent,
                                codeBgColor = codeBg,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = resolvedText,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                is MarkdownBlock.OrderedItem -> {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Text(
                            text = "${block.number}.",
                            style = PhaseRootMonoStyle,
                            color = resolvedSecondary,
                        )
                        Text(
                            text = parseInlineMarkdown(
                                block.text,
                                textColor = resolvedText,
                                secondaryColor = resolvedSecondary,
                                accentColor = resolvedAccent,
                                codeBgColor = codeBg,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = resolvedText,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                is MarkdownBlock.Quote -> {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(IntrinsicSize.Min),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .width(3.dp)
                                .fillMaxHeight()
                                .background(resolvedAccent.copy(alpha = 0.65f), RoundedCornerShape(999.dp)),
                        )
                        Text(
                            text = parseInlineMarkdown(
                                block.text,
                                textColor = resolvedSecondary,
                                secondaryColor = resolvedSecondary,
                                accentColor = resolvedAccent,
                                codeBgColor = codeBg,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = resolvedSecondary,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                is MarkdownBlock.CodeBlock -> {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = colors.surface1,
                        tonalElevation = 0.dp,
                        shadowElevation = 0.dp,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = block.code.ifBlank { " " },
                            style = PhaseRootMonoStyle,
                            color = resolvedText,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        )
                    }
                }
                MarkdownBlock.Divider -> {
                    AntDivider(modifier = Modifier.padding(vertical = 2.dp))
                }
                is MarkdownBlock.Paragraph -> {
                    Text(
                        text = parseInlineMarkdown(
                            block.text,
                            textColor = resolvedText,
                            secondaryColor = resolvedSecondary,
                            accentColor = resolvedAccent,
                            codeBgColor = codeBg,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = resolvedText,
                    )
                }
            }
        }
    }
}
