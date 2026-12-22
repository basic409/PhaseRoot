// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MarkdownParserTest {

    @Test
    fun parseMarkdownBlocks_handles_headings_lists_quotes_code_and_dividers() {
        val md = """
            # PhaseTEE v1.0.1

            ## 更新内容
            - 修复应用图标渲染
            - 支持 `updateJson` 热更新
            1. 第一步
            2. 第二步

            > 注意备份配置

            ```
            prctl mod run phasetee
            ```

            ---

            普通段落
        """.trimIndent()

        val blocks = parseMarkdownBlocks(md)
        assertTrue(blocks.any { it is MarkdownBlock.Heading && it.level == 1 && it.text == "PhaseTEE v1.0.1" })
        assertTrue(blocks.any { it is MarkdownBlock.Heading && it.level == 2 && it.text == "更新内容" })
        assertEquals(2, blocks.count { it is MarkdownBlock.BulletItem })
        assertEquals(2, blocks.count { it is MarkdownBlock.OrderedItem })
        assertTrue(blocks.any { it is MarkdownBlock.Quote && it.text == "注意备份配置" })
        assertTrue(blocks.any { it is MarkdownBlock.CodeBlock && it.code == "prctl mod run phasetee" })
        assertTrue(blocks.any { it is MarkdownBlock.Divider })
        assertTrue(blocks.any { it is MarkdownBlock.Paragraph && it.text == "普通段落" })
    }

    @Test
    fun parseInlineMarkdownSpecs_strips_markdown_and_preserves_unclosed_literals() {
        val specs = parseInlineMarkdownSpecs(
            "**粗体** 与 *斜体*、`code`、[链接](https://example.com) 以及 ~~删除~~ 和未闭合 *星号"
        )
        assertTrue(specs.any { it.text == "粗体" && it.bold })
        assertTrue(specs.any { it.text == "斜体" && it.italic })
        assertTrue(specs.any { it.text == "code" && it.code })
        assertTrue(specs.any { it.text == "链接" && it.link })
        assertTrue(specs.any { it.text == "删除" && it.strike })
        val plain = markdownInlineToPlainText("**粗体** 与 *斜体*、`code`、[链接](https://example.com) 以及 ~~删除~~ 和未闭合 *星号")
        assertFalse(plain.contains("**"))
        assertFalse(plain.contains("]("))
        assertTrue(plain.contains("未闭合 *星号"))
    }

    @Test
    fun parseInlineMarkdownSpecs_does_not_treat_spaced_asterisk_as_italic() {
        val plain = markdownInlineToPlainText("2 * 3 = 6")
        assertEquals("2 * 3 = 6", plain)
    }
}
