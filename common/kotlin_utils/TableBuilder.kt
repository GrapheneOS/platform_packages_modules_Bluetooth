/*
 * Copyright (C) 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.bluetooth.util

/**
 * Defines a table column
 *
 * @param T The type of the data object being rendered in each row.
 * @param header The column's header text.
 * @param width Optional width. If null, width is calculated dynamically.
 * @param value Extracts cell content from a data object.
 */
data class Column<T>(val header: String, val width: Int? = null, val value: (T) -> Any)

fun <T> Iterable<T>.toTable(vararg columns: Column<T>) = toTable(columns.toList())

/**
 * Formats an iterable of items into a monospaced string table
 *
 * Column widths are calculated dynamically based on content unless a `width` is specified. To
 * indent the entire resulting table, use [indent] on the returned string:
 * ```
 * val table = myList.toTable(columns).indent("  ")
 * sb.appendLine(table)
 * ```
 * **
 *
 * @param columns A list of `Column` objects defining the table's structure.
 * @param rowHeader Optional lambda to extract a row header (leftmost column) from each item.
 * @return A formatted string table or an empty string if the input is empty.
 */
fun <T> Iterable<T>.toTable(columns: List<Column<T>>, rowHeader: ((T) -> Any)? = null): String {
    val data = this.toList()
    if (data.isEmpty() || columns.isEmpty()) {
        return ""
    }

    // Determine width of the left-hand row header column if a rowHeader extractor is provided
    val firstColWidth =
        rowHeader?.let { extractor -> data.maxOfOrNull { extractor(it).toString().length } ?: 0 }
            ?: 0

    // Determine the width of every other column (dynamic based on content, or hardcoded)
    val otherColWidths = columns.map { column ->
        column.width
            ?: maxOf(
                column.header.length,
                data.maxOfOrNull { column.value(it).toString().length } ?: 0,
            )
    }

    return buildString {
        // --- 1. RENDER HEADER ROW ---
        val headersLine =
            columns
                .zip(otherColWidths) { column, width -> column.header.padEnd(width) }
                .joinToString(" ")

        if (rowHeader != null) {
            // Leave an empty corner space aligned with the width of the row headers
            val corner = "".padEnd(firstColWidth)
            appendLine("$corner $headersLine")
        } else {
            appendLine(headersLine)
        }

        // --- 2. RENDER SEPARATOR LINE ---
        val otherColsSep = otherColWidths.joinToString(" ") { width -> "-".repeat(width) }
        if (rowHeader != null) {
            val firstColSep = "-".repeat(firstColWidth)
            appendLine("$firstColSep $otherColsSep")
        } else {
            appendLine(otherColsSep)
        }

        // --- 3. RENDER DATA ROWS ---
        data.forEach { item ->
            val dataCells =
                columns
                    .zip(otherColWidths) { column, width ->
                        column.value(item).toString().padEnd(width)
                    }
                    .joinToString(" ")

            if (rowHeader != null) {
                val rowHeaderCell = rowHeader(item).toString().padEnd(firstColWidth)
                appendLine("$rowHeaderCell $dataCells")
            } else {
                appendLine(dataCells)
            }
        }
    }
}
