/*
 * Copyright (C) 2026 The Android Open Source Project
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

package com.android.bluetooth.mcp

import android.util.Log
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

object Id3Parser {
    private const val TAG = "Id3Parser"

    // ID3v2 Header Signature & Sizes
    private val ID3V2_SIGNATURE =
        byteArrayOf('I'.code.toByte(), 'D'.code.toByte(), '3'.code.toByte())
    private const val ID3V2_HEADER_SIZE = 10
    private const val ID3V2_FRAME_HEADER_SIZE = 10
    private const val SIZE_FRAME_ID = 4
    private const val SIZE_EXTENDED_HEADER_LENGTH = 4

    // ID3v2 Versions
    private const val ID3V2_VERSION_3 = 3
    private const val ID3V2_VERSION_4 = 4

    // ID3v2 Header Indices & Flags
    private const val ID3V2_HEADER_INDEX_VERSION = 3
    private const val ID3V2_HEADER_INDEX_FLAGS = 5
    private const val ID3V2_HEADER_INDEX_SIZE = 6
    private const val ID3V2_HEADER_FLAG_UNSYNCHRONIZATION = 0x80
    private const val ID3V2_HEADER_FLAG_EXTENDED_HEADER = 0x40
    private const val ID3V2_HEADER_SIZE_MASK = 0x7F
    private const val ID3V2_SYNCHSAFE_MSB = 0x80

    // APIC Picture Types (ID3v2 spec)
    private const val APIC_PICTURE_TYPE_COVER_FRONT = 0x03

    // Frame Formatting Flag Masks
    private const val FRAME_FORMATTING_FLAGS_MASK_V4 = 0x004C
    private const val FRAME_FORMATTING_FLAGS_MASK_V3 = 0x00E0

    // ID3v2.4.0 Frame Flags
    private const val FRAME_FLAG_DATA_LENGTH_V4 = 0x0001
    private const val FRAME_FLAG_UNSYNCHRONIZATION_V4 = 0x0002

    // Text Encodings
    private const val ID3_ENCODING_UTF16 = 1
    private const val ID3_ENCODING_UTF16BE = 2
    private const val ID3_ENCODING_UTF8 = 3

    data class Id3Metadata(
        val title: String?,
        val artist: String?,
        val album: String?,
        val duration: Long,
        val artBytes: ByteArray? = null,
        val trackNumber: Long = 0L,
        val totalNumberOfTracks: Long = 0L,
        val genre: String? = null,
    )

    fun parseId3v2Metadata(data: ByteArray): Id3Metadata? {
        try {
            val buffer = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN)
            if (buffer.remaining() < ID3V2_HEADER_SIZE) return null

            // Verify ID3v2 signature bytes ("ID3")
            val signature = ByteArray(ID3V2_SIGNATURE.size)
            buffer.get(signature)
            if (!signature.contentEquals(ID3V2_SIGNATURE)) {
                return null
            }

            // Read and validate ID3 version
            val majorVersion = buffer.get(ID3V2_HEADER_INDEX_VERSION).toInt() and 0xFF
            if (majorVersion != ID3V2_VERSION_3 && majorVersion != ID3V2_VERSION_4) {
                Log.w(
                    TAG,
                    "Unsupported ID3 version: 2.$majorVersion. " +
                        "Parser supports ID3v2.3 and ID3v2.4.0.",
                )
                return null
            }

            // Check tag-level flags (e.g. Unsynchronization, Extended Header)
            val flags = buffer.get(ID3V2_HEADER_INDEX_FLAGS).toInt() and 0xFF
            val isTagUnsynchronized = (flags and ID3V2_HEADER_FLAG_UNSYNCHRONIZATION) != 0
            val hasExtendedHeader = (flags and ID3V2_HEADER_FLAG_EXTENDED_HEADER) != 0

            // Parse the overall ID3 tag size (4-byte synchsafe integer)
            buffer.position(ID3V2_HEADER_INDEX_SIZE)
            val rawB1 = buffer.get().toInt() and 0xFF
            val rawB2 = buffer.get().toInt() and 0xFF
            val rawB3 = buffer.get().toInt() and 0xFF
            val rawB4 = buffer.get().toInt() and 0xFF
            if (
                rawB1 >= ID3V2_SYNCHSAFE_MSB ||
                    rawB2 >= ID3V2_SYNCHSAFE_MSB ||
                    rawB3 >= ID3V2_SYNCHSAFE_MSB ||
                    rawB4 >= ID3V2_SYNCHSAFE_MSB
            ) {
                Log.w(TAG, "Invalid synchsafe tag size in ID3 header")
                return null
            }
            val tagSize = (rawB1 shl 21) or (rawB2 shl 14) or (rawB3 shl 7) or rawB4

            // Restrict parsing range to avoid reading beyond the actual tag boundary.
            // ID3v2.3 global unsynchronization applies to the entire tag payload (extended header +
            // frames).
            // For ID3v2.3 tags with global unsynchronization, we de-unsynchronize the entire
            // payload block first.
            val payloadStart = ID3V2_HEADER_SIZE
            val payloadEnd = minOf(data.size, ID3V2_HEADER_SIZE + tagSize)
            if (payloadStart > payloadEnd) return null

            val payloadBuffer =
                if (majorVersion == ID3V2_VERSION_3 && isTagUnsynchronized) {
                    Log.d(
                        TAG,
                        "ID3v2.3 global unsynchronization enabled. " +
                            "Will de-unsynchronize payload block.",
                    )
                    val rawPayloadData = data.copyOfRange(payloadStart, payloadEnd)
                    val deUnsyncedPayload =
                        removeUnsynchronization(rawPayloadData, 0, rawPayloadData.size)
                    ByteBuffer.wrap(deUnsyncedPayload).order(ByteOrder.BIG_ENDIAN)
                } else {
                    val rawPayloadData = data.copyOfRange(payloadStart, payloadEnd)
                    ByteBuffer.wrap(rawPayloadData).order(ByteOrder.BIG_ENDIAN)
                }

            // Skip extended header if present (format depends on ID3v2 major version)
            if (hasExtendedHeader) {
                if (payloadBuffer.remaining() < SIZE_EXTENDED_HEADER_LENGTH) return null
                if (majorVersion == ID3V2_VERSION_4) {
                    val fb1 = payloadBuffer.get().toInt() and ID3V2_HEADER_SIZE_MASK
                    val fb2 = payloadBuffer.get().toInt() and ID3V2_HEADER_SIZE_MASK
                    val fb3 = payloadBuffer.get().toInt() and ID3V2_HEADER_SIZE_MASK
                    val fb4 = payloadBuffer.get().toInt() and ID3V2_HEADER_SIZE_MASK
                    val extHeaderSize = (fb1 shl 21) or (fb2 shl 14) or (fb3 shl 7) or fb4
                    if (
                        extHeaderSize < SIZE_EXTENDED_HEADER_LENGTH ||
                            extHeaderSize - SIZE_EXTENDED_HEADER_LENGTH > payloadBuffer.remaining()
                    ) {
                        return null
                    }
                    payloadBuffer.position(
                        payloadBuffer.position() + extHeaderSize - SIZE_EXTENDED_HEADER_LENGTH
                    )
                } else {
                    val extHeaderSize = payloadBuffer.getInt()
                    if (extHeaderSize < 0 || extHeaderSize > payloadBuffer.remaining()) return null
                    payloadBuffer.position(payloadBuffer.position() + extHeaderSize)
                }
            }

            var title: String? = null
            var artist: String? = null
            var album: String? = null
            var duration = 0L
            var artBytes: ByteArray? = null
            var artPictureType = -1
            var trackNumber = 0L
            var totalNumberOfTracks = 0L
            var genre: String? = null

            // Frame parsing loop
            while (payloadBuffer.remaining() >= ID3V2_FRAME_HEADER_SIZE) {
                // Read 4-character Frame ID (e.g. "TIT2", "APIC")
                val frameIdBytes = ByteArray(SIZE_FRAME_ID)
                payloadBuffer.get(frameIdBytes)

                // Stop if we encounter padding (null bytes)
                if (frameIdBytes[0] == 0.toByte()) {
                    break
                }
                val frameId = String(frameIdBytes, StandardCharsets.US_ASCII)

                // Read Frame Size (synchsafe integer in v4, standard 32-bit integer in v3)
                val frameSize =
                    if (majorVersion == ID3V2_VERSION_4) {
                        val fb1 = payloadBuffer.get().toInt() and ID3V2_HEADER_SIZE_MASK
                        val fb2 = payloadBuffer.get().toInt() and ID3V2_HEADER_SIZE_MASK
                        val fb3 = payloadBuffer.get().toInt() and ID3V2_HEADER_SIZE_MASK
                        val fb4 = payloadBuffer.get().toInt() and ID3V2_HEADER_SIZE_MASK
                        (fb1 shl 21) or (fb2 shl 14) or (fb3 shl 7) or fb4
                    } else {
                        payloadBuffer.getInt()
                    }

                if (payloadBuffer.remaining() < 2) {
                    break
                }
                val frameFlags = payloadBuffer.getShort().toInt() and 0xFFFF

                // Buffer boundary safety checks
                if (frameSize <= 0 || frameSize > payloadBuffer.remaining()) {
                    break
                }

                val frameEndPosition = payloadBuffer.position() + frameSize

                // Skip unsupported/complex formatting frames:
                // - ID3v2.4: Grouping (0x0040), Compression (0x0008), Encryption (0x0004) -> Mask
                // 0x004C
                // - ID3v2.3: Compression (0x0080), Encryption (0x0040), Grouping (0x0020) -> Mask
                // 0x00E0
                val formattingFlagsMask =
                    if (majorVersion == ID3V2_VERSION_4) FRAME_FORMATTING_FLAGS_MASK_V4
                    else FRAME_FORMATTING_FLAGS_MASK_V3
                val hasFormattingFlags = (frameFlags and formattingFlagsMask) != 0
                if (hasFormattingFlags) {
                    payloadBuffer.position(frameEndPosition)
                    continue
                }

                var frameData = ByteArray(frameSize)
                payloadBuffer.get(frameData)
                payloadBuffer.position(frameEndPosition)

                // Handle frame-level unsynchronization (ID3v2.4 only)
                val isFrameUnsynchronized =
                    (majorVersion == ID3V2_VERSION_4) &&
                        ((frameFlags and FRAME_FLAG_UNSYNCHRONIZATION_V4) != 0)
                if (isFrameUnsynchronized) {
                    frameData = removeUnsynchronization(frameData, 0, frameData.size)
                }

                // Handle Data Length Indicator (ID3v2.4 only)
                // If present, the first 4 bytes of payload are the uncompressed data size, which we
                // skip.
                val hasDataLength =
                    (majorVersion == ID3V2_VERSION_4) &&
                        ((frameFlags and FRAME_FLAG_DATA_LENGTH_V4) != 0)
                val contentData =
                    if (hasDataLength) {
                        if (frameData.size > 4) {
                            frameData.copyOfRange(4, frameData.size)
                        } else {
                            ByteArray(0)
                        }
                    } else {
                        frameData
                    }

                // Parse text metadata frames (TIT2, TPE1, TALB, TLEN, TRCK, TCON)
                if (frameId.startsWith("T")) {
                    if (contentData.isEmpty()) {
                        continue
                    }
                    val encoding = contentData[0].toInt()
                    val textBytes = contentData.copyOfRange(1, contentData.size)
                    val charset =
                        when (encoding) {
                            ID3_ENCODING_UTF16 -> StandardCharsets.UTF_16
                            ID3_ENCODING_UTF16BE -> StandardCharsets.UTF_16BE
                            ID3_ENCODING_UTF8 -> StandardCharsets.UTF_8
                            else -> StandardCharsets.ISO_8859_1
                        }
                    val decodedStrings =
                        String(textBytes, charset)
                            .split('\u0000')
                            .map { it.trim().replace("\uFEFF", "") }
                            .filter { it.isNotBlank() }
                    val text = decodedStrings.joinToString(", ")

                    when (frameId) {
                        "TIT2" -> title = text
                        "TPE1" -> artist = text
                        "TALB" -> album = text
                        "TLEN" -> text.toLongOrNull()?.let { duration = it } ?: 0L
                        "TRCK" -> {
                            val parts =
                                if (decodedStrings.size > 1) {
                                    decodedStrings
                                } else {
                                    decodedStrings.firstOrNull()?.split("/") ?: emptyList()
                                }
                            trackNumber = parts.getOrNull(0)?.toLongOrNull() ?: 0L
                            totalNumberOfTracks = parts.getOrNull(1)?.toLongOrNull() ?: 0L
                        }
                        "TCON" -> genre = text
                    }
                    // Parse Attached Picture frame (APIC)
                } else if (frameId == "APIC") {
                    // If we already have a front cover, skip extracting any further picture frames
                    if (artPictureType == APIC_PICTURE_TYPE_COVER_FRONT) {
                        continue
                    }
                    if (contentData.size <= 2) {
                        continue
                    }
                    val encoding = contentData[0].toInt() and 0xFF
                    var mimeTypeEnd = 1
                    while (
                        mimeTypeEnd < contentData.size && contentData[mimeTypeEnd] != 0.toByte()
                    ) {
                        mimeTypeEnd++
                    }
                    if (mimeTypeEnd + 1 >= contentData.size) {
                        continue
                    }
                    val pictureType = contentData[mimeTypeEnd + 1].toInt() and 0xFF
                    val descStart = mimeTypeEnd + 2
                    var descEnd = descStart
                    if (encoding == ID3_ENCODING_UTF16 || encoding == ID3_ENCODING_UTF16BE) {
                        while (
                            descEnd + 1 < contentData.size &&
                                !(contentData[descEnd] == 0.toByte() &&
                                    contentData[descEnd + 1] == 0.toByte())
                        ) {
                            descEnd += 2
                        }
                        if (descEnd + 1 < contentData.size) {
                            descEnd += 2
                        } else {
                            descEnd = contentData.size
                        }
                    } else {
                        while (descEnd < contentData.size && contentData[descEnd] != 0.toByte()) {
                            descEnd++
                        }
                        if (descEnd < contentData.size) {
                            descEnd++
                        }
                    }
                    if (descEnd >= contentData.size) {
                        continue
                    }
                    // Prioritize Cover (front) over other picture types
                    if (pictureType == APIC_PICTURE_TYPE_COVER_FRONT || artBytes == null) {
                        artBytes = contentData.copyOfRange(descEnd, contentData.size)
                        artPictureType = pictureType
                    }
                }
            }
            return Id3Metadata(
                title,
                artist,
                album,
                duration,
                artBytes,
                trackNumber,
                totalNumberOfTracks,
                genre,
            )
        } catch (e: Exception) {
            Log.e(TAG, "Error parsing ID3v2 metadata: ${e.message}")
            return null
        }
    }

    private fun removeUnsynchronization(data: ByteArray, start: Int, end: Int): ByteArray {
        val result = ByteArray(end - start)
        var writePos = 0
        var readPos = start
        while (readPos < end) {
            val b = data[readPos]
            result[writePos++] = b
            if (b == 0xFF.toByte() && readPos + 1 < end && data[readPos + 1] == 0.toByte()) {
                readPos += 2
            } else {
                readPos++
            }
        }
        return result.copyOfRange(0, writePos)
    }
}
