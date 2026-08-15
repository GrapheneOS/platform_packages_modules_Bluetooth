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

import com.google.common.truth.Truth.assertThat
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.JUnit4

@RunWith(JUnit4::class)
class Id3ParserTest {

    data class TestFrame(val id: String, val flags: Int, val data: ByteArray)

    @Test
    fun parseId3v2Metadata_withExtendedHeader_skipsItAndParsesCorrectly() {
        // ID3v2.4 tag with extended header
        // Extended header size is 6 bytes (4 bytes size + 1 byte flag count + 1 byte flags)
        val extHeader = byteArrayOf(0, 0, 0, 6, 1, 0)
        val titleTextBytes = "Title With Extended Header".toByteArray(StandardCharsets.UTF_8)
        val titleFrameData = ByteArray(1 + titleTextBytes.size)
        titleFrameData[0] = 3 // UTF-8 encoding
        System.arraycopy(titleTextBytes, 0, titleFrameData, 1, titleTextBytes.size)

        val frames = listOf(TestFrame("TIT2", 0, titleFrameData))
        val id3Bytes = serializeId3v2TagWithOptions(0x40, frames, extHeader)

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.title).isEqualTo("Title With Extended Header")
    }

    @Test
    fun parseId3v2Metadata_withCompressedFrame_skipsItAndParsesOtherFrames() {
        // 1st Frame (TIT2): Compressed, flags = 0x0008 (ID3v2.4 compression flag)
        val titleTextBytes = "Compressed Title".toByteArray(StandardCharsets.UTF_8)
        val titleFrameData = ByteArray(1 + titleTextBytes.size)
        titleFrameData[0] = 3 // UTF-8 encoding
        System.arraycopy(titleTextBytes, 0, titleFrameData, 1, titleTextBytes.size)
        val compressedFrame = TestFrame("TIT2", 0x0008, titleFrameData)

        // 2nd Frame (TPE1): Normal, artist name
        val artistTextBytes = "Normal Artist".toByteArray(StandardCharsets.UTF_8)
        val artistFrameData = ByteArray(1 + artistTextBytes.size)
        artistFrameData[0] = 3 // UTF-8 encoding
        System.arraycopy(artistTextBytes, 0, artistFrameData, 1, artistTextBytes.size)
        val normalFrame = TestFrame("TPE1", 0, artistFrameData)

        val id3Bytes = serializeId3v2TagWithOptions(0, listOf(compressedFrame, normalFrame))

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.title).isNull()
        assertThat(metadata?.artist).isEqualTo("Normal Artist")
    }

    @Test
    fun parseId3v2Metadata_withCorruptFrameSize_doesNotCrash() {
        val header = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
        header.put("ID3".toByteArray(StandardCharsets.US_ASCII))
        header.put(0x04) // version 4
        header.put(0x00) // revision
        header.put(0x00) // flags
        header.putInt(100) // size

        val frameHeader = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
        frameHeader.put("TIT2".toByteArray(StandardCharsets.US_ASCII))
        frameHeader.putInt(Int.MAX_VALUE - 5)
        frameHeader.putShort(0)

        val corruptId3Bytes = header.array() + frameHeader.array() + byteArrayOf(1, 2, 3)

        val metadata = requireNotNull(Id3Parser.parseId3v2Metadata(corruptId3Bytes))
        assertThat(metadata.title).isNull()
    }

    @Test
    fun parseId3v2Metadata_withUnsynchronization_removesUnsyncAndParsesCorrectly() {
        val frameHeader = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
        frameHeader.put("TIT2".toByteArray(StandardCharsets.US_ASCII))
        frameHeader.put(0.toByte())
        frameHeader.put(0.toByte())
        frameHeader.put(0.toByte())
        frameHeader.put(18.toByte())
        frameHeader.putShort(3.toShort())

        val framePayload =
            byteArrayOf(
                0,
                0,
                0,
                13,
                0,
                'U'.code.toByte(),
                'n'.code.toByte(),
                's'.code.toByte(),
                'y'.code.toByte(),
                'n'.code.toByte(),
                'c'.code.toByte(),
                ' '.code.toByte(),
                0xFF.toByte(),
                0x00.toByte(),
                'T'.code.toByte(),
                'e'.code.toByte(),
                'x'.code.toByte(),
                't'.code.toByte(),
            )

        val framesData = frameHeader.array() + framePayload

        val tagHeader = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
        tagHeader.put("ID3".toByteArray(StandardCharsets.US_ASCII))
        tagHeader.put(4.toByte())
        tagHeader.put(0.toByte())
        tagHeader.put(0.toByte())
        val size = framesData.size
        val b1 = (size shr 21) and 0x7F
        val b2 = (size shr 14) and 0x7F
        val b3 = (size shr 7) and 0x7F
        val b4 = size and 0x7F
        tagHeader.put(b1.toByte())
        tagHeader.put(b2.toByte())
        tagHeader.put(b3.toByte())
        tagHeader.put(b4.toByte())

        val id3Bytes = tagHeader.array() + framesData

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.title).isEqualTo("Unsync \u00FFText")
    }

    @Test
    fun parseId3v23Metadata_withGlobalUnsynchronization_removesUnsyncAndParsesCorrectly() {
        val titleTextBytes = "Unsync Title \u00FF Text".toByteArray(StandardCharsets.ISO_8859_1)
        val titleFrameData = ByteArray(1 + titleTextBytes.size)
        titleFrameData[0] = 0
        System.arraycopy(titleTextBytes, 0, titleFrameData, 1, titleTextBytes.size)
        val titleFrame = TestFrame("TIT2", 0, titleFrameData)

        val id3Bytes = serializeId3v23TagWithOptions(0x80, listOf(titleFrame))

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.title).isEqualTo("Unsync Title \u00FF Text")
    }

    @Test
    fun parseId3v23Metadata_withGlobalUnsyncAndExtendedHeader_skipsExtHeaderAndParsesCorrectly() {
        val extHeader = byteArrayOf(0, 0, 0, 6, 0x80.toByte(), 0, 0xFF.toByte(), 0, 0, 0)
        val titleTextBytes = "Title with Ext Header".toByteArray(StandardCharsets.UTF_8)
        val titleFrameData = ByteArray(1 + titleTextBytes.size)
        titleFrameData[0] = 3
        System.arraycopy(titleTextBytes, 0, titleFrameData, 1, titleTextBytes.size)
        val titleFrame = TestFrame("TIT2", 0, titleFrameData)

        val id3Bytes = serializeId3v23TagWithOptions(0x80 or 0x40, listOf(titleFrame), extHeader)

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.title).isEqualTo("Title with Ext Header")
    }

    @Test
    fun parseId3v23Metadata_withExtendedHeader_skipsItAndParsesCorrectly() {
        val extHeader = byteArrayOf(0, 0, 0, 6, 0, 0, 0, 0, 0, 0)
        val titleTextBytes = "Title with Ext Header v3".toByteArray(StandardCharsets.UTF_8)
        val titleFrameData = ByteArray(1 + titleTextBytes.size)
        titleFrameData[0] = 3
        System.arraycopy(titleTextBytes, 0, titleFrameData, 1, titleTextBytes.size)
        val titleFrame = TestFrame("TIT2", 0, titleFrameData)

        val id3Bytes = serializeId3v23TagWithOptions(0x40, listOf(titleFrame), extHeader)

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.title).isEqualTo("Title with Ext Header v3")
    }

    @Test
    fun parseId3v2Metadata_withMultiValueString_replacesNullWithSpace() {
        val titleTextBytes = "Rock\u0000Pop".toByteArray(StandardCharsets.ISO_8859_1)
        val titleFrameData = ByteArray(1 + titleTextBytes.size)
        titleFrameData[0] = 0
        System.arraycopy(titleTextBytes, 0, titleFrameData, 1, titleTextBytes.size)
        val titleFrame = TestFrame("TIT2", 0, titleFrameData)

        val id3Bytes = serializeId3v2TagWithOptions(0, listOf(titleFrame))

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.title).isEqualTo("Rock, Pop")
    }

    @Test
    fun parseId3v2Metadata_withInvalidSynchsafeSize_returnsNull() {
        val header = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
        header.put("ID3".toByteArray(StandardCharsets.US_ASCII))
        header.put(4.toByte())
        header.put(0x00)
        header.put(0x00)
        header.put(0x80.toByte())
        header.put(0x00)
        header.put(0x00)
        header.put(0x10)

        val metadata = Id3Parser.parseId3v2Metadata(header.array() + ByteArray(20))
        assertThat(metadata).isNull()
    }

    @Test
    fun parseId3v2Metadata_withMultiplePictures_prioritizesFrontCover() {
        val logoPayload =
            byteArrayOf(
                0,
                'p'.code.toByte(),
                'n'.code.toByte(),
                'g'.code.toByte(),
                0,
                0x13,
                0,
                1,
                1,
                1,
            )
        val logoFrame = TestFrame("APIC", 0, logoPayload)

        val coverPayload =
            byteArrayOf(
                0,
                'p'.code.toByte(),
                'n'.code.toByte(),
                'g'.code.toByte(),
                0,
                0x03,
                0,
                3,
                3,
                3,
            )
        val coverFrame = TestFrame("APIC", 0, coverPayload)

        val leafletPayload =
            byteArrayOf(
                0,
                'p'.code.toByte(),
                'n'.code.toByte(),
                'g'.code.toByte(),
                0,
                0x05,
                0,
                5,
                5,
                5,
            )
        val leafletFrame = TestFrame("APIC", 0, leafletPayload)

        val id3Bytes = serializeId3v2TagWithOptions(0, listOf(logoFrame, coverFrame, leafletFrame))

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.artBytes).isEqualTo(byteArrayOf(3, 3, 3))
    }

    @Test
    fun parseId3v2Metadata_withUtf16BomMultiValueString_stripsBomCorrectly() {
        // UTF-16 with BOM (encoding = 1). Two strings: "Artist A" and "Artist B", each starting
        // with BOM 0xFEFF
        val bom = byteArrayOf(0xFE.toByte(), 0xFF.toByte())
        val artistA = "Artist A".toByteArray(StandardCharsets.UTF_16BE)
        val nullSep = byteArrayOf(0, 0)
        val artistB = "Artist B".toByteArray(StandardCharsets.UTF_16BE)

        val payload =
            ByteArray(1 + bom.size + artistA.size + nullSep.size + bom.size + artistB.size)
        payload[0] = 1 // UTF-16
        var pos = 1
        System.arraycopy(bom, 0, payload, pos, bom.size)
        pos += bom.size
        System.arraycopy(artistA, 0, payload, pos, artistA.size)
        pos += artistA.size
        System.arraycopy(nullSep, 0, payload, pos, nullSep.size)
        pos += nullSep.size
        System.arraycopy(bom, 0, payload, pos, bom.size)
        pos += bom.size
        System.arraycopy(artistB, 0, payload, pos, artistB.size)

        val frame = TestFrame("TPE1", 0, payload)
        val id3Bytes = serializeId3v2TagWithOptions(0, listOf(frame))

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.artist).isEqualTo("Artist A, Artist B")
    }

    @Test
    fun parseId3v2Metadata_withNullSeparatedTrck_parsesTrackAndTotalCorrectly() {
        // TRCK frame with "4\012" in UTF-8
        val payload = byteArrayOf(3, '4'.code.toByte(), 0, '1'.code.toByte(), '2'.code.toByte())
        val frame = TestFrame("TRCK", 0, payload)
        val id3Bytes = serializeId3v2TagWithOptions(0, listOf(frame))

        val metadata = Id3Parser.parseId3v2Metadata(id3Bytes)
        assertThat(metadata?.trackNumber).isEqualTo(4L)
        assertThat(metadata?.totalNumberOfTracks).isEqualTo(12L)
    }

    private fun serializeId3v23TagWithOptions(
        flags: Int,
        frames: List<TestFrame>,
        extendedHeader: ByteArray? = null,
    ): ByteArray {
        val frameBytesList = mutableListOf<ByteArray>()
        var totalFrameSize = 0
        val isGlobalUnsync = (flags and 0x80) != 0

        for (frame in frames) {
            val frameData = frame.data
            val frameHeader = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
            frameHeader.put(frame.id.toByteArray(StandardCharsets.US_ASCII))

            val size = frameData.size
            frameHeader.putInt(size)
            frameHeader.putShort(frame.flags.toShort())

            frameBytesList.add(frameHeader.array() + frameData)
            totalFrameSize += 10 + frameData.size
        }

        val extHeaderBytes = extendedHeader ?: ByteArray(0)
        var payloadBytes = extHeaderBytes
        for (fb in frameBytesList) {
            payloadBytes += fb
        }

        if (isGlobalUnsync) {
            payloadBytes = applyUnsynchronization(payloadBytes)
        }

        val totalTagSize = payloadBytes.size

        val header = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
        header.put("ID3".toByteArray(StandardCharsets.US_ASCII))
        header.put(3.toByte())
        header.put(0x00)
        header.put(flags.toByte())
        val b1 = (totalTagSize shr 21) and 0x7F
        val b2 = (totalTagSize shr 14) and 0x7F
        val b3 = (totalTagSize shr 7) and 0x7F
        val b4 = totalTagSize and 0x7F
        header.put(b1.toByte())
        header.put(b2.toByte())
        header.put(b3.toByte())
        header.put(b4.toByte())

        return header.array() + payloadBytes
    }

    private fun applyUnsynchronization(data: ByteArray): ByteArray {
        val baos = ByteArrayOutputStream()
        for (i in data.indices) {
            val b = data[i]
            baos.write(b.toInt())
            if (b == 0xFF.toByte()) {
                if (
                    i + 1 == data.size ||
                        data[i + 1] == 0.toByte() ||
                        (data[i + 1].toInt() and 0xFF) >= 0xE0
                ) {
                    baos.write(0)
                }
            }
        }
        return baos.toByteArray()
    }

    private fun serializeId3v2TagWithOptions(
        flags: Int,
        frames: List<TestFrame>,
        extendedHeader: ByteArray? = null,
    ): ByteArray {
        val frameBytesList = mutableListOf<ByteArray>()
        var totalFrameSize = 0
        for (frame in frames) {
            val frameData = frame.data
            val frameHeader = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
            frameHeader.put(frame.id.toByteArray(StandardCharsets.US_ASCII))

            val size = frameData.size
            val fb1 = (size shr 21) and 0x7F
            val fb2 = (size shr 14) and 0x7F
            val fb3 = (size shr 7) and 0x7F
            val fb4 = size and 0x7F
            frameHeader.put(fb1.toByte())
            frameHeader.put(fb2.toByte())
            frameHeader.put(fb3.toByte())
            frameHeader.put(fb4.toByte())
            frameHeader.putShort(frame.flags.toShort())

            frameBytesList.add(frameHeader.array() + frameData)
            totalFrameSize += 10 + frameData.size
        }

        val extHeaderBytes = extendedHeader ?: ByteArray(0)
        val totalTagSize = totalFrameSize + extHeaderBytes.size

        val header = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
        header.put("ID3".toByteArray(StandardCharsets.US_ASCII))
        header.put(4.toByte())
        header.put(0x00)
        header.put(flags.toByte())
        val b1 = (totalTagSize shr 21) and 0x7F
        val b2 = (totalTagSize shr 14) and 0x7F
        val b3 = (totalTagSize shr 7) and 0x7F
        val b4 = totalTagSize and 0x7F
        header.put(b1.toByte())
        header.put(b2.toByte())
        header.put(b3.toByte())
        header.put(b4.toByte())

        var result = header.array() + extHeaderBytes
        for (fb in frameBytesList) {
            result += fb
        }
        return result
    }
}
