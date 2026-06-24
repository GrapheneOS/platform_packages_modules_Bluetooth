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

import android.bluetooth.BluetoothDevice
import android.content.Context
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.filters.SmallTest
import com.android.bluetooth.TestUtils
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.io.File
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(BluetoothTestRunner::class)
@SmallTest
class McpImageStoreTest {
    @get:Rule val mockitoRule = MockitoRule()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val device: BluetoothDevice = TestUtils.getTestDevice(42)
    private val device2: BluetoothDevice = TestUtils.getTestDevice(43)

    private lateinit var imageStore: McpImageStore

    @Before
    fun setUp() {
        imageStore =
            McpImageStore(
                context,
                uriGenerator = { _, file ->
                    Uri.parse("content://${PROVIDER_AUTHORITY}/${SHARED_IMAGES_DIR}/${file.name}")
                },
            )
        imageStore.removeAllImages()
    }

    @After
    fun tearDown() {
        imageStore.removeAllImages()
    }

    @Test
    fun saveImage_createsFileAndReturnsUri() {
        val fileName = "test_image.png"
        val data = byteArrayOf(1, 2, 3, 4)

        val uri = imageStore.saveImage(fileName, data)
        assertThat(uri?.toString())
            .isEqualTo("content://${PROVIDER_AUTHORITY}/${SHARED_IMAGES_DIR}/$fileName")

        val file = requireNotNull(imageStore.getImage(fileName))
        assertThat(file.exists()).isTrue()
        assertThat(file.readBytes()).isEqualTo(data)
    }

    @Test
    fun savePlayerIcon_savesCorrectFileName() {
        val data = byteArrayOf(5, 6, 7)
        val controllerId = 1
        val expectedFileName = "player_icon_${device.address.replace(":", "_")}_$controllerId.png"

        val uri = imageStore.savePlayerIcon(device, controllerId, data)
        assertThat(uri?.toString())
            .isEqualTo("content://${PROVIDER_AUTHORITY}/${SHARED_IMAGES_DIR}/$expectedFileName")

        val file = requireNotNull(imageStore.getImage(expectedFileName))
        assertThat(file.exists()).isTrue()
        assertThat(file.readBytes()).isEqualTo(data)
    }

    @Test
    fun saveTrackArtwork_savesCorrectFileName() {
        val data = byteArrayOf(8, 9, 10)
        val controllerId = 2
        val objectId = 0x1234L
        val ext = "jpg"
        val expectedFileName =
            "track_art_${device.address.replace(":", "_")}_${controllerId}_$objectId.$ext"

        val uri = imageStore.saveTrackArtwork(device, controllerId, objectId, ext, data)
        assertThat(uri?.toString())
            .isEqualTo("content://${PROVIDER_AUTHORITY}/${SHARED_IMAGES_DIR}/$expectedFileName")

        val file = requireNotNull(imageStore.getImage(expectedFileName))
        assertThat(file.exists()).isTrue()
        assertThat(file.readBytes()).isEqualTo(data)
    }

    @Test
    fun removeImage_deletesFile() {
        val fileName = "to_remove.png"
        imageStore.saveImage(fileName, byteArrayOf(1))
        val fileBefore = requireNotNull(imageStore.getImage(fileName))
        assertThat(fileBefore.exists()).isTrue()

        val deleted = imageStore.removeImage(fileName)
        assertThat(deleted).isTrue()
        assertThat(imageStore.getImage(fileName)).isNull()
    }

    @Test
    fun removeImagesForDevice_deletesOnlyTargetDeviceImages() {
        imageStore.savePlayerIcon(device, 1, byteArrayOf(1))
        imageStore.saveTrackArtwork(device, 1, 100L, "png", byteArrayOf(2))
        imageStore.savePlayerIcon(device2, 1, byteArrayOf(3))
        imageStore.saveImage("unrelated.png", byteArrayOf(4))

        imageStore.removeImagesForDevice(device)

        val dir = File(context.cacheDir, SHARED_IMAGES_DIR)
        val remainingFiles = dir.listFiles()?.map { it.name } ?: emptyList()

        val sanitizedDev1 = device.address.replace(":", "_")
        val sanitizedDev2 = device2.address.replace(":", "_")

        assertThat(remainingFiles.none { it.contains(sanitizedDev1) }).isTrue()
        assertThat(remainingFiles.any { it.contains(sanitizedDev2) }).isTrue()
        assertThat(remainingFiles).contains("unrelated.png")
    }

    @Test
    fun removeAllImages_deletesAllFiles() {
        imageStore.savePlayerIcon(device, 1, byteArrayOf(1))
        imageStore.saveImage("test.png", byteArrayOf(2))

        imageStore.removeAllImages()

        val dir = File(context.cacheDir, SHARED_IMAGES_DIR)
        assertThat(dir.listFiles() ?: emptyArray()).isEmpty()
    }
}
