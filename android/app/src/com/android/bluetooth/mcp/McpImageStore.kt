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
import android.util.Log
import androidx.core.content.FileProvider
import java.io.File
import java.io.FileOutputStream

/** Encapsulates image storage (player icons, track artwork) for MCP. */
class McpImageStore(
    private val context: Context,
    private val uriGenerator: (Context, File) -> Uri = { ctx, file ->
        FileProvider.getUriForFile(ctx, PROVIDER_AUTHORITY, file)
    },
) {

    private fun getImagesDir(): File? {
        val dir = context.cacheDir ?: return null
        return File(dir, SHARED_IMAGES_DIR)
    }

    /**
     * Saves raw image bytes to a file in the shared images directory and returns its content URI.
     */
    fun saveImage(fileName: String, data: ByteArray): Uri? {
        try {
            val iconsDir = getImagesDir() ?: return null
            if (!iconsDir.exists() && !iconsDir.mkdirs()) {
                Log.e(TAG, "Failed to create $SHARED_IMAGES_DIR directory")
                return null
            }
            val file = File(iconsDir, fileName)
            FileOutputStream(file).use { fos -> fos.write(data) }
            val uri = uriGenerator(context, file)
            Log.d(TAG, "Successfully saved image $fileName, URI: $uri")
            return uri
        } catch (e: Exception) {
            Log.e(TAG, "Error saving image to file $fileName: ${e.message}")
            return null
        }
    }

    /** Saves a media player icon for a given device and media controller ID. */
    fun savePlayerIcon(device: BluetoothDevice, mediaControllerId: Int, data: ByteArray): Uri? {
        val fileName = "player_icon_${device.address.replace(":", "_")}_${mediaControllerId}.png"
        return saveImage(fileName, data)
    }

    /** Saves track artwork for a given device, media controller ID, and track object ID. */
    fun saveTrackArtwork(
        device: BluetoothDevice,
        mediaControllerId: Int,
        objectId: Long,
        extension: String,
        data: ByteArray,
    ): Uri? {
        val fileName =
            "track_art_${device.address.replace(":", "_")}_${mediaControllerId}_$objectId.$extension"
        return saveImage(fileName, data)
    }

    /** Retrieves an existing image file by filename, or null if it does not exist. */
    fun getImage(fileName: String): File? {
        try {
            val iconsDir = getImagesDir() ?: return null
            val file = File(iconsDir, fileName)
            return if (file.exists()) file else null
        } catch (e: Exception) {
            Log.e(TAG, "Error getting image $fileName: ${e.message}")
            return null
        }
    }

    /** Removes a specific image file by filename. */
    fun removeImage(fileName: String): Boolean {
        try {
            val iconsDir = getImagesDir() ?: return false
            val file = File(iconsDir, fileName)
            if (file.exists()) {
                val deleted = file.delete()
                if (deleted) {
                    Log.d(TAG, "Deleted image file: $fileName")
                } else {
                    Log.w(TAG, "Failed to delete image file: $fileName")
                }
                return deleted
            }
            return false
        } catch (e: Exception) {
            Log.e(TAG, "Error removing image $fileName: ${e.message}")
            return false
        }
    }

    /** Removes all cached image files associated with a specific device. */
    fun removeImagesForDevice(device: BluetoothDevice) {
        try {
            val iconsDir = getImagesDir() ?: return
            if (iconsDir.exists()) {
                val prefixIcon = "player_icon_${device.address.replace(":", "_")}"
                val prefixArt = "track_art_${device.address.replace(":", "_")}"
                iconsDir.listFiles()?.forEach { file ->
                    if (file.name.startsWith(prefixIcon) || file.name.startsWith(prefixArt)) {
                        if (file.delete()) {
                            Log.d(TAG, "Deleted cached file: ${file.name}")
                        } else {
                            Log.w(TAG, "Failed to delete cached file: ${file.name}")
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error cleaning up cache files for device $device: ${e.message}")
        }
    }

    /** Removes all cached image files in the shared images directory. */
    fun removeAllImages() {
        try {
            val iconsDir = getImagesDir() ?: return
            if (iconsDir.exists()) {
                iconsDir.listFiles()?.forEach { file ->
                    if (file.delete()) {
                        Log.d(TAG, "Deleted cached file: ${file.name}")
                    } else {
                        Log.w(TAG, "Failed to delete cached file: ${file.name}")
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error cleaning up all cache files: ${e.message}")
        }
    }

    companion object {
        private val TAG = McpImageStore::class.java.simpleName
    }
}
