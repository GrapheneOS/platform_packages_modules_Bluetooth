/*
 * Copyright (C) 2019 The Android Open Source Project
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

package com.android.bluetooth.avrcpcontroller;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import com.android.bluetooth.btservice.AdapterService;

import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Optional;

/**
 * A provider of downloaded cover art images.
 *
 * <p>Cover art images are downloaded from remote devices and are promised to be "good" for the life
 * of a connection.
 *
 * <p>Android applications are provided a Uri with their MediaMetadata and MediaItem objects that
 * points back to this provider. Uris are in the following format:
 *
 * <p>content://com.android.bluetooth.avrcpcontroller.AvrcpCoverArtProvider/<device>/<image-handle>
 *
 * <p>It's expected by the Media framework that artwork at URIs will be available using the
 * ContentResolver#openInputStream and BitmapFactory#decodeStream functions. Our provider must
 * enable that usage pattern.
 */
public class AvrcpCoverArtProvider extends ContentProvider {
    private static final String TAG = AvrcpCoverArtProvider.class.getSimpleName();

    static final String AUTHORITY = "com.android.bluetooth.avrcpcontroller.AvrcpCoverArtProvider";
    static final Uri CONTENT_URI = Uri.parse("content://" + AUTHORITY);

    /**
     * Get the Uri for a cover art image based on the device and image handle
     *
     * @param device The Bluetooth device from which an image originated
     * @param imageUuid The provided UUID of the cover artwork
     * @return The Uri this provider will store the downloaded image at
     */
    public static Uri getImageUri(BluetoothDevice device, String imageUuid) {
        if (device == null || imageUuid == null || "".equals(imageUuid)) return null;
        Uri uri =
                CONTENT_URI
                        .buildUpon()
                        .appendQueryParameter("device", device.getAddress())
                        .appendQueryParameter("uuid", imageUuid)
                        .build();
        debug("getImageUri -> " + uri.toString());
        return uri;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        debug("openFile(" + uri + ", '" + mode + "')");
        String address = null;
        String imageUuid = null;
        BluetoothDevice device = null;
        try {
            address = uri.getQueryParameter("device");
            imageUuid = uri.getQueryParameter("uuid");
        } catch (NullPointerException e) {
            throw new FileNotFoundException();
        }

        BluetoothAdapter adapter =
                getContext().getSystemService(BluetoothManager.class).getAdapter();
        try {
            device = adapter.getRemoteDevice(address);
        } catch (IllegalArgumentException e) {
            throw new FileNotFoundException();
        }

        ParcelFileDescriptor pfd = null;
        try {
            pfd = getImageDescriptor(device, imageUuid);
        } catch (IOException e) {
            debug("Failed to create inputstream from Bitmap");
            throw new FileNotFoundException();
        }
        return pfd;
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(
            Uri uri,
            String[] projection,
            String selection,
            String[] selectionArgs,
            String sortOrder) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    private static ParcelFileDescriptor getImageDescriptor(BluetoothDevice device, String imageUuid)
            throws FileNotFoundException, IOException {
        debug("getImageDescriptor(" + device + ", " + imageUuid + ")");
        Bitmap image = getImage(device, imageUuid);
        if (image == null) {
            debug("Could not get requested image");
            throw new FileNotFoundException();
        }

        final ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
        Thread transferThread =
                new Thread() {
                    public void run() {
                        try {
                            FileOutputStream fout =
                                    new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1]);
                            image.compress(Bitmap.CompressFormat.PNG, 100, fout);
                            fout.flush();
                            fout.close();
                        } catch (IOException e) {
                            /* Something bad must have happened writing the image data */
                        }
                    }
                };
        transferThread.start();
        return pipe[0];
    }

    private static Bitmap getImage(BluetoothDevice device, String imageUuid) {
        final var avrcpController =
                Optional.ofNullable(AdapterService.deprecatedGetAdapterService())
                        .flatMap(aS -> aS.getProfileManager().getAvrcpController());
        if (avrcpController.isEmpty()) {
            debug("Failed to get service, cover art not available");
            return null;
        }

        AvrcpCoverArtManager manager = avrcpController.get().getCoverArtManager();
        if (manager == null) {
            debug("Failed to get cover art manager. Cover art may not be enabled.");
            return null;
        }
        return manager.getImage(device, imageUuid);
    }

    private static void debug(String msg) {
        Log.d(TAG, msg);
    }
}
