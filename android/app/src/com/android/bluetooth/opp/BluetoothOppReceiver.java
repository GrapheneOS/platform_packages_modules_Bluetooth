/*
 * Copyright (c) 2008-2009, Motorola, Inc.
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * - Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *
 * - Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * - Neither the name of the Motorola, Inc. nor the names of its contributors
 * may be used to endorse or promote products derived from this software
 * without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

package com.android.bluetooth.opp;

import android.app.NotificationManager;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothDevicePicker;
import android.content.BroadcastReceiver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.util.Log;
import android.widget.Toast;

import com.android.bluetooth.BluetoothMethodProxy;
import com.android.bluetooth.R;

/**
 * Receives and handles: system broadcasts; Intents from other applications; Intents from
 * OppService; Intents from modules in Opp application layer.
 */
public class BluetoothOppReceiver extends BroadcastReceiver {
    private static final String TAG = BluetoothOppReceiver.class.getSimpleName();

    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        Log.d(TAG, " action :" + action);
        if (action == null) return;
        switch (action) {
            case BluetoothDevicePicker.ACTION_DEVICE_SELECTED -> {
                BluetoothOppManager mOppManager = BluetoothOppManager.getInstance(context);

                BluetoothDevice remoteDevice =
                        intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);

                if (remoteDevice == null) {
                    mOppManager.cleanUpSendingFileInfo();
                    return;
                }

                Log.d(TAG, "Received BT device selected intent, bt device: " + remoteDevice);

                // Insert transfer session record to database
                mOppManager.startTransfer(remoteDevice);

                // Display toast message
                String deviceName = mOppManager.getDeviceName(remoteDevice);
                String toastMsg;
                int batchSize = mOppManager.getBatchSize();
                if (mOppManager.mMultipleFlag) {
                    toastMsg =
                            context.getString(
                                    R.string.bt_toast_5, Integer.toString(batchSize), deviceName);
                } else {
                    toastMsg = context.getString(R.string.bt_toast_4, deviceName);
                }
                Toast.makeText(context, toastMsg, Toast.LENGTH_SHORT).show();
            }
            case Constants.ACTION_DECLINE -> {
                Log.v(TAG, "Receiver ACTION_DECLINE");

                Uri uri = intent.getData();
                ContentValues values = new ContentValues();
                values.put(
                        BluetoothShare.USER_CONFIRMATION, BluetoothShare.USER_CONFIRMATION_DENIED);
                BluetoothMethodProxy.getInstance()
                        .contentResolverUpdate(
                                context.getContentResolver(), uri, values, null, null);
                cancelNotification(context, BluetoothOppNotification.NOTIFICATION_ID_PROGRESS);
            }
            case Constants.ACTION_ACCEPT -> {
                Log.v(TAG, "Receiver ACTION_ACCEPT");

                Uri uri = intent.getData();
                ContentValues values = new ContentValues();
                values.put(
                        BluetoothShare.USER_CONFIRMATION,
                        BluetoothShare.USER_CONFIRMATION_CONFIRMED);
                BluetoothMethodProxy.getInstance()
                        .contentResolverUpdate(
                                context.getContentResolver(), uri, values, null, null);
            }
            case Constants.ACTION_OPEN, Constants.ACTION_LIST -> {
                if (action.equals(Constants.ACTION_OPEN)) {
                    Log.v(TAG, "Receiver open for " + intent.getData());
                } else {
                    Log.v(TAG, "Receiver list for " + intent.getData());
                }

                Uri uri = intent.getData();
                BluetoothOppTransferInfo transInfo = BluetoothOppUtility.queryRecord(context, uri);
                if (transInfo == null) {
                    Log.e(TAG, "Error: Can not get data from db");
                    return;
                }

                if (transInfo.mDirection == BluetoothShare.DIRECTION_INBOUND
                        && BluetoothShare.isStatusSuccess(transInfo.mStatus)) {
                    // if received file successfully, open this file
                    BluetoothOppUtility.openReceivedFile(
                            context,
                            transInfo.mFileName,
                            transInfo.mFileType,
                            transInfo.mTimeStamp,
                            uri);
                    BluetoothOppUtility.updateVisibilityToHidden(context, uri);
                } else {
                    Intent in = new Intent(context, BluetoothOppTransferActivity.class);
                    in.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                    in.setData(uri.normalizeScheme());
                    context.startActivity(in);
                }
            }
            case Constants.ACTION_HIDE -> {
                Log.v(TAG, "Receiver hide for " + intent.getData());
                Cursor cursor =
                        BluetoothMethodProxy.getInstance()
                                .contentResolverQuery(
                                        context.getContentResolver(),
                                        intent.getData(),
                                        null,
                                        null,
                                        null,
                                        null);
                if (cursor != null) {
                    if (cursor.moveToFirst()) {
                        int visibilityColumn =
                                cursor.getColumnIndexOrThrow(BluetoothShare.VISIBILITY);
                        int visibility = cursor.getInt(visibilityColumn);
                        int userConfirmationColumn =
                                cursor.getColumnIndexOrThrow(BluetoothShare.USER_CONFIRMATION);
                        int userConfirmation = cursor.getInt(userConfirmationColumn);
                        if (((userConfirmation == BluetoothShare.USER_CONFIRMATION_PENDING))
                                && visibility == BluetoothShare.VISIBILITY_VISIBLE) {
                            ContentValues values = new ContentValues();
                            values.put(BluetoothShare.VISIBILITY, BluetoothShare.VISIBILITY_HIDDEN);
                            BluetoothMethodProxy.getInstance()
                                    .contentResolverUpdate(
                                            context.getContentResolver(),
                                            intent.getData(),
                                            values,
                                            null,
                                            null);
                            Log.v(TAG, "Action_hide received and db updated");
                        }
                    }
                    cursor.close();
                }
            }
            case Constants.ACTION_HIDE_COMPLETED_INBOUND_TRANSFER -> {
                Log.v(TAG, "Received ACTION_HIDE_COMPLETED_INBOUND_TRANSFER");
                ContentValues updateValues = new ContentValues();
                updateValues.put(BluetoothShare.VISIBILITY, BluetoothShare.VISIBILITY_HIDDEN);
                BluetoothMethodProxy.getInstance()
                        .contentResolverUpdate(
                                context.getContentResolver(),
                                BluetoothShare.CONTENT_URI,
                                updateValues,
                                BluetoothOppNotification.WHERE_COMPLETED_INBOUND,
                                null);
            }
            case Constants.ACTION_HIDE_COMPLETED_OUTBOUND_TRANSFER -> {
                Log.v(TAG, "Received ACTION_HIDE_COMPLETED_OUTBOUND_TRANSFER");
                ContentValues updateValues = new ContentValues();
                updateValues.put(BluetoothShare.VISIBILITY, BluetoothShare.VISIBILITY_HIDDEN);
                BluetoothMethodProxy.getInstance()
                        .contentResolverUpdate(
                                context.getContentResolver(),
                                BluetoothShare.CONTENT_URI,
                                updateValues,
                                BluetoothOppNotification.WHERE_COMPLETED_OUTBOUND,
                                null);
            }
            case BluetoothShare.TRANSFER_COMPLETED_ACTION -> {
                Log.v(TAG, "Receiver Transfer Complete Intent for " + intent.getData());

                String toastMsg = null;
                BluetoothOppTransferInfo transInfo =
                        BluetoothOppUtility.queryRecord(context, intent.getData());
                if (transInfo == null) {
                    Log.e(TAG, "Error: Can not get data from db");
                    return;
                }

                if (BluetoothShare.isStatusSuccess(transInfo.mStatus)) {
                    if (transInfo.mDirection == BluetoothShare.DIRECTION_OUTBOUND) {
                        toastMsg =
                                context.getString(R.string.notification_sent, transInfo.mFileName);
                    } else if (transInfo.mDirection == BluetoothShare.DIRECTION_INBOUND) {
                        toastMsg =
                                context.getString(
                                        R.string.notification_received, transInfo.mFileName);
                    }

                } else if (BluetoothShare.isStatusError(transInfo.mStatus)) {
                    if (transInfo.mDirection == BluetoothShare.DIRECTION_OUTBOUND) {
                        toastMsg =
                                context.getString(
                                        R.string.notification_sent_fail, transInfo.mFileName);
                    } else if (transInfo.mDirection == BluetoothShare.DIRECTION_INBOUND) {
                        toastMsg = context.getString(R.string.download_fail_line1);
                    }
                }
                Log.v(TAG, "Toast msg == " + toastMsg);
                if (toastMsg != null) {
                    Toast.makeText(context, toastMsg, Toast.LENGTH_SHORT).show();
                }
            }
            default -> {} // Nothing to do
        }
    }

    private static void cancelNotification(Context context, int id) {
        NotificationManager notMgr = context.getSystemService(NotificationManager.class);
        if (notMgr == null) {
            return;
        }
        notMgr.cancel(id);
        Log.v(TAG, "notMgr.cancel called");
    }
}
