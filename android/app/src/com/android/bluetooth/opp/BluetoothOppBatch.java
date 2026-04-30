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

import android.bluetooth.BluetoothDevice;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.util.Log;

import com.android.bluetooth.BluetoothMethodProxy;
import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;

import java.util.ArrayList;

/**
 * This class stores information about a batch of OPP shares that should be transferred in one
 * session.
 */
/*There are a few cases: 1. create a batch for a single file to send
 * 2. create a batch for multiple files to send
 * 3. add additional file(s) to existing batch to send
 * 4. create a batch for receive single file
 * 5. add additional file to existing batch to receive (this only happens as the server
 * session notify more files to receive)
 * 6. Cancel sending a single file
 * 7. Cancel sending a file from multiple files (implies cancel the transfer, rest of
 * the unsent files are also canceled)
 * 8. Cancel receiving a single file
 * 9. Cancel receiving a file (implies cancel the transfer, no additional files will be received)
 */

public class BluetoothOppBatch {
    private static final String TAG = BluetoothOppBatch.class.getSimpleName();

    public int mId;
    public int mStatus;

    public final long mTimestamp;
    public final int mDirection;
    public final BluetoothDevice mDestination;

    private BluetoothOppBatchListener mListener;

    private final ArrayList<BluetoothOppShareInfo> mShares;
    private final Context mContext;

    /** An interface for notifying when BluetoothOppTransferBatch is changed */
    public interface BluetoothOppBatchListener {
        /**
         * Called to notify when a share is added into the batch
         *
         * @param id , BluetoothOppShareInfo.id
         */
        void onShareAdded(int id);

        /**
         * Called to notify when a share is deleted from the batch
         *
         * @param id , BluetoothOppShareInfo.id
         */
        void onShareDeleted(int id);

        /** Called to notify when the batch is canceled */
        void onBatchCanceled();
    }

    /** A batch is always created with at least one ShareInfo */
    BluetoothOppBatch(AdapterService adapterService, BluetoothOppShareInfo info) {
        mContext = adapterService;
        mShares = new ArrayList<>();
        mTimestamp = info.mTimestamp;
        mDirection = info.mDirection;
        mDestination = adapterService.getRemoteDevice(info.mDestination);
        mStatus = Constants.BATCH_STATUS_PENDING;
        mShares.add(info);

        Log.d(TAG, "New Batch created for info " + info.mId);
    }

    /** Add one share into the batch. */
    /* There are 2 cases: Service scans the databases and it's multiple send
     * Service receives database update and know additional file should be received
     */
    public void addShare(BluetoothOppShareInfo info) {
        mShares.add(info);
        if (mListener != null) {
            mListener.onShareAdded(info.mId);
        }
    }

    /** Cancel the whole batch. */
    /* 1) If the batch is running, stop the transfer
     * 2) Go through mShares list and mark all incomplete share as CANCELED status
     * 3) update ContentProvider for these canceled transfer
     */
    public void cancelBatch() {
        Log.d(TAG, "batch " + this.mId + " is canceled");

        if (mListener != null) {
            mListener.onBatchCanceled();
        }
        // TODO investigate if below code is redundant
        for (int i = mShares.size() - 1; i >= 0; i--) {
            BluetoothOppShareInfo info = mShares.get(i);

            if (info.mStatus < 200) {
                if (info.mDirection == BluetoothShare.DIRECTION_INBOUND && info.mUri != null) {
                    BluetoothMethodProxy.getInstance()
                            .contentResolverDelete(
                                    mContext.getContentResolver(), info.mUri, null, null);
                }
                Log.v(TAG, "Cancel batch for info " + info.mId);

                if (Flags.fixOppBatchCancelIssues()) {
                    Uri contentUri = Uri.parse(BluetoothShare.CONTENT_URI + "/" + info.mId);
                    ContentValues updateValues = new ContentValues();
                    updateValues.put(BluetoothShare.STATUS, BluetoothShare.STATUS_CANCELED);

                    /* Update un-processed outbound transfer to show some info */
                    if (info.mDirection == BluetoothShare.DIRECTION_OUTBOUND && info.mUri != null) {
                        BluetoothOppSendFileInfo fileInfo =
                                BluetoothOppUtility.getSendFileInfo(info.mUri);
                        BluetoothOppUtility.closeSendFileInfo(info.mUri);
                        if (fileInfo.mFileName != null) {
                            updateValues.put(BluetoothShare.FILENAME_HINT, fileInfo.mFileName);
                            updateValues.put(BluetoothShare.TOTAL_BYTES, fileInfo.mLength);
                            updateValues.put(BluetoothShare.MIMETYPE, fileInfo.mMimetype);
                        }
                    }
                    BluetoothMethodProxy.getInstance()
                            .contentResolverUpdate(
                                    mContext.getContentResolver(),
                                    contentUri,
                                    updateValues,
                                    null,
                                    null);
                    Constants.sendIntentIfCompleted(
                            mContext, contentUri, BluetoothShare.STATUS_CANCELED);
                } else {
                    Constants.updateShareStatus(mContext, info.mId, BluetoothShare.STATUS_CANCELED);
                }
            }
        }
        mShares.clear();
    }

    /** check if a specific share is in this batch */
    public boolean hasShare(BluetoothOppShareInfo info) {
        return mShares.contains(info);
    }

    /** if this batch is empty */
    public boolean isEmpty() {
        return (mShares.size() == 0);
    }

    public int getNumShares() {
        return mShares.size();
    }

    /**
     * Get the running status of the batch
     *
     * @return
     */

    /** register a listener for the batch change */
    public void registerListener(BluetoothOppBatchListener listener) {
        mListener = listener;
    }

    /**
     * Get the first pending ShareInfo of the batch
     *
     * @return BluetoothOppShareInfo, for the first pending share, or null if none exists
     */
    public BluetoothOppShareInfo getPendingShare() {
        for (int i = 0; i < mShares.size(); i++) {
            BluetoothOppShareInfo share = mShares.get(i);
            if (share.mStatus == BluetoothShare.STATUS_PENDING) {
                return share;
            }
        }
        return null;
    }
}
