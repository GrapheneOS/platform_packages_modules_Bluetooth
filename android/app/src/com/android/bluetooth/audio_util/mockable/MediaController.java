/*
 * Copyright (C) 2018 The Android Open Source Project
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

package com.android.bluetooth.audio_util;

import android.annotation.NonNull;
import android.annotation.Nullable;
import android.app.PendingIntent;
import android.content.Context;
import android.media.MediaDescription;
import android.media.MediaMetadata;
import android.media.Rating;
import android.media.session.MediaSession;
import android.media.session.PlaybackState;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.ResultReceiver;
import android.util.Log;
import android.view.KeyEvent;

import java.util.List;
import java.util.Objects;

/**
 * Provide a mockable interface in order to test classes that use MediaController. We need this
 * class due to the fact that the MediaController class is marked as final and there is no way to
 * currently mock final classes in Android. Once this is possible this class can be deleted.
 */
public class MediaController {
    private static final String TAG = MediaController.class.getSimpleName();

    @NonNull public final android.media.session.MediaController mDelegate;
    public final android.media.session.MediaController.TransportControls mTransportDelegate;
    public final TransportControls mTransportControls;

    MediaController(@NonNull android.media.session.MediaController delegate) {
        mDelegate = delegate;
        mTransportDelegate = delegate.getTransportControls();
        mTransportControls = new TransportControls();
    }

    MediaController(Context context, MediaSession.Token token) {
        this(new android.media.session.MediaController(context, token));
    }

    public android.media.session.MediaController getWrappedInstance() {
        return mDelegate;
    }

    @NonNull
    public TransportControls getTransportControls() {
        return mTransportControls;
    }

    /** Wrapper for MediaController.dispatchMediaButtonEvent(KeyEvent keyEvent) */
    public boolean dispatchMediaButtonEvent(@NonNull KeyEvent keyEvent) {
        try {
            return mDelegate.dispatchMediaButtonEvent(keyEvent);
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to dispatch media button event", e);
            return false;
        }
    }

    /** Wrapper for MediaController.getPlaybackState() */
    @Nullable
    public PlaybackState getPlaybackState() {
        try {
            return mDelegate.getPlaybackState();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get playback state", e);
            return null;
        }
    }

    /** Wrapper for MediaController.getMetadata() */
    @Nullable
    public MediaMetadata getMetadata() {
        try {
            return mDelegate.getMetadata();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get metadata", e);
            return null;
        }
    }

    /** Wrapper for MediaController.getQueue() */
    @Nullable
    public List<MediaSession.QueueItem> getQueue() {
        try {
            return mDelegate.getQueue();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get queue", e);
            return null;
        }
    }

    /** Wrapper for MediaController.getQueueTitle() */
    @Nullable
    public CharSequence getQueueTitle() {
        try {
            return mDelegate.getQueueTitle();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get queue title", e);
            return null;
        }
    }

    /** Wrapper for MediaController.getExtras() */
    @Nullable
    public Bundle getExtras() {
        try {
            return mDelegate.getExtras();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get extras", e);
            return null;
        }
    }

    /** Wrapper for MediaController.getRatingType() */
    public int getRatingType() {
        try {
            return mDelegate.getRatingType();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get rating type", e);
            return 0;
        }
    }

    /** Wrapper for MediaController.getFlags() */
    public long getFlags() {
        try {
            return mDelegate.getFlags();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get flags", e);
            return 0;
        }
    }

    /** Wrapper for MediaController.getPlaybackInfo() */
    @Nullable
    public android.media.session.MediaController.PlaybackInfo getPlaybackInfo() {
        try {
            return mDelegate.getPlaybackInfo();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get playback info", e);
            return null;
        }
    }

    /** Wrapper for MediaController.getSessionActivity() */
    @Nullable
    public PendingIntent getSessionActivity() {
        try {
            return mDelegate.getSessionActivity();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get session activity", e);
            return null;
        }
    }

    /** Wrapper for MediaController.getSessionToken() */
    @NonNull
    public MediaSession.Token getSessionToken() {
        return mDelegate.getSessionToken();
    }

    /** Wrapper for MediaController.setVolumeTo(int value, int flags) */
    public void setVolumeTo(int value, int flags) {
        try {
            mDelegate.setVolumeTo(value, flags);
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to set volume to " + value, e);
        }
    }

    /** Wrapper for MediaController.adjustVolume(int direction, int flags) */
    public void adjustVolume(int direction, int flags) {
        try {
            mDelegate.adjustVolume(direction, flags);
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to adjust volume", e);
        }
    }

    /** Wrapper for MediaController.registerCallback(Callback callback) */
    public void registerCallback(@NonNull Callback callback) {
        // TODO(apanicke): Add custom callback struct to be able to analyze and
        // delegate callbacks
        try {
            mDelegate.registerCallback(callback);
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to register callback", e);
        }
    }

    /** Wrapper for MediaController.registerCallback(Callback callback, Handler handler) */
    public void registerCallback(@NonNull Callback callback, @Nullable Handler handler) {
        try {
            mDelegate.registerCallback(callback, handler);
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to register callback", e);
        }
    }

    /** Wrapper for MediaController.unregisterCallback(Callback callback) */
    public void unregisterCallback(@NonNull Callback callback) {
        try {
            mDelegate.unregisterCallback(callback);
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to unregister callback", e);
        }
    }

    /** Wrapper for MediaController.sendCommand(String command, Bundle args, ResultReceiver cb) */
    public void sendCommand(
            @NonNull String command, @Nullable Bundle args, @Nullable ResultReceiver cb) {
        try {
            mDelegate.sendCommand(command, args, cb);
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to send command", e);
        }
    }

    /** Wrapper for MediaController.getPackageName() */
    public String getPackageName() {
        try {
            return mDelegate.getPackageName();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get package name", e);
            return "";
        }
    }

    /** Wrapper for MediaController.getTag() */
    public String getTag() {
        try {
            return mDelegate.getTag();
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to get tag", e);
            return "";
        }
    }

    /** Wrapper for MediaController.controlsSameSession(MediaController other) */
    public boolean controlsSameSession(MediaController other) {
        if (other == null) return false;
        try {
            return mDelegate.getSessionToken().equals(other.getWrappedInstance().getSessionToken());
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to check controlsSameSession", e);
            return false;
        }
    }

    /** Wrapper for MediaController.controlsSameSession(MediaController other) */
    public boolean controlsSameSession(android.media.session.MediaController other) {
        if (other == null) return false;
        try {
            return mDelegate.getSessionToken().equals(other.getSessionToken());
        } catch (RuntimeException e) {
            Log.w(TAG, "Failed to check controlsSameSession", e);
            return false;
        }
    }

    /** Wrapper for MediaController.equals(Object other) */
    @Override
    public boolean equals(Object o) {
        if (o instanceof android.media.session.MediaController) {
            return mDelegate.equals(o);
        } else if (o instanceof MediaController) {
            MediaController other = (MediaController) o;
            return mDelegate.equals(other.mDelegate);
        }
        return false;
    }

    /** Wrapper for MediaController.hashCode() */
    @Override
    public int hashCode() {
        return Objects.hash(mDelegate);
    }

    /** Wrapper for MediaController.toString() */
    @Override
    public String toString() {
        MediaMetadata data = getMetadata();
        MediaDescription desc = (data == null) ? null : data.getDescription();
        return "MediaController ("
                + getPackageName()
                + "@"
                + Integer.toHexString(mDelegate.hashCode())
                + ") "
                + desc;
    }

    /** Wrapper for MediaController.Callback */
    public abstract static class Callback extends android.media.session.MediaController.Callback {}

    /** Wrapper for MediaController.TransportControls */
    public class TransportControls {

        /** Wrapper for MediaController.TransportControls.prepare() */
        public void prepare() {
            try {
                mTransportDelegate.prepare();
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to prepare", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.prepareFromMediaId() */
        public void prepareFromMediaId(String mediaId, Bundle extras) {
            try {
                mTransportDelegate.prepareFromMediaId(mediaId, extras);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to prepareFromMediaId", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.prepareFromSearch() */
        public void prepareFromSearch(String query, Bundle extras) {
            try {
                mTransportDelegate.prepareFromSearch(query, extras);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to prepareFromSearch", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.prepareFromUri() */
        public void prepareFromUri(Uri uri, Bundle extras) {
            try {
                mTransportDelegate.prepareFromUri(uri, extras);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to prepareFromUri", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.play() */
        public void play() {
            try {
                mTransportDelegate.play();
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to play", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.playFromMediaId() */
        public void playFromMediaId(String mediaId, Bundle extras) {
            try {
                mTransportDelegate.playFromMediaId(mediaId, extras);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to playFromMediaId", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.playFromSearch() */
        public void playFromSearch(String query, Bundle extras) {
            try {
                mTransportDelegate.playFromSearch(query, extras);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to playFromSearch", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.playFromUri() */
        public void playFromUri(Uri uri, Bundle extras) {
            try {
                mTransportDelegate.playFromUri(uri, extras);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to playFromUri", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.skipToQueueItem() */
        public void skipToQueueItem(long id) {
            try {
                mTransportDelegate.skipToQueueItem(id);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to skipToQueueItem", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.pause() */
        public void pause() {
            try {
                mTransportDelegate.pause();
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to pause", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.stop() */
        public void stop() {
            try {
                mTransportDelegate.stop();
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to stop", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.seekTo() */
        public void seekTo(long pos) {
            try {
                mTransportDelegate.seekTo(pos);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to seekTo", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.fastForward() */
        public void fastForward() {
            try {
                mTransportDelegate.fastForward();
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to fastForward", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.skipToNext() */
        public void skipToNext() {
            try {
                mTransportDelegate.skipToNext();
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to skipToNext", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.rewind() */
        public void rewind() {
            try {
                mTransportDelegate.rewind();
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to rewind", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.skipToPrevious() */
        public void skipToPrevious() {
            try {
                mTransportDelegate.skipToPrevious();
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to skipToPrevious", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.setRating() */
        public void setRating(Rating rating) {
            try {
                mTransportDelegate.setRating(rating);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to setRating", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.setPlaybackSpeed(float speed) */
        public void setPlaybackSpeed(float speed) {
            try {
                mTransportDelegate.setPlaybackSpeed(speed);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to setPlaybackSpeed", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.sendCustomAction() */
        public void sendCustomAction(
                @NonNull PlaybackState.CustomAction customAction, @Nullable Bundle args) {
            try {
                mTransportDelegate.sendCustomAction(customAction, args);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to sendCustomAction", e);
            }
        }

        /** Wrapper for MediaController.TransportControls.sendCustomAction() */
        public void sendCustomAction(@NonNull String action, @Nullable Bundle args) {
            try {
                mTransportDelegate.sendCustomAction(action, args);
            } catch (RuntimeException e) {
                Log.w(TAG, "Failed to sendCustomAction", e);
            }
        }
    }
}
