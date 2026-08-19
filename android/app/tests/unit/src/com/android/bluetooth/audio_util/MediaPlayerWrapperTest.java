/*
 * Copyright (C) 2017 The Android Open Source Project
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

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import android.content.Context;
import android.content.res.Resources;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.media.MediaDescription;
import android.media.MediaMetadata;
import android.media.session.MediaSession;
import android.media.session.PlaybackState;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Message;
import android.os.TestLooperManager;

import androidx.test.filters.SmallTest;
import androidx.test.platform.app.InstrumentationRegistry;

import com.android.bluetooth.TestUtils;
import com.android.bluetooth.tests.R;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.MockitoRule;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Test cases for {@link MediaPlayerWrapper}. */
@SmallTest
@RunWith(BluetoothTestRunner.class)
public class MediaPlayerWrapperTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();

    @Mock private MediaController mMockController;
    @Mock private MediaPlayerWrapper.Callback mTestCbs;
    @Mock private Context mMockContext;

    @Captor private ArgumentCaptor<MediaController.Callback> mControllerCbs;
    @Captor private ArgumentCaptor<MediaData> mMediaUpdateData;

    private static final int MSG_TIMEOUT = 0;

    private final Resources mTestResources = TestUtils.getTestApplicationResources();

    private HandlerThread mThread;
    private MediaMetadata.Builder mTestMetadata;
    private ArrayList<MediaDescription.Builder> mTestQueue;
    private PlaybackState.Builder mTestState;
    private Bitmap mTestBitmap;

    List<MediaSession.QueueItem> getQueueFromDescriptions(
            List<MediaDescription.Builder> descriptions) {
        ArrayList<MediaSession.QueueItem> newList = new ArrayList<MediaSession.QueueItem>();

        for (MediaDescription.Builder bob : descriptions) {
            newList.add(
                    new MediaSession.QueueItem(
                            bob.build(), Long.valueOf(bob.build().getMediaId())));
        }

        return newList;
    }

    @Before
    public void setUp() {
        mTestBitmap = loadImage(R.raw.image_200_200);
        Util.UriImagesSupport.sValue = true;

        // Set up Looper thread for the timeout handler
        mThread = new HandlerThread("MediaPlayerWrapperTestThread");
        mThread.start();

        // Set up new metadata that can be used in each test
        mTestMetadata =
                new MediaMetadata.Builder()
                        .putString(MediaMetadata.METADATA_KEY_TITLE, "BT Test Song")
                        .putString(MediaMetadata.METADATA_KEY_ARTIST, "BT Test Artist")
                        .putString(MediaMetadata.METADATA_KEY_ALBUM, "BT Test Album")
                        .putLong(MediaMetadata.METADATA_KEY_DURATION, 5000L)
                        .putBitmap(MediaMetadata.METADATA_KEY_ART, mTestBitmap);

        mTestState =
                new PlaybackState.Builder()
                        .setActiveQueueItemId(100)
                        .setState(PlaybackState.STATE_PAUSED, 0, 1.0f);

        mTestQueue = new ArrayList<MediaDescription.Builder>();
        mTestQueue.add(
                new MediaDescription.Builder()
                        .setTitle("BT Test Song")
                        .setSubtitle("BT Test Artist")
                        .setDescription("BT Test Album")
                        .setIconBitmap(mTestBitmap)
                        .setMediaId("100"));
        mTestQueue.add(
                new MediaDescription.Builder()
                        .setTitle("BT Test Song 2")
                        .setSubtitle("BT Test Artist 2")
                        .setDescription("BT Test Album 2")
                        .setIconBitmap(mTestBitmap)
                        .setMediaId("101"));
        mTestQueue.add(
                new MediaDescription.Builder()
                        .setTitle("BT Test Song 3")
                        .setSubtitle("BT Test Artist 3")
                        .setDescription("BT Test Album 3")
                        .setIconBitmap(mTestBitmap)
                        .setMediaId("102"));

        doReturn("mMockController").when(mMockController).getPackageName();
        // NOTE: We use doReturn below because using the normal stubbing method
        // doesn't immediately update the stub with the new return value and this
        // can cause the old stub to be used.

        // Stub default metadata for the Media Controller
        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        doReturn(getQueueFromDescriptions(mTestQueue)).when(mMockController).getQueue();
    }

    @After
    public void tearDown() {
        if (mThread != null) {
            mThread.quitSafely();
        }
        Util.UriImagesSupport.sValue = false;
    }

    private Bitmap loadImage(int resId) {
        InputStream imageInputStream = mTestResources.openRawResource(resId);
        return BitmapFactory.decodeStream(imageInputStream);
    }

    /*
     * Test to make sure that the wrapper fails to be built if passed invalid
     * data.
     */
    @Test
    public void testNullControllerLooper() {
        assertThat(MediaPlayerWrapperFactory.wrap(mMockContext, null, mThread.getLooper()))
                .isNull();

        assertThat(MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, null)).isNull();
    }

    /*
     * Test to make sure that isReady() returns false if there is no playback state,
     * there is no metadata, or if the metadata has no title.
     */
    @Test
    public void testIsReady() {
        ArgumentCaptor<MediaController.Callback> controllerCbs =
                ArgumentCaptor.forClass(MediaController.Callback.class);
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);
        verify(mMockController).registerCallback(controllerCbs.capture(), any());
        MediaController.Callback callback = controllerCbs.getValue();

        assertThat(wrapper.isPlaybackStateReady()).isTrue();
        assertThat(wrapper.isMetadataReady()).isTrue();

        // Test isPlaybackStateReady() is false when the playback state is null
        doReturn(null).when(mMockController).getPlaybackState();
        callback.onPlaybackStateChanged(null);
        assertThat(wrapper.isPlaybackStateReady()).isFalse();

        // Restore the old playback state
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        callback.onPlaybackStateChanged(mTestState.build());
        assertThat(wrapper.isPlaybackStateReady()).isTrue();

        // Test isMetadataReady() is false when the metadata is null
        doReturn(null).when(mMockController).getMetadata();
        assertThat(wrapper.isMetadataReady()).isFalse();

        // Restore the old metadata
        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();
        assertThat(wrapper.isMetadataReady()).isTrue();
    }

    /*
     * Test to make sure that isMetadataSynced() or isMetadataSynced(MediaData) returns true
     * if the current playing song in queue matches current Metadata
     */
    @Test
    public void testIsSynced() {
        ArgumentCaptor<MediaController.Callback> controllerCbs =
                ArgumentCaptor.forClass(MediaController.Callback.class);
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);
        verify(mMockController).registerCallback(controllerCbs.capture(), any());
        MediaController.Callback callback = controllerCbs.getValue();

        assertThat(wrapper.isPlaybackStateReady()).isTrue();
        assertThat(wrapper.isMetadataReady()).isTrue();

        // Test isMetadataSynced() is true when using default test data
        assertThat(wrapper.isMetadataSynced()).isTrue();
        assertThat(wrapper.isMetadataSynced(wrapper.getCurrentMediaData())).isTrue();

        // Test isMetadataSynced() is true when queue is null
        doReturn(null).when(mMockController).getQueue();
        assertThat(wrapper.isMetadataSynced()).isTrue();
        assertThat(wrapper.isMetadataSynced(wrapper.getCurrentMediaData())).isTrue();
        doReturn(getQueueFromDescriptions(mTestQueue)).when(mMockController).getQueue();

        // Test isMetadataSynced() is true when the playback state is null
        doReturn(null).when(mMockController).getPlaybackState();
        callback.onPlaybackStateChanged(null);
        assertThat(wrapper.isMetadataSynced()).isTrue();
        assertThat(wrapper.isMetadataSynced(wrapper.getCurrentMediaData())).isTrue();
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        callback.onPlaybackStateChanged(mTestState.build());

        // Test isMetadataSynced() is false when the playback state points
        // to a song that's not in the queue
        PlaybackState invalidState =
                new PlaybackState.Builder()
                        .setActiveQueueItemId(200)
                        .setState(PlaybackState.STATE_PAUSED, 0, 1.0f)
                        .build();
        doReturn(invalidState).when(mMockController).getPlaybackState();
        callback.onPlaybackStateChanged(invalidState);
        assertThat(wrapper.isMetadataSynced()).isFalse();
        assertThat(wrapper.isMetadataSynced(wrapper.getCurrentMediaData())).isFalse();
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        callback.onPlaybackStateChanged(mTestState.build());

        // Test isMetadataSynced() is false when the current metadata is null
        doReturn(null).when(mMockController).getMetadata();
        assertThat(wrapper.isMetadataSynced()).isFalse();
        assertThat(wrapper.isMetadataSynced(wrapper.getCurrentMediaData())).isFalse();

        // Test isMetadataSynced() is false when the Queue item pointed to
        // by playback state doesn't match the current metadata
        doReturn(
                        new MediaMetadata.Builder()
                                .putString(MediaMetadata.METADATA_KEY_TITLE, "BT Test Song2")
                                .putString(MediaMetadata.METADATA_KEY_ARTIST, "BT Test Artist")
                                .putString(MediaMetadata.METADATA_KEY_ALBUM, "BT Test Album")
                                .putLong(MediaMetadata.METADATA_KEY_DURATION, 5000L)
                                .build())
                .when(mMockController)
                .getMetadata();
        assertThat(wrapper.isMetadataSynced()).isFalse();
        assertThat(wrapper.isMetadataSynced(wrapper.getCurrentMediaData())).isFalse();

        // Test isMetadataReady() is false when the metadata is null
        doReturn(null).when(mMockController).getMetadata();
        assertThat(wrapper.isMetadataReady()).isFalse();
        assertThat(wrapper.isMetadataSynced(wrapper.getCurrentMediaData())).isFalse();

        // Restore the old metadata
        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();
        assertThat(wrapper.isMetadataReady()).isTrue();
        assertThat(wrapper.isMetadataSynced(wrapper.getCurrentMediaData())).isTrue();
    }

    /*
     * Test to make sure that if a new controller is registered with different metadata than the
     * previous controller, the new metadata is pulled upon registration.
     */
    @Test
    public void testControllerUpdate() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        assertThat(wrapper.isPlaybackStateReady()).isTrue();
        assertThat(wrapper.isMetadataReady()).isTrue();
        wrapper.registerCallback(mTestCbs);

        // Create a new MediaController that has different metadata than the previous controller
        MediaController mUpdatedController = mock(MediaController.class);
        doReturn(mTestState.build()).when(mUpdatedController).getPlaybackState();
        mTestMetadata.putString(MediaMetadata.METADATA_KEY_TITLE, "New Title");
        doReturn(mTestMetadata.build()).when(mUpdatedController).getMetadata();
        doReturn(null).when(mMockController).getQueue();

        // Update the wrappers controller to the new controller
        wrapper.updateMediaController(mUpdatedController);

        // Send a metadata update with the same data that the controller had upon registering
        verify(mUpdatedController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();
        controllerCallbacks.onMetadataChanged(mTestMetadata.build());

        // Verify that a callback was never called since no data was updated
        verify(mTestCbs, never()).mediaUpdatedCallback(any());
    }

    /*
     * Test to make sure that a media player update gets sent whenever a Media metadata or playback
     * state change occurs instead of waiting for all data to be synced if the player doesn't
     * support queues.
     */
    @Test
    public void testNoQueueMediaUpdates() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Return null when getting the queue
        doReturn(null).when(mMockController).getQueue();

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        // Update Metadata returned by controller
        mTestMetadata.putString(MediaMetadata.METADATA_KEY_TITLE, "New Title");
        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();
        controllerCallbacks.onMetadataChanged(mTestMetadata.build());

        // Assert that the metadata was updated and playback state wasn't
        verify(mTestCbs).mediaUpdatedCallback(mMediaUpdateData.capture());
        MediaData data = mMediaUpdateData.getValue();
        assertThat(data.metadata).isEqualTo(Util.toMetadata(mMockContext, mTestMetadata.build()));
        assertThat(data.state.toString()).isEqualTo(mTestState.build().toString());
        assertThat(data.queue).isEmpty();

        // Update PlaybackState returned by controller
        mTestState.setActiveQueueItemId(103);
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        controllerCallbacks.onPlaybackStateChanged(mTestState.build());

        // Assert that the PlaybackState was changed but metadata stayed the same
        verify(mTestCbs, times(2)).mediaUpdatedCallback(mMediaUpdateData.capture());
        data = mMediaUpdateData.getValue();
        assertThat(data.state.toString()).isEqualTo(mTestState.build().toString());
        assertThat(data.metadata).isEqualTo(Util.toMetadata(mMockContext, mTestMetadata.build()));
        assertThat(data.queue).isEmpty();

        // Verify that there are no timeout messages pending and there were no timeouts
        assertThat(wrapper.getTimeoutHandler().hasMessages(MSG_TIMEOUT)).isFalse();
    }

    /*
     * This test updates the metadata and playback state returned by the
     * controller then sends an update. This is to make sure that all relevant
     * information is sent with every update. In the case without a queue,
     * metadata and playback state are updated.
     */
    @Test
    public void testDataOnUpdateNoQueue() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Return null when getting the queue
        doReturn(null).when(mMockController).getQueue();

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        // Update Metadata returned by controller
        mTestMetadata.putString(MediaMetadata.METADATA_KEY_TITLE, "New Title");
        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();

        // Update PlaybackState returned by controller
        mTestState.setActiveQueueItemId(103);
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();

        // Call the callback
        controllerCallbacks.onPlaybackStateChanged(mTestState.build());

        // Assert that both metadata and playback state are there.
        verify(mTestCbs).mediaUpdatedCallback(mMediaUpdateData.capture());
        MediaData data = mMediaUpdateData.getValue();
        assertThat(data.state.toString()).isEqualTo(mTestState.build().toString());
        assertThat(data.metadata).isEqualTo(Util.toMetadata(mMockContext, mTestMetadata.build()));
        assertThat(data.queue).isEmpty();

        // Verify that there are no timeout messages pending and there were no timeouts
        assertThat(wrapper.getTimeoutHandler().hasMessages(MSG_TIMEOUT)).isFalse();
    }

    @Test
    public void testNullMetadata() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Return null when getting the queue
        doReturn(null).when(mMockController).getQueue();

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        // Update Metadata returned by controller
        mTestMetadata.putString(MediaMetadata.METADATA_KEY_TITLE, "New Title");
        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();

        // Call the callback
        controllerCallbacks.onMetadataChanged(null);

        // Assert that the metadata returned by getMetadata() is used instead of null
        verify(mTestCbs).mediaUpdatedCallback(mMediaUpdateData.capture());
        MediaData data = mMediaUpdateData.getValue();
        assertThat(data.metadata).isEqualTo(Util.toMetadata(mMockContext, mTestMetadata.build()));
    }

    @Test
    public void testNullPlayback() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Return null when getting the queue
        doReturn(null).when(mMockController).getQueue();

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        // Update Metadata returned by controller
        mTestState.setState(PlaybackState.STATE_PLAYING, 1000, 1.0f);
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();

        // Call the callback
        controllerCallbacks.onPlaybackStateChanged(null);

        // Assert that the metadata returned by getPlaybackState() is used instead of null

        verify(mTestCbs).mediaUpdatedCallback(mMediaUpdateData.capture());
        MediaData data = mMediaUpdateData.getValue();
        assertThat(data.state.toString()).isEqualTo(mTestState.build().toString());
    }

    @Test
    public void testNullQueue() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Return null when getting the queue
        doReturn(null).when(mMockController).getQueue();

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        // Call the callback
        controllerCallbacks.onQueueChanged(null);

        // Assert that both metadata and playback state are there.
        verify(mTestCbs).mediaUpdatedCallback(mMediaUpdateData.capture());
        MediaData data = mMediaUpdateData.getValue();
        assertThat(data.queue).isEmpty();
    }

    /*
     * This test checks to see if the now playing queue data is cached.
     */
    @Test
    public void testQueueCached() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Remove the current metadata so it does not override the default duration.
        doReturn(null).when(mMockController).getMetadata();

        // Call getCurrentQueue() multiple times.
        for (int i = 0; i < 3; i++) {
            assertThat(wrapper.getCurrentQueue())
                    .isEqualTo(
                            Util.toMetadataList(
                                    mMockContext, getQueueFromDescriptions(mTestQueue)));
        }

        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();

        // Verify that getQueue() was only called twice. Once on creation and once during
        // registration
        verify(mMockController, times(2)).getQueue();
    }

    /*
     * This test checks if the currently playing song queue duration is completed
     * by the MediaController Metadata.
     */
    @Test
    public void testQueueMetadata() {
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        doReturn(null).when(mMockController).getMetadata();
        assertThat(Util.toMetadata(mMockContext, mTestMetadata.build()).duration)
                .isNotEqualTo(wrapper.getCurrentQueue().get(0).duration);
        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();
        assertThat(wrapper.getCurrentQueue().get(0).duration)
                .isEqualTo(Util.toMetadata(mMockContext, mTestMetadata.build()).duration);
        // The MediaController Metadata should still not be equal to the queue
        // as the track count is different and should not be overridden.
        assertThat(Util.toMetadata(mMockContext, mTestMetadata.build()))
                .isNotEqualTo(wrapper.getCurrentQueue().get(0));
    }

    /*
     * This test sends repeated Playback State updates that only have a short
     * position update change to see if they get debounced.
     */
    @Test
    public void testPlaybackStateUpdateSpam() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Return null when getting the queue
        doReturn(null).when(mMockController).getQueue();

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        // Update PlaybackState returned by controller (Should trigger update)
        mTestState.setState(PlaybackState.STATE_PLAYING, 1000, 1.0f);
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        controllerCallbacks.onPlaybackStateChanged(mTestState.build());

        // Assert that both metadata and only the first playback state is there.
        verify(mTestCbs).mediaUpdatedCallback(mMediaUpdateData.capture());
        MediaData data = mMediaUpdateData.getValue();
        assertThat(data.state.toString()).isEqualTo(mTestState.build().toString());
        assertThat(data.metadata).isEqualTo(Util.toMetadata(mMockContext, mTestMetadata.build()));
        assertThat(data.queue).isEmpty();

        // Update PlaybackState returned by controller (Shouldn't trigger update)
        mTestState.setState(PlaybackState.STATE_PLAYING, 1020, 1.0f);
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        controllerCallbacks.onPlaybackStateChanged(mTestState.build());

        // Update PlaybackState returned by controller (Shouldn't trigger update)
        mTestState.setState(PlaybackState.STATE_PLAYING, 1040, 1.0f);
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        controllerCallbacks.onPlaybackStateChanged(mTestState.build());

        // Update PlaybackState returned by controller (Should trigger update)
        mTestState.setState(PlaybackState.STATE_PLAYING, 3000, 1.0f);
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        controllerCallbacks.onPlaybackStateChanged(mTestState.build());

        // Verify that there are no timeout messages pending and there were no timeouts
        assertThat(wrapper.getTimeoutHandler().hasMessages(MSG_TIMEOUT)).isFalse();
    }

    /*
     * Check to make sure that cleanup tears down the object properly
     */
    @Test
    public void testWrapperCleanup() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Cleanup the wrapper
        wrapper.cleanup();

        // Ensure that everything was cleaned up
        verify(mMockController).unregisterCallback(any());
        assertThat(wrapper.getTimeoutHandler()).isNull();
    }

    /*
     * Test to check that a PlaybackState of none is being ignored as that usually means that the
     * MediaController isn't ready.
     */
    @Test
    public void testIgnorePlaystateNone() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        // Update PlaybackState returned by controller
        mTestState.setState(PlaybackState.STATE_NONE, 0, 1.0f);
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        controllerCallbacks.onPlaybackStateChanged(mTestState.build());

        // Verify that there was no update
        verify(mTestCbs, never()).mediaUpdatedCallback(any());

        // Verify that there are no timeout messages pending and there were no timeouts
        assertThat(wrapper.getTimeoutHandler().hasMessages(MSG_TIMEOUT)).isFalse();
    }

    /*
     * Test to make sure that on a controller that supports browsing, the
     * Media Metadata, Queue, and Playback state all have to be in sync in
     * order for a media update to be sent via registered callback.
     */
    @Test
    public void testMetadataSync() {
        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        // Update Metadata returned by controller
        mTestMetadata.putString(MediaMetadata.METADATA_KEY_TITLE, "New Title");
        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();
        controllerCallbacks.onMetadataChanged(mTestMetadata.build());

        // Update PlaybackState returned by controller
        mTestState.setActiveQueueItemId(103);
        doReturn(mTestState.build()).when(mMockController).getPlaybackState();
        controllerCallbacks.onPlaybackStateChanged(mTestState.build());

        // Update Queue returned by controller
        mTestQueue.add(
                new MediaDescription.Builder()
                        .setTitle("New Title")
                        .setSubtitle("BT Test Artist")
                        .setDescription("BT Test Album")
                        .setIconBitmap(mTestBitmap)
                        .setMediaId("103"));
        doReturn(getQueueFromDescriptions(mTestQueue)).when(mMockController).getQueue();
        controllerCallbacks.onQueueChanged(getQueueFromDescriptions(mTestQueue));

        // Assert that the callback was called with the updated data
        verify(mTestCbs).mediaUpdatedCallback(mMediaUpdateData.capture());
        MediaData data = mMediaUpdateData.getValue();
        assertThat(data.metadata).isEqualTo(Util.toMetadata(mMockContext, mTestMetadata.build()));
        assertThat(data.state.toString()).isEqualTo(mTestState.build().toString());
        assertThat(data.queue)
                .isEqualTo(Util.toMetadataList(mMockContext, getQueueFromDescriptions(mTestQueue)));

        // Verify that there are no timeout messages pending and there were no timeouts
        assertThat(wrapper.getTimeoutHandler().hasMessages(MSG_TIMEOUT)).isFalse();
    }

    /*
     * Test to make sure that an error occurs when the MediaController fails to
     * update all its media data in a reasonable amount of time.
     */
    @Test
    public void testMetadataSyncFail() {
        // Create the wrapper object and register the looper with the timeout handler
        TestLooperManager looperManager =
                InstrumentationRegistry.getInstrumentation()
                        .acquireLooperManager(mThread.getLooper());
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        // Update Metadata returned by controller
        mTestMetadata.putString(MediaMetadata.METADATA_KEY_TITLE, "Mismatch Title");
        doReturn(mTestMetadata.build()).when(mMockController).getMetadata();
        controllerCallbacks.onMetadataChanged(mTestMetadata.build());

        // Force the timeout to execute immediately
        looperManager.execute(looperManager.next());

        // Assert that the callback was called with the mismatch data
        verify(mTestCbs).mediaUpdatedCallback(mMediaUpdateData.capture());
        MediaData data = mMediaUpdateData.getValue();
        assertThat(data.metadata).isEqualTo(Util.toMetadata(mMockContext, mTestMetadata.build()));
        assertThat(data.state.toString()).isEqualTo(mTestState.build().toString());
        assertThat(data.queue)
                .isEqualTo(Util.toMetadataList(mMockContext, getQueueFromDescriptions(mTestQueue)));
    }

    /*
     * testMetadataSyncFuzz() tests for the same conditions as testMetadataSync()
     * but randomizes the order in which the MediaController update callbacks are
     * called. The test is repeated 100 times for completeness.
     */
    @Test
    public void testMetadataSyncFuzz() {
        // The number of times the random order test is run
        final int numTestLoops = 100;

        // Create the wrapper object and register the looper with the timeout handler
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);

        // Grab the callbacks the wrapper registered with the controller
        verify(mMockController).registerCallback(mControllerCbs.capture(), any());
        MediaController.Callback controllerCallbacks = mControllerCbs.getValue();

        MediaMetadata.Builder m = new MediaMetadata.Builder();
        PlaybackState.Builder s = new PlaybackState.Builder();
        s.setState(PlaybackState.STATE_PAUSED, 0, 1.0f);
        MediaDescription.Builder d = new MediaDescription.Builder();
        for (int i = 1; i <= numTestLoops; i++) {
            // Setup Media Info for current iteration
            m.putString(MediaMetadata.METADATA_KEY_TITLE, "BT Fuzz Song " + i);
            m.putString(MediaMetadata.METADATA_KEY_ARTIST, "BT Fuzz Artist " + i);
            m.putString(MediaMetadata.METADATA_KEY_ALBUM, "BT Fuzz Album " + i);
            m.putLong(MediaMetadata.METADATA_KEY_DURATION, 5000L);
            s.setActiveQueueItemId(i);
            d.setTitle("BT Fuzz Song " + i);
            d.setSubtitle("BT Fuzz Artist " + i);
            d.setDescription("BT Fuzz Album " + i);
            d.setMediaId(Integer.toString(i));

            // Create a new Queue each time to prevent double counting caused by
            // Playback State matching the updated Queue
            ArrayList<MediaSession.QueueItem> q = new ArrayList<MediaSession.QueueItem>();
            q.add(new MediaSession.QueueItem(d.build(), i));

            // Call the MediaController callbacks in a random order
            ArrayList<Integer> callbackOrder = new ArrayList<>(Arrays.asList(0, 1, 2));
            Collections.shuffle(callbackOrder);
            for (int j = 0; j < 3; j++) {
                switch (callbackOrder.get(j)) {
                    // Update Metadata
                    case 0 -> {
                        doReturn(m.build()).when(mMockController).getMetadata();
                        controllerCallbacks.onMetadataChanged(m.build());
                    }
                    // Update PlaybackState
                    case 1 -> {
                        doReturn(s.build()).when(mMockController).getPlaybackState();
                        controllerCallbacks.onPlaybackStateChanged(s.build());
                    }
                    // Update Queue
                    case 2 -> {
                        doReturn(q).when(mMockController).getQueue();
                        controllerCallbacks.onQueueChanged(q);
                    }
                    default -> {} // Nothing to do
                }
            }

            // Check that the callback was called a certain number of times and
            // that all the Media info matches what was given
            verify(mTestCbs, times(i)).mediaUpdatedCallback(mMediaUpdateData.capture());
            MediaData data = mMediaUpdateData.getValue();
            assertThat(data.metadata).isEqualTo(Util.toMetadata(mMockContext, m.build()));
            assertThat(data.state.toString()).isEqualTo(s.build().toString());
            assertThat(data.queue).isEqualTo(Util.toMetadataList(mMockContext, q));
        }

        // Verify that there are no timeout messages pending and there were no timeouts
        assertThat(wrapper.getTimeoutHandler().hasMessages(MSG_TIMEOUT)).isFalse();
    }

    @Test
    public void pauseCurrent() {
        MediaController.TransportControls transportControls =
                mock(MediaController.TransportControls.class);
        doReturn(transportControls).when(mMockController).getTransportControls();
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        wrapper.pauseCurrent();

        verify(transportControls).pause();
    }

    @Test
    public void playCurrent() {
        MediaController.TransportControls transportControls =
                mock(MediaController.TransportControls.class);
        doReturn(transportControls).when(mMockController).getTransportControls();
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        wrapper.playCurrent();

        verify(transportControls).play();
    }

    @Test
    public void playItemFromQueue() {
        MediaController.TransportControls transportControls =
                mock(MediaController.TransportControls.class);
        doReturn(transportControls).when(mMockController).getTransportControls();
        doReturn(new ArrayList<>()).when(mMockController).getQueue();
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        long queueItemId = 4;
        wrapper.playItemFromQueue(queueItemId);

        verify(transportControls).skipToQueueItem(queueItemId);
    }

    @Test
    public void rewind() {
        MediaController.TransportControls transportControls =
                mock(MediaController.TransportControls.class);
        doReturn(transportControls).when(mMockController).getTransportControls();
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        wrapper.rewind();

        verify(transportControls).rewind();
    }

    @Test
    public void seekTo() {
        MediaController.TransportControls transportControls =
                mock(MediaController.TransportControls.class);
        doReturn(transportControls).when(mMockController).getTransportControls();
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        long position = 50;
        wrapper.seekTo(position);

        verify(transportControls).seekTo(position);
    }

    @Test
    public void setPlaybackSpeed() {
        MediaController.TransportControls transportControls =
                mock(MediaController.TransportControls.class);
        doReturn(transportControls).when(mMockController).getTransportControls();
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        float speed = 2.0f;
        wrapper.setPlaybackSpeed(speed);

        verify(transportControls).setPlaybackSpeed(speed);
    }

    @Test
    public void skipToNext() {
        MediaController.TransportControls transportControls =
                mock(MediaController.TransportControls.class);
        doReturn(transportControls).when(mMockController).getTransportControls();
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        wrapper.skipToNext();

        verify(transportControls).skipToNext();
    }

    @Test
    public void skipToPrevious() {
        MediaController.TransportControls transportControls =
                mock(MediaController.TransportControls.class);
        doReturn(transportControls).when(mMockController).getTransportControls();
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        wrapper.skipToPrevious();

        verify(transportControls).skipToPrevious();
    }

    @Test
    public void stopCurrent() {
        MediaController.TransportControls transportControls =
                mock(MediaController.TransportControls.class);
        doReturn(transportControls).when(mMockController).getTransportControls();
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        wrapper.stopCurrent();

        verify(transportControls).stop();
    }

    @Test
    public void toggleRepeat_andToggleShuffle_doesNotCrash() {
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        wrapper.toggleRepeat(true);
        wrapper.toggleRepeat(false);
        wrapper.toggleShuffle(true);
        wrapper.toggleShuffle(false);
    }

    @Test
    public void toString_doesNotCrash() {
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        assertThat(wrapper.toString()).isNotEmpty();
    }

    @Test
    public void cleanup_methodsReturnNullOrDoNotCrash() {
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());

        wrapper.cleanup();

        assertThat(wrapper.getMetadata()).isNull();
        assertThat(wrapper.getQueue()).isNull();
        assertThat(wrapper.getSessionToken()).isNull();

        wrapper.playCurrent();
        wrapper.pauseCurrent();
        wrapper.stopCurrent();
        wrapper.seekTo(0);
        wrapper.fastForward();
        wrapper.rewind();
        wrapper.skipToPrevious();
        wrapper.skipToNext();
        wrapper.setPlaybackSpeed(1.0f);
        wrapper.playItemFromQueue(1);

        assertThat(wrapper.toString()).isNotEmpty();
    }

    @Test
    public void cleanup_callbacksIgnoredAfterCleanup() {
        ArgumentCaptor<MediaController.Callback> controllerCbs =
                ArgumentCaptor.forClass(MediaController.Callback.class);
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);
        verify(mMockController).registerCallback(controllerCbs.capture(), any());
        MediaController.Callback callback = controllerCbs.getValue();

        wrapper.cleanup();

        callback.onPlaybackStateChanged(mTestState.build());
        callback.onMetadataChanged(mTestMetadata.build());
        callback.onQueueChanged(getQueueFromDescriptions(mTestQueue));
        callback.onSessionDestroyed();

        verify(mTestCbs, never()).mediaUpdatedCallback(any());
        verify(mTestCbs, never()).sessionUpdatedCallback(any());
    }

    @Test
    public void cleanup_timeoutHandlerMessageIgnoredAfterCleanup() {
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);
        Handler timeoutHandler = wrapper.getTimeoutHandler();
        assertThat(timeoutHandler).isNotNull();

        wrapper.cleanup();

        // Simulate MSG_TIMEOUT dispatched after cleanup
        Message msg = timeoutHandler.obtainMessage(0 /* MSG_TIMEOUT */);
        timeoutHandler.handleMessage(msg);

        verify(mTestCbs, never()).mediaUpdatedCallback(any());
    }

    @Test
    public void onSessionDestroyed_clearsControllerAndPreventsUnregisterCallback() {
        ArgumentCaptor<MediaController.Callback> controllerCbs =
                ArgumentCaptor.forClass(MediaController.Callback.class);
        MediaPlayerWrapper wrapper =
                MediaPlayerWrapperFactory.wrap(mMockContext, mMockController, mThread.getLooper());
        wrapper.registerCallback(mTestCbs);
        verify(mMockController).registerCallback(controllerCbs.capture(), any());
        MediaController.Callback callback = controllerCbs.getValue();

        callback.onSessionDestroyed();

        verify(mTestCbs).sessionUpdatedCallback(wrapper.getPackageName());

        // In production, MediaPlayerList calls wrapper.cleanup() inside sessionUpdatedCallback
        wrapper.cleanup();

        assertThat(wrapper.getMetadata()).isNull();
        assertThat(wrapper.getQueue()).isNull();
        assertThat(wrapper.getSessionToken()).isNull();
        verify(mMockController, never()).unregisterCallback(callback);
    }
}
