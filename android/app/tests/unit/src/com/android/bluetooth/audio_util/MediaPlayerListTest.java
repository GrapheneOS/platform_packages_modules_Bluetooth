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

package com.android.bluetooth.audio_util;

import static android.Manifest.permission.MEDIA_CONTENT_CONTROL;
import static android.Manifest.permission.MODIFY_PHONE_STATE;

import static com.android.bluetooth.TestUtils.mockGetSystemService;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.media.AudioManager;
import android.media.session.MediaSession;
import android.media.session.MediaSessionManager;
import android.media.session.PlaybackState;
import android.os.Looper;

import androidx.test.filters.SmallTest;
import androidx.test.platform.app.InstrumentationRegistry;

import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.StaticMockitoRule;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;

import java.util.ArrayList;

/** Test cases for {@link MediaPlayerList}. */
@SmallTest
@RunWith(BluetoothTestRunner.class)
public class MediaPlayerListTest {
    @Rule
    public final StaticMockitoRule mStaticMockitoRule =
            new StaticMockitoRule(MediaPlayerWrapper.class);

    @Mock private Context mMockContext;
    @Mock private MediaPlayerList.MediaUpdateCallback mMediaUpdateCallback;
    @Mock private MediaController mMockController;
    @Mock private MediaPlayerWrapper mMockPlayerWrapper;
    @Mock private MediaPlayerList.MediaPlayerSettingsEventListener mMockPlayerSettingsListener;

    @Mock private AudioManager mMockAudioManager;
    @Captor private ArgumentCaptor<MediaPlayerWrapper.Callback> mPlayerWrapperCb;
    @Captor private ArgumentCaptor<MediaData> mMediaUpdateData;
    @Captor private ArgumentCaptor<AudioManager.AudioPlaybackCallback> mAudioPlaybackCb;

    private MediaPlayerList mMediaPlayerList;
    private MediaPlayerWrapper.Callback mActivePlayerCallback;
    private MediaSessionManager mMediaSessionManager;

    @Before
    public void setUp() throws Exception {
        InstrumentationRegistry.getInstrumentation()
                .getUiAutomation()
                .adoptShellPermissionIdentity(MEDIA_CONTENT_CONTROL, MODIFY_PHONE_STATE);

        if (Looper.myLooper() == null) {
            Looper.prepare();
        }

        // MediaSessionManager is final and Bluetooth can't use extended Mockito to mock it. Thus,
        // using this as is risks leaking device state into the tests. To avoid this, the injected
        // controller and player below in the factory pattern will essentially replace each found
        // player with the *same* mock, giving us only one player in the end-- "testPlayer"
        Context targetContext = InstrumentationRegistry.getInstrumentation().getContext();

        mMediaSessionManager = targetContext.getSystemService(MediaSessionManager.class);
        PackageManager mockPackageManager = mock(PackageManager.class);
        mockGetSystemService(mMockContext, MediaSessionManager.class, mMediaSessionManager);
        mockGetSystemService(mMockContext, AudioManager.class, mMockAudioManager);

        doReturn(null).when(mMockContext).registerReceiver(any(), any());
        doReturn(mMockContext).when(mMockContext).getApplicationContext();
        doReturn(mockPackageManager).when(mMockContext).getPackageManager();
        doReturn(null).when(mockPackageManager).queryIntentServices(any(), anyInt());
        // Required for MediaPlayerList constructor
        doReturn(targetContext.getMainExecutor()).when(mMockContext).getMainExecutor();

        MediaControllerFactory.inject(mMockController);
        MediaPlayerWrapperFactory.inject(mMockPlayerWrapper);

        doReturn("testPlayer").when(mMockController).getPackageName();
        doReturn("testPlayer").when(mMockPlayerWrapper).getPackageName();
        ExtendedMockito.doReturn(false).when(() -> MediaPlayerWrapper.isMetadataSynced(any()));

        // into the tests
        mMediaPlayerList = new MediaPlayerList(mMockContext, Looper.myLooper());
        mMediaPlayerList.init(mMediaUpdateCallback);
        mMediaPlayerList.setActivePlayer(mMediaPlayerList.addMediaPlayer(mMockController));

        verify(mMockPlayerWrapper).registerCallback(mPlayerWrapperCb.capture());
        mActivePlayerCallback = mPlayerWrapperCb.getValue();

        verify(mMockAudioManager).registerAudioPlaybackCallback(mAudioPlaybackCb.capture(), any());
    }

    @After
    public void tearDown() throws Exception {
        MediaControllerFactory.inject(null);
        MediaPlayerWrapperFactory.inject(null);
        mMediaPlayerList.cleanup();
        InstrumentationRegistry.getInstrumentation()
                .getUiAutomation()
                .dropShellPermissionIdentity();
    }

    private static MediaData prepareMediaData(int playbackState) {
        PlaybackState.Builder builder = new PlaybackState.Builder();
        builder.setState(playbackState, 0, 1);
        ArrayList<Metadata> list = new ArrayList<Metadata>();
        list.add(Util.empty_data());
        MediaData newData = new MediaData(Util.empty_data(), builder.build(), list);

        return newData;
    }

    @Test
    public void testUpdateMediaDataForAudioPlaybackWhenActivePlayNotPlaying() {
        // Verify update media data with playing state
        doAnswer(invocation -> prepareMediaData(PlaybackState.STATE_PAUSED))
                .when(mMockPlayerWrapper)
                .getCurrentMediaData();
        mMediaPlayerList.injectAudioPlaybackActive(true);
        verify(mMediaUpdateCallback).run(mMediaUpdateData.capture());
        MediaData data = mMediaUpdateData.getValue();
        assertThat(data.state.getState()).isEqualTo(PlaybackState.STATE_PLAYING);

        // verify update media data with current media player media data
        MediaData currentMediaData = prepareMediaData(PlaybackState.STATE_PAUSED);
        doReturn(currentMediaData).when(mMockPlayerWrapper).getCurrentMediaData();
        mMediaPlayerList.injectAudioPlaybackActive(false);
        verify(mMediaUpdateCallback, times(2)).run(mMediaUpdateData.capture());
        data = mMediaUpdateData.getValue();
        assertThat(data.metadata).isEqualTo(currentMediaData.metadata);
        assertThat(data.state.toString()).isEqualTo(currentMediaData.state.toString());
        assertThat(data.queue).isEqualTo(currentMediaData.queue);
    }

    @Test
    public void testUpdateMediaDataForActivePlayerWhenAudioPlaybackIsNotActive() {
        MediaData currMediaData = prepareMediaData(PlaybackState.STATE_PLAYING);
        mActivePlayerCallback.mediaUpdatedCallback(currMediaData);
        verify(mMediaUpdateCallback).run(currMediaData);

        currMediaData = prepareMediaData(PlaybackState.STATE_PAUSED);
        mActivePlayerCallback.mediaUpdatedCallback(currMediaData);
        verify(mMediaUpdateCallback).run(currMediaData);
    }

    @Test
    public void testNotUpdateMediaDataForAudioPlaybackWhenActivePlayerIsPlaying() {
        // Verify not update media data for Audio Playback when active player is playing
        doReturn(prepareMediaData(PlaybackState.STATE_PLAYING))
                .when(mMockPlayerWrapper)
                .getCurrentMediaData();
        mMediaPlayerList.injectAudioPlaybackActive(true);
        mMediaPlayerList.injectAudioPlaybackActive(false);
        verify(mMediaUpdateCallback, never()).run(any());
    }

    @Test
    public void testNotUpdateMediaDataForActivePlayerWhenAudioPlaybackIsActive() {
        doReturn(prepareMediaData(PlaybackState.STATE_PLAYING))
                .when(mMockPlayerWrapper)
                .getCurrentMediaData();
        mMediaPlayerList.injectAudioPlaybackActive(true);
        verify(mMediaUpdateCallback, never()).run(any());

        // Verify not update active player media data when audio playback is active
        mActivePlayerCallback.mediaUpdatedCallback(prepareMediaData(PlaybackState.STATE_PAUSED));
        verify(mMediaUpdateCallback, never()).run(any());
    }

    @Test
    public void testSkipGlobalPrioritySession() {
        // Store current active media player.
        MediaPlayerWrapper activeMediaPlayer = mMediaPlayerList.getActivePlayer();

        // Create MediaSession with GLOBAL_PRIORITY flag.
        MediaSession session =
                new MediaSession(
                        InstrumentationRegistry.getInstrumentation().getContext(),
                        MediaPlayerListTest.class.getSimpleName());
        session.setFlags(
                MediaSession.FLAG_EXCLUSIVE_GLOBAL_PRIORITY
                        | MediaSession.FLAG_HANDLES_MEDIA_BUTTONS);

        // Use MediaPlayerList onMediaKeyEventSessionChanged callback to send the new session.
        mMediaPlayerList.mMediaKeyEventSessionChangedListener.onMediaKeyEventSessionChanged(
                session.getController().getPackageName(), session.getSessionToken());

        // Retrieve the current available controllers
        ArrayList<android.media.session.MediaController> currentControllers =
                new ArrayList<android.media.session.MediaController>(
                        mMediaSessionManager.getActiveSessions(null));
        // Add the new session
        currentControllers.add(session.getController());
        // Use MediaPlayerList onActiveSessionsChanged callback to send the new session.
        mMediaPlayerList.mActiveSessionsChangedListener.onActiveSessionsChanged(currentControllers);

        // Retrieve the new active MediaSession.
        MediaPlayerWrapper newActiveMediaPlayer = mMediaPlayerList.getActivePlayer();

        // Should be the same as before.
        assertThat(activeMediaPlayer).isEqualTo(newActiveMediaPlayer);

        session.release();
    }

    @Test
    public void addMediaPlayer_whenUpdatingActivePlayer_notifiesPlayerSettingsListener() {
        // Arrange: An active player is set in setUp. Set a listener to be notified of changes.
        mMediaPlayerList.setPlayerSettingsCallback(mMockPlayerSettingsListener);

        // Act: Re-adding the same player controller should trigger an update on an existing player.
        mMediaPlayerList.addMediaPlayer(mMockController);

        // Assert: The listener should be notified because the *active* player's controller was
        // updated.
        verify(mMockPlayerSettingsListener).onActivePlayerChanged(mMockPlayerWrapper);
    }

    @Test
    public void addMediaPlayer_whenUpdatingInactivePlayer_doesNotNotifyListener() {
        // Arrange: An active player ("testPlayer") is set in setUp.
        mMediaPlayerList.setPlayerSettingsCallback(mMockPlayerSettingsListener);

        // Create and add a second, inactive player.
        MediaController mockInactiveController = mock(MediaController.class);
        doReturn("inactivePlayer").when(mockInactiveController).getPackageName();
        // Note: The factory will return the same mMockPlayerWrapper instance due to injection.
        // This is okay for this test, as MediaPlayerList tracks players by ID.
        mMediaPlayerList.addMediaPlayer(mockInactiveController);

        // Act: Re-adding the inactive player's controller to trigger an update.
        mMediaPlayerList.addMediaPlayer(mockInactiveController);

        // Assert: The listener should NOT be notified, as the updated player is not the active one.
        verify(mMockPlayerSettingsListener, never()).onActivePlayerChanged(any());
    }

    private static android.media.AudioPlaybackConfiguration mockAudioPlaybackConfig(
            int usage, int contentType, int deviceType, boolean isActive) {
        android.media.AudioPlaybackConfiguration config =
                mock(android.media.AudioPlaybackConfiguration.class);
        android.media.AudioAttributes attributes = mock(android.media.AudioAttributes.class);
        doReturn(usage).when(attributes).getUsage();
        doReturn(contentType).when(attributes).getContentType();
        doReturn(attributes).when(config).getAudioAttributes();
        doReturn(isActive).when(config).isActive();

        if (deviceType != -1) {
            android.media.AudioDeviceInfo deviceInfo = mock(android.media.AudioDeviceInfo.class);
            doReturn(deviceType).when(deviceInfo).getType();
            doReturn(deviceInfo).when(config).getAudioDeviceInfo();
        } else {
            doReturn(null).when(config).getAudioDeviceInfo();
        }

        return config;
    }

    @Test
    public void testOnPlaybackConfigChanged_supportedConfigs() {
        doAnswer(invocation -> prepareMediaData(PlaybackState.STATE_PAUSED))
                .when(mMockPlayerWrapper)
                .getCurrentMediaData();
        AudioManager.AudioPlaybackCallback callback = mAudioPlaybackCb.getValue();

        // Test Media config
        android.media.AudioPlaybackConfiguration mediaConfig =
                mockAudioPlaybackConfig(
                        android.media.AudioAttributes.USAGE_MEDIA,
                        android.media.AudioAttributes.CONTENT_TYPE_MUSIC,
                        -1,
                        true);
        callback.onPlaybackConfigChanged(java.util.Collections.singletonList(mediaConfig));
        verify(mMediaUpdateCallback, times(1)).run(any());

        // Reset state to false
        callback.onPlaybackConfigChanged(java.util.Collections.emptyList());
        verify(mMediaUpdateCallback, times(2)).run(any());

        // Test Ringtone with A2DP
        android.media.AudioPlaybackConfiguration ringtoneConfig =
                mockAudioPlaybackConfig(
                        android.media.AudioAttributes.USAGE_NOTIFICATION_RINGTONE,
                        android.media.AudioAttributes.CONTENT_TYPE_UNKNOWN,
                        android.media.AudioDeviceInfo.TYPE_BLUETOOTH_A2DP,
                        true);
        callback.onPlaybackConfigChanged(java.util.Collections.singletonList(ringtoneConfig));
        verify(mMediaUpdateCallback, times(3)).run(any());
    }

    @Test
    public void testOnPlaybackConfigChanged_unsupportedConfigs() {
        doAnswer(invocation -> prepareMediaData(PlaybackState.STATE_PAUSED))
                .when(mMockPlayerWrapper)
                .getCurrentMediaData();
        AudioManager.AudioPlaybackCallback callback = mAudioPlaybackCb.getValue();

        // Inactive media config should not trigger update to active
        android.media.AudioPlaybackConfiguration inactiveConfig =
                mockAudioPlaybackConfig(
                        android.media.AudioAttributes.USAGE_MEDIA,
                        android.media.AudioAttributes.CONTENT_TYPE_MUSIC,
                        -1,
                        false);
        callback.onPlaybackConfigChanged(java.util.Collections.singletonList(inactiveConfig));
        verify(mMediaUpdateCallback, never()).run(any());

        // Unsupported device type for ringtone
        android.media.AudioPlaybackConfiguration ringtoneUnsupported =
                mockAudioPlaybackConfig(
                        android.media.AudioAttributes.USAGE_NOTIFICATION_RINGTONE,
                        android.media.AudioAttributes.CONTENT_TYPE_UNKNOWN,
                        android.media.AudioDeviceInfo.TYPE_BUILTIN_SPEAKER,
                        true);
        callback.onPlaybackConfigChanged(java.util.Collections.singletonList(ringtoneUnsupported));
        verify(mMediaUpdateCallback, never()).run(any());
    }

    @Test
    public void testUpdateMediaDataForAudioPlayback_preservesSpeedAndActions() {
        long testActions =
                PlaybackState.ACTION_PLAY
                        | PlaybackState.ACTION_PAUSE
                        | PlaybackState.ACTION_SKIP_TO_NEXT;
        float testSpeed = 1.5f;
        long testPosition = 2000L;

        PlaybackState.Builder stateBuilder =
                new PlaybackState.Builder()
                        .setState(PlaybackState.STATE_PAUSED, testPosition, testSpeed)
                        .setActions(testActions);

        ArrayList<Metadata> list = new ArrayList<>();
        list.add(Util.empty_data());
        MediaData mockData = new MediaData(Util.empty_data(), stateBuilder.build(), list);

        doReturn(mockData).when(mMockPlayerWrapper).getCurrentMediaData();

        mMediaPlayerList.injectAudioPlaybackActive(true);

        verify(mMediaUpdateCallback).run(mMediaUpdateData.capture());
        MediaData capturedData = mMediaUpdateData.getValue();

        assertThat(capturedData.state.getState()).isEqualTo(PlaybackState.STATE_PLAYING);

        assertThat(capturedData.state.getPosition()).isEqualTo(testPosition);
        assertThat(capturedData.state.getPlaybackSpeed()).isEqualTo(testSpeed);
        assertThat(capturedData.state.getActions()).isEqualTo(testActions);
    }

    @Test
    public void testLocaleChangedBroadcastReceiver() {
        ArgumentCaptor<BroadcastReceiver> receiverCaptor =
                ArgumentCaptor.forClass(BroadcastReceiver.class);
        ArgumentCaptor<IntentFilter> filterCaptor = ArgumentCaptor.forClass(IntentFilter.class);
        verify(mMockContext, times(2))
                .registerReceiver(receiverCaptor.capture(), filterCaptor.capture());

        BroadcastReceiver localeReceiver = null;
        for (int i = 0; i < filterCaptor.getAllValues().size(); i++) {
            if (filterCaptor.getAllValues().get(i).hasAction(Intent.ACTION_LOCALE_CHANGED)) {
                localeReceiver = receiverCaptor.getAllValues().get(i);
                break;
            }
        }
        assertThat(localeReceiver).isNotNull();

        Intent intent = new Intent(Intent.ACTION_LOCALE_CHANGED);
        localeReceiver.onReceive(mMockContext, intent);

        verify(mMediaUpdateCallback).onLocaleChanged();
    }
}
