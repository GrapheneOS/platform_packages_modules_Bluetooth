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

import static java.util.Objects.requireNonNull;

import android.annotation.NonNull;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.media.AudioAttributes;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.media.AudioPlaybackConfiguration;
import android.media.session.MediaSession;
import android.media.session.MediaSessionManager;
import android.media.session.PlaybackState;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemProperties;
import android.sysprop.bluetooth.Core;
import android.text.TextUtils;
import android.util.Log;
import android.view.KeyEvent;

import com.android.bluetooth.BluetoothEventLogger;
import com.android.bluetooth.avrcp.AvrcpPassthrough;
import com.android.bluetooth.flags.Flags;
import com.android.internal.annotations.VisibleForTesting;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * This class is directly responsible of maintaining the list of Browsable Players as well as the
 * list of Addressable Players.
 */
public class MediaPlayerList {
    private static final String TAG = MediaPlayerList.class.getSimpleName();

    private static final String PACKAGE_SCHEME = "package";
    private static final int NO_ACTIVE_PLAYER = 0;
    private static final int BLUETOOTH_PLAYER_ID = 0;
    private static final String BLUETOOTH_PLAYER_NAME = "Bluetooth Player";
    private static final int ACTIVE_PLAYER_LOGGER_SIZE = 5;
    private static final String ACTIVE_PLAYER_LOGGER_TITLE = "BTAudio Active Player Events";
    private static final int AUDIO_PLAYBACK_STATE_LOGGER_SIZE = 15;
    private static final String AUDIO_PLAYBACK_STATE_LOGGER_TITLE =
            "BTAudio Audio Playback State Events";

    // mediaId's for the now playing list will be in the form of "NowPlayingId[XX]" where [XX]
    // is the Queue ID for the requested item.
    private static final String NOW_PLAYING_ID_PATTERN = Util.NOW_PLAYING_PREFIX + "([0-9]*)";

    private final Context mContext;
    private final Looper mLooper; // Thread all media player callbacks and timeouts happen on
    private final AudioManager mAudioManager;

    private MediaSessionManager mMediaSessionManager;
    private MediaData mCurrMediaData = null;

    private final BluetoothEventLogger mActivePlayerLogger =
            new BluetoothEventLogger(ACTIVE_PLAYER_LOGGER_SIZE, ACTIVE_PLAYER_LOGGER_TITLE);
    private final BluetoothEventLogger mAudioPlaybackStateLogger =
            new BluetoothEventLogger(
                    AUDIO_PLAYBACK_STATE_LOGGER_SIZE, AUDIO_PLAYBACK_STATE_LOGGER_TITLE);

    private final Map<Integer, MediaPlayerWrapper> mMediaPlayers =
            Collections.synchronizedMap(new HashMap<Integer, MediaPlayerWrapper>());
    private final Map<String, Integer> mMediaPlayerIds =
            Collections.synchronizedMap(new HashMap<String, Integer>());
    private final Map<Integer, MediaBrowserWrapper> mMediaBrowserWrappers =
            Collections.synchronizedMap(new HashMap<Integer, MediaBrowserWrapper>());
    private int mActivePlayerId = NO_ACTIVE_PLAYER;
    private int mBrowsingPlayerId = NO_ACTIVE_PLAYER;
    private int mAddressedPlayerId = NO_ACTIVE_PLAYER;

    private MediaUpdateCallback mCallback;

    private boolean mAudioPlaybackIsActive = false;

    private MediaPlayerSettingsEventListener mPlayerSettingsListener;

    public interface MediaUpdateCallback {
        void run(MediaData data);

        void run(boolean availablePlayers, boolean addressedPlayers, boolean uids);

        /** Called when the system locale (Intent.ACTION_LOCALE_CHANGED) changes. */
        default void onLocaleChanged() {}
    }

    public interface SetBrowsedPlayerCallback {
        void run(int playerId, boolean success, String rootId, int numItems);
    }

    public interface GetFolderItemsCallback {
        void run(String parentId, List<ListItem> items);
    }

    /** Listener for PlayerSettingsManager. */
    public interface MediaPlayerSettingsEventListener {
        /** Called when the active player has changed. */
        void onActivePlayerChanged(MediaPlayerWrapper player);
    }

    public MediaPlayerList(@NonNull Context context, @NonNull Looper looper) {
        v("Creating MediaPlayerList");

        mLooper = requireNonNull(looper);
        mContext = requireNonNull(context);

        // Register for intents where available players might have changed
        IntentFilter pkgFilter = new IntentFilter();
        pkgFilter.setPriority(IntentFilter.SYSTEM_HIGH_PRIORITY);
        pkgFilter.addAction(Intent.ACTION_PACKAGE_REMOVED);
        pkgFilter.addAction(Intent.ACTION_PACKAGE_DATA_CLEARED);
        pkgFilter.addAction(Intent.ACTION_PACKAGE_ADDED);
        pkgFilter.addAction(Intent.ACTION_PACKAGE_CHANGED);
        pkgFilter.addDataScheme(PACKAGE_SCHEME);
        mContext.registerReceiver(mPackageChangedBroadcastReceiver, pkgFilter);

        IntentFilter localeFilter = new IntentFilter(Intent.ACTION_LOCALE_CHANGED);
        mContext.registerReceiver(mLocaleChangedBroadcastReceiver, localeFilter);

        mAudioManager = mContext.getSystemService(AudioManager.class);
        mAudioManager.registerAudioPlaybackCallback(mAudioPlaybackCallback, new Handler(mLooper));

        mMediaSessionManager = mContext.getSystemService(MediaSessionManager.class);
        mMediaSessionManager.addOnActiveSessionsChangedListener(
                mActiveSessionsChangedListener, null, new Handler(mLooper));
        mMediaSessionManager.addOnMediaKeyEventSessionChangedListener(
                mContext.getMainExecutor(), mMediaKeyEventSessionChangedListener);
    }

    /**
     * Retrieves the list of active {@link android.media.session.MediaController}, convert them to
     * local {@link MediaController}, converts them again to {@link MediaPlayerWrapper} and add them
     * to the local list ({@link #mMediaPlayers}).
     *
     * <p>If we already received an onActiveSessionsChanged callback, set this player as active,
     * otherwise set the highest priority one as active (first in the list).
     */
    private void constructCurrentPlayers() {
        // Construct the list of current players
        v("Initializing list of current media players");
        List<android.media.session.MediaController> controllers =
                (mMediaSessionManager != null)
                        ? mMediaSessionManager.getActiveSessions(null)
                        : Collections.emptyList();

        for (android.media.session.MediaController controller : controllers) {
            if ((controller.getFlags() & MediaSession.FLAG_EXCLUSIVE_GLOBAL_PRIORITY) != 0) {
                // GLOBAL_PRIORITY session is created by Telecom to handle call control key events
                // but Bluetooth Headset profile handles the key events for calls so we don't have
                // to handle these sessions in AVRCP.
                continue;
            }
            addMediaPlayer(controller);
        }

        // If there were any active players and we don't already have one due to the Media
        // Framework Callbacks then set the highest priority one to active
        if (mActivePlayerId == 0 && mMediaPlayers.size() > 0) {
            String packageName =
                    (mMediaSessionManager != null)
                            ? mMediaSessionManager.getMediaKeyEventSessionPackageName()
                            : "";
            if (!TextUtils.isEmpty(packageName) && haveMediaPlayer(packageName)) {
                v("Set active player to MediaKeyEvent session = " + packageName);
                setActivePlayer(mMediaPlayerIds.get(packageName));
            } else {
                v("Set active player to first default");
                setActivePlayer(1);
            }
        }
    }

    /** Initiates the media and browsable players list. */
    public void init(MediaUpdateCallback callback) {
        v("Initializing MediaPlayerList");
        mCallback = callback;

        if (!SystemProperties.getBoolean("bluetooth.avrcp.browsable_media_player.enabled", true)) {
            // Allow to disable browsable player init with systemproperties.
            // This is useful when for watches because it is not a regular use case

            v("init: without Browsable Player");
            constructCurrentPlayers();
            return;
        }

        initPlayersLists();
    }

    private void initPlayersLists() {
        // Instantiate the media players list
        constructCurrentPlayers();
        // Instantiate the browsable players list
        for (ResolveInfo info : getValidBrowsablePlayersPackages()) {
            MediaBrowserWrapper wrapper =
                    new MediaBrowserWrapper(
                            mContext, mLooper, info.serviceInfo.packageName, info.serviceInfo.name);

            if (!havePlayerId(wrapper.getPackageName())) {
                mMediaPlayerIds.put(wrapper.getPackageName(), getFreeMediaPlayerId());
            }
            mMediaBrowserWrappers.put(mMediaPlayerIds.get(wrapper.getPackageName()), wrapper);
        }
    }

    public void cleanup() {
        mContext.unregisterReceiver(mPackageChangedBroadcastReceiver);
        mContext.unregisterReceiver(mLocaleChangedBroadcastReceiver);

        mActivePlayerId = NO_ACTIVE_PLAYER;
        mBrowsingPlayerId = NO_ACTIVE_PLAYER;

        mMediaSessionManager.removeOnActiveSessionsChangedListener(mActiveSessionsChangedListener);
        mMediaSessionManager.removeOnMediaKeyEventSessionChangedListener(
                mMediaKeyEventSessionChangedListener);
        mMediaSessionManager = null;

        mAudioManager.unregisterAudioPlaybackCallback(mAudioPlaybackCallback);

        mMediaPlayerIds.clear();

        List<MediaPlayerWrapper> mediaPlayers = new ArrayList<>(mMediaPlayers.values());
        mMediaPlayers.clear();
        for (MediaPlayerWrapper player : mediaPlayers) {
            player.cleanup();
        }

        List<MediaBrowserWrapper> mediaBrowsers = new ArrayList<>(mMediaBrowserWrappers.values());
        mMediaBrowserWrappers.clear();
        for (MediaBrowserWrapper browser : mediaBrowsers) {
            browser.disconnect();
        }
    }

    /** returns the current player ID. */
    public int getCurrentPlayerId() {
        if (Util.areMultiplePlayersSupported()) {
            return mAddressedPlayerId;
        } else {
            return BLUETOOTH_PLAYER_ID;
        }
    }

    /** Get the next ID available in the IDs map. */
    int getFreeMediaPlayerId() {
        int id = 1;
        while (mMediaPlayerIds.containsValue(id)) {
            id++;
        }
        return id;
    }

    /** Returns the {@link MediaPlayerWrapper} with ID matching {@link #mActivePlayerId}. */
    public MediaPlayerWrapper getActivePlayer() {
        return mMediaPlayers.get(mActivePlayerId);
    }

    /** Returns the {@link MediaPlayerWrapper} with ID matching {@link #mAddressedPlayerId}. */
    public MediaPlayerWrapper getAddressedPlayer() {
        // If no support for multiple players, mAddressedPlayerId will always have a value of
        // 0 (NO_ACTIVE_PLAYER), so we have to use mActivePlayerId.
        if (Util.areMultiplePlayersSupported()) {
            return mMediaPlayers.get(mAddressedPlayerId);
        } else {
            return mMediaPlayers.get(mActivePlayerId);
        }
    }

    /**
     * This is used to send passthrough command to media session
     *
     * <p>Note: This is used only by MCP, AVRCP uses AvrcpTargetService.
     */
    public void sendMediaKeyEvent(int key, boolean pushed) {
        if (mMediaSessionManager == null) {
            v("Bluetooth is turning off, ignore it");
            return;
        }
        int action = pushed ? KeyEvent.ACTION_DOWN : KeyEvent.ACTION_UP;
        KeyEvent event = new KeyEvent(action, AvrcpPassthrough.toKeyCode(key));
        mMediaSessionManager.dispatchMediaKeyEvent(event, false);
    }

    /** Sets the {@link #mBrowsingPlayerId} and returns the number of items in current path */
    public void setBrowsedPlayer(int playerId, String currentPath, SetBrowsedPlayerCallback cb) {
        if (!Util.areMultiplePlayersSupported()) {
            // if currentPath is not empty, process it
            if (Flags.avrcpFixSetBrowsedPlayerItems() && !currentPath.equals("")) {
                getFolderItems(
                        playerId,
                        currentPath,
                        (parentId, itemList) -> {
                            cb.run(
                                    playerId,
                                    playerId == BLUETOOTH_PLAYER_ID,
                                    currentPath,
                                    itemList.size());
                        });
            } else {
                cb.run(
                        playerId,
                        playerId == BLUETOOTH_PLAYER_ID,
                        currentPath,
                        mMediaBrowserWrappers.size());
            }
            return;
        }
        if (!haveMediaBrowser(playerId)) {
            cb.run(playerId, false, "", 0);
            return;
        }
        MediaBrowserWrapper wrapper = mMediaBrowserWrappers.get(playerId);
        // If player is different than actual or if the given path is wrong, process rootId
        if (playerId != mBrowsingPlayerId || currentPath.equals("")) {
            wrapper.getRootId(
                    (rootId) -> {
                        wrapper.getFolderItems(
                                rootId,
                                (parentId, itemList) -> {
                                    cb.run(playerId, true, rootId, itemList.size());
                                });
                    });
        } else {
            wrapper.getFolderItems(
                    currentPath,
                    (parentId, itemList) -> {
                        cb.run(playerId, true, currentPath, itemList.size());
                    });
        }
        mBrowsingPlayerId = playerId;
    }

    /** Sets which player the AV/C commands should be addressed to. */
    public int setAddressedPlayer(int playerId) {
        if (!Util.areMultiplePlayersSupported()) {
            return BLUETOOTH_PLAYER_ID;
        }
        if (mMediaPlayerIds.containsValue(playerId)) {
            mAddressedPlayerId = playerId;
            sendFolderUpdate(false, true, false);
            v("setAddressedPlayer to: " + mAddressedPlayerId);
        } else {
            v("setAddressedPlayer not updated: " + mAddressedPlayerId);
        }
        return mAddressedPlayerId;
    }

    /** Returns a list valid browsable players. */
    public List<PlayerInfo> getMediaPlayerList() {
        List<PlayerInfo> ret = new ArrayList<>();
        if (!Util.areMultiplePlayersSupported()) {
            var browsable = mMediaBrowserWrappers.size() > 0;
            ret.add(new PlayerInfo(BLUETOOTH_PLAYER_ID, BLUETOOTH_PLAYER_NAME, browsable));
            return ret;
        }
        // Add actual browsable players
        for (MediaBrowserWrapper browser : mMediaBrowserWrappers.values()) {
            var browserPackageName = browser.getPackageName();
            v("getMediaPlayerList: Added browsable player: " + browserPackageName);
            var id = mMediaPlayerIds.get(browserPackageName);
            var name = Util.getDisplayName(mContext, browserPackageName);
            ret.add(new PlayerInfo(id, name, /* browsable */ true));
        }
        v("getMediaPlayerList: number of mediaPlayers: " + mMediaPlayers.size());
        // Also list non-browsable players, they can be selected if controller supports it.
        for (MediaPlayerWrapper mediaPlayer : mMediaPlayers.values()) {
            // Skip player if already added as browsable
            var mediaPlayerPackageName = mediaPlayer.getPackageName();
            var id = mMediaPlayerIds.get(mediaPlayerPackageName);
            if (haveMediaBrowser(id)) {
                continue;
            }
            v("getMediaPlayerList: Added non browsable player: " + mediaPlayerPackageName);
            var name = Util.getDisplayName(mContext, mediaPlayerPackageName);
            ret.add(new PlayerInfo(id, name, /* browsable */ false));
        }
        return ret;
    }

    /**
     * Returns the active queue item id of the active player.
     *
     * <p>If the player's queue is empty, if the active queue item id is unknown or if the {@link
     * android.media.session.PlaybackState} is null, returns an empty string.
     */
    @NonNull
    public String getCurrentMediaId() {
        final MediaPlayerWrapper player = getActivePlayer();
        if (player == null) return "";

        final PlaybackState state = player.getPlaybackState();
        final List<Metadata> queue = player.getCurrentQueue();

        // Disable the now playing list if the player doesn't have a queue or provide an active
        // queue ID that can be used to determine the active song in the queue.
        if (state == null
                || state.getActiveQueueItemId() == MediaSession.QueueItem.UNKNOWN_ID
                || queue.size() == 0) {
            v(
                    "getCurrentMediaId: No active queue item Id sending empty mediaId:"
                            + " PlaybackState="
                            + state);
            return "";
        }

        return Util.NOW_PLAYING_PREFIX + state.getActiveQueueItemId();
    }

    /**
     * Returns the active {@link android.media.session.MediaController}'s metadata, converted to
     * {@link Metadata} if no {@code mediaId} has been provided, otherwise retrieves the song info
     * for provided {@code mediaId} in the queue.
     */
    @NonNull
    public Metadata getSongInfo(String mediaId) {
        if (mediaId != null && !mediaId.isEmpty() && !mediaId.equals(getCurrentMediaId())) {
            Metadata songInfo = null;
            for (Metadata meta : getNowPlayingList()) {
                if (mediaId.equals(meta.mediaId)) {
                    songInfo = meta;
                    break;
                }
            }
            if (songInfo != null) {
                return songInfo;
            }
            // Failed to retrieve mediaId song info, fallback to retrieve current song info
        }

        final MediaPlayerWrapper player = getActivePlayer();
        if (player == null) return Util.empty_data();

        return player.getCurrentMetadata();
    }

    /**
     * Returns the current playing state of the active player.
     *
     * <p>If {@link #mAudioPlaybackIsActive} is true and the returned state is different from {@link
     * android.media.session.PlaybackState.STATE_PLAYING}, returns a copy of the state with playing
     * state {@link android.media.session.PlaybackState.STATE_PLAYING}.
     */
    public PlaybackState getCurrentPlayStatus() {
        final MediaPlayerWrapper player = getActivePlayer();
        if (player == null && !mAudioPlaybackIsActive) return null;

        PlaybackState state = player == null ? null : player.getPlaybackState();
        if (mAudioPlaybackIsActive
                && (state == null || state.getState() != PlaybackState.STATE_PLAYING)) {
            return new PlaybackState.Builder()
                    .setState(
                            PlaybackState.STATE_PLAYING,
                            state == null ? 0 : state.getPosition(),
                            1.0f)
                    .build();
        }
        return state;
    }

    /**
     * Returns the current queue of the active player.
     *
     * <p>If there is no queue, returns a list containing only the active player's Metadata.
     *
     * <p>See {@link #getSongInfo} and {@link #getCurrentMediaId}.
     */
    @NonNull
    public List<Metadata> getNowPlayingList() {
        // Only send the current song for the now playing if there is no active song. See
        // |getCurrentMediaId()| for reasons why there might be no active song.
        if (getCurrentMediaId().equals("")) {
            List<Metadata> ret = new ArrayList<Metadata>();
            Metadata data = getSongInfo("");
            data.mediaId = "";
            ret.add(data);
            return ret;
        }

        return getActivePlayer().getCurrentQueue();
    }

    /**
     * Informs Media that there is a new request to play {@code mediaId}.
     *
     * <p>If the {@code nowPlaying} parameter is true, this will try to select the item from the
     * current active player's queue. Otherwise this means that the item is from a browsable player
     * and this calls {@link MediaBrowserWrapper} to handle the change.
     */
    public void playItem(int playerId, boolean nowPlaying, String mediaId) {
        if (nowPlaying) {
            playNowPlayingItem(mediaId);
        } else {
            playFolderItem(mediaId);
        }
    }

    /**
     * Retrieves the active player and plays item from queue.
     *
     * <p>See {@link #playItem}.
     */
    private void playNowPlayingItem(String mediaId) {
        v("playNowPlayingItem: mediaId=" + mediaId);

        Pattern regex = Pattern.compile(NOW_PLAYING_ID_PATTERN);
        Matcher m = regex.matcher(mediaId);
        if (!m.find()) {
            // This should never happen since we control the media ID's reported
            Log.wtf(
                    TAG,
                    "playNowPlayingItem: Couldn't match mediaId to pattern: mediaId=" + mediaId);
        }

        long queueItemId = Long.parseLong(m.group(1));

        MediaPlayerWrapper player;
        if (Util.areMultiplePlayersSupported()) {
            player = getAddressedPlayer();
        } else {
            player = getActivePlayer();
        }
        if (player != null) {
            player.playItemFromQueue(queueItemId);
        }
    }

    /**
     * Retrieves the {@link MediaBrowserWrapper} corresponding to the {@code mediaId} and plays it.
     *
     * <p>See {@link #playItem}.
     */
    private void playFolderItem(String mediaId) {
        v("playFolderItem: mediaId=" + mediaId);
        if (!Util.areMultiplePlayersSupported()) {
            mBrowsingPlayerId = Integer.parseInt(mediaId.substring(0, 2));
            mediaId = mediaId.substring(2);
        }
        if (!haveMediaBrowser(mBrowsingPlayerId)) {
            Log.e(
                    TAG,
                    "playFolderItem: Do not have the a browsable player with ID "
                            + mBrowsingPlayerId);
            return;
        }

        MediaBrowserWrapper wrapper = mMediaBrowserWrappers.get(mBrowsingPlayerId);
        wrapper.playItem(mediaId);
    }

    /** Calls {@code cb} with the list of browsable players as folder items. */
    void getFolderItemsMediaPlayerList(GetFolderItemsCallback cb) {
        v("getFolderItemsMediaPlayerList: Sending Media Player list for root directory");

        ArrayList<ListItem> playerList = new ArrayList<ListItem>();
        for (MediaBrowserWrapper browser : mMediaBrowserWrappers.values()) {
            String displayName = Util.getDisplayName(mContext, browser.getPackageName());
            int id = mMediaPlayerIds.get(browser.getPackageName());

            Folder playerFolder =
                    new Folder(
                            com.android.bluetooth.Util.formatSimple("%02d", id),
                            false,
                            displayName,
                            (int) android.media.MediaDescription.BT_FOLDER_TYPE_MIXED);
            playerList.add(new ListItem(playerFolder));
        }
        cb.run("", playerList);
    }

    /**
     * Calls {@code cb} with a list of browsable folders.
     *
     * <p>If {@code mediaId} is empty, {@code cb} will be called with all the browsable players.
     *
     * <p>If {@code mediaId} corresponds to a known {@link MediaBrowserWrapper}, {@code cb} will be
     * called with the folder items list of the {@link MediaBrowserWrapper}.
     */
    public void getFolderItems(int playerId, String mediaId, GetFolderItemsCallback cb) {
        v("getFolderItems(): playerId=" + playerId + ", mediaId=" + mediaId);

        // The device is requesting the content of the root folder. This folder contains a list of
        // Browsable Media Players displayed as folders with their contents contained within.
        if (mediaId.equals("")) {
            getFolderItemsMediaPlayerList(cb);
            return;
        }

        int playerIndex = playerId;
        String itemId = mediaId;
        if (!Util.areMultiplePlayersSupported()) {
            playerIndex = Integer.parseInt(mediaId.substring(0, 2));
            itemId = mediaId.substring(2);
        }

        if (!mMediaBrowserWrappers.containsKey(playerIndex)) {
            cb.run(mediaId, new ArrayList<ListItem>());
            return;
        }

        MediaBrowserWrapper wrapper = mMediaBrowserWrappers.get(playerIndex);
        // Player ID needs to be added back to path if we use the Bluetooth player wrapper.
        final String playerPrefix = com.android.bluetooth.Util.formatSimple("%02d", playerIndex);
        // If we use the Bluetooth player wrapper, the mediaId will be empty and the root id
        // items will be fetched instead.
        wrapper.getFolderItems(
                itemId,
                (id, results) -> {
                    // If we use the Bluetooth player wrapper, we need to add back the
                    // playerId to the item path.
                    if (!Util.areMultiplePlayersSupported()) {
                        for (ListItem item : results) {
                            if (item.isFolder) {
                                item.folder.mediaId = playerPrefix.concat(item.folder.mediaId);
                            } else {
                                item.song.mediaId = playerPrefix.concat(item.song.mediaId);
                            }
                        }
                    }
                    cb.run(mediaId, results);
                });
    }

    public boolean isVfsCoverArtEnabled() {
        return Util.areUriImagesSupported();
    }

    /**
     * Adds a {@link MediaController} to the {@link #mMediaPlayers} map and returns its ID.
     *
     * <p>Each {@link MediaController} is mapped to an ID and each ID is mapped to a package name.
     * If the new {@link MediaController}'s package name is already present in {@link
     * #mMediaPlayerIds}, we keep the ID and replace the {@link MediaController}. Otherwise, we add
     * an entry in both {@link #mMediaPlayerIds} and {@link #mMediaPlayers} maps.
     *
     * <p>Also sends the new {@link MediaData} to the AVRCP service.
     */
    @VisibleForTesting
    int addMediaPlayer(MediaController controller) {
        // Each new player has an ID of 1 plus the highest ID. The ID 0 is reserved to signify that
        // there is no active player. If we already have a browsable player for the package, reuse
        // that key.
        String packageName = controller.getPackageName();
        if (!havePlayerId(packageName)) {
            mMediaPlayerIds.put(packageName, getFreeMediaPlayerId());
        }

        int playerId = mMediaPlayerIds.get(packageName);

        // If we already have a controller for the package, then update it with this new controller
        // as the old controller has probably gone stale.
        if (haveMediaPlayer(playerId)) {
            v("Already have a controller for the player: " + packageName + ", updating instead");
            MediaPlayerWrapper player = mMediaPlayers.get(playerId);
            player.updateMediaController(controller);

            // If the media controller we updated was the active player check if the media updated
            if (playerId == mActivePlayerId) {
                // Also update the PlayerSettings with the new controller if it is instantiated.
                if (mPlayerSettingsListener != null) {
                    mPlayerSettingsListener.onActivePlayerChanged(player);
                }
                sendMediaUpdate(getActivePlayer().getCurrentMediaData());
            }

            return playerId;
        }

        MediaPlayerWrapper newPlayer =
                MediaPlayerWrapperFactory.wrap(mContext, controller, mLooper);

        v(
                "Adding wrapped media player: "
                        + packageName
                        + " at key: "
                        + mMediaPlayerIds.get(controller.getPackageName()));

        mMediaPlayers.put(playerId, newPlayer);
        return playerId;
    }

    /**
     * Adds a {@link android.media.session.MediaController} to the {@link #mMediaPlayers} map and
     * returns its ID. If the {@link android.media.session.MediaController} is null, returns -1.
     *
     * <p>See {@link #addMediaPlayer(MediaController)}.
     */
    int addMediaPlayer(android.media.session.MediaController controller) {
        if (controller == null) {
            e("Trying to add a null MediaController");
            return -1;
        }

        return addMediaPlayer(MediaControllerFactory.wrap(controller));
    }

    /** Retrieves a list of all packages that both are browsable and play audio */
    List<ResolveInfo> getValidBrowsablePlayersPackages() {
        Intent intentBrowsable =
                new Intent(android.service.media.MediaBrowserService.SERVICE_INTERFACE);

        // Don't query stopped apps, that would end up unstopping them
        intentBrowsable.addFlags(Intent.FLAG_EXCLUDE_STOPPED_PACKAGES);
        List<ResolveInfo> browsablePlayerList =
                mContext.getApplicationContext()
                        .getPackageManager()
                        .queryIntentServices(intentBrowsable, PackageManager.MATCH_ALL);

        if (browsablePlayerList == null) {
            return Collections.emptyList();
        }
        List<ResolveInfo> validBrowsablePackagesList = new ArrayList<>();
        String bluetoothPackageName = mContext.getPackageName();
        for (ResolveInfo browsablePlayerInfo : browsablePlayerList) {
            if (browsablePlayerInfo == null || browsablePlayerInfo.serviceInfo == null) {
                continue;
            }
            String browsablePlayerPackageName = browsablePlayerInfo.serviceInfo.packageName;
            if (browsablePlayerPackageName == null) {
                continue;
            }
            if (!browsablePlayerPackageName.equals(bluetoothPackageName)) {
                validBrowsablePackagesList.add(browsablePlayerInfo);
            }
        }
        return Collections.unmodifiableList(validBrowsablePackagesList);
    }

    /** Returns true if {@code packageName} is present in {@link #mMediaPlayerIds}. */
    boolean havePlayerId(String packageName) {
        if (packageName == null) return false;
        return mMediaPlayerIds.containsKey(packageName);
    }

    /**
     * Returns true if {@code packageName} is present in {@link #mMediaPlayerIds} and the
     * corresponding ID has a {@link MediaPlayerWrapper} set in {@link #mMediaPlayers}.
     */
    boolean haveMediaPlayer(String packageName) {
        if (!havePlayerId(packageName)) return false;
        int playerId = mMediaPlayerIds.get(packageName);
        return mMediaPlayers.containsKey(playerId);
    }

    /** Returns true if {@code playerId} is present in {@link #mMediaPlayers}. */
    boolean haveMediaPlayer(int playerId) {
        return mMediaPlayers.containsKey(playerId);
    }

    /** Returns true if {@code playerId} is present in {@link #mMediaBrowserWrappers}. */
    boolean haveMediaBrowser(int playerId) {
        return mMediaBrowserWrappers.containsKey(playerId);
    }

    /**
     * Removes the entry corresponding to {@code playerId} from {@link #mMediaPlayers} and {@link
     * #mMediaPlayerIds}.
     *
     * <p>If the removed player was the active one, we consider that there is no more active players
     * until we receive a {@link MediaSessionManager.OnActiveSessionsChangedListener} callback
     * saying otherwise.
     *
     * <p>Also sends empty {@link MediaData} to the AVRCP service.
     */
    void removeMediaPlayer(int playerId) {
        if (!haveMediaPlayer(playerId)) {
            e("Trying to remove nonexistent media player: " + playerId);
            return;
        }

        // If we removed the active player, set no player as active until the Media Framework
        // tells us otherwise
        if (playerId == mActivePlayerId && playerId != NO_ACTIVE_PLAYER) {
            getActivePlayer().unregisterCallback();
            if (mAddressedPlayerId == mActivePlayerId) {
                mAddressedPlayerId = NO_ACTIVE_PLAYER;
            }
            mActivePlayerId = NO_ACTIVE_PLAYER;

            List<Metadata> queue = new ArrayList<Metadata>();
            queue.add(Util.empty_data());
            MediaData newData = new MediaData(Util.empty_data(), null, queue);

            sendMediaUpdate(newData);
        }

        final MediaPlayerWrapper wrapper = mMediaPlayers.remove(playerId);
        if (wrapper != null) {
            v("Removing media player " + wrapper.getPackageName());
            if (!haveMediaBrowser(playerId)) {
                v(wrapper.getPackageName() + " doesn't have a browse service. Recycle player ID.");
                mMediaPlayerIds.remove(wrapper.getPackageName());
            }
            wrapper.cleanup();
        }
    }

    /**
     * Sets {@code playerId} as the new active player and sends the new player's {@link Mediadata}
     * to the AVRCP service.
     *
     * <p>Also informs the {@link PlayerSettingsManager} about the change of active player.
     */
    void setActivePlayer(int playerId) {
        if (!haveMediaPlayer(playerId)) {
            e("Player doesn't exist in list(): " + playerId);
            return;
        }

        int previousActivePlayerId = mActivePlayerId;
        MediaPlayerWrapper previousPlayer = getActivePlayer();

        if (playerId == previousActivePlayerId) {
            if (previousPlayer != null) {
                v(previousPlayer.getPackageName() + " is already the active player");
            }
            return;
        }

        if (previousActivePlayerId != NO_ACTIVE_PLAYER && previousPlayer != null) {
            previousPlayer.unregisterCallback();
        }

        mActivePlayerId = playerId;

        if (Core.IsPtsModeEnabled()) {
            sendFolderUpdate(true, true, false);
        } else if (Util.areMultiplePlayersSupported()) {
            if (mActivePlayerId != mAddressedPlayerId) {
                mAddressedPlayerId = mActivePlayerId;
                v("setActivePlayer AddressedPlayer changed to " + mAddressedPlayerId);
                sendFolderUpdate(false, true, false);
            }
        }

        MediaPlayerWrapper player = getActivePlayer();
        if (player == null) return;

        player.registerCallback(mMediaPlayerCallback);
        mActivePlayerLogger.logd(
                TAG, "setActivePlayer(): setting player to " + player.getPackageName());

        if (mPlayerSettingsListener != null) {
            mPlayerSettingsListener.onActivePlayerChanged(player);
        }

        MediaData data = player.getMediaData();

        // Ensure that metadata is synced on the new player
        if (!player.isMetadataSynced(data)) {
            v("setActivePlayer(): Metadata not synced on new player");
            return;
        }

        if (mAudioPlaybackIsActive && mCurrMediaData != null) {
            data.state = mCurrMediaData.state;
            v("setActivePlayer mAudioPlaybackIsActive=true, state=" + data.state);
        }
        sendMediaUpdate(data);
    }

    /** Informs AVRCP service that there has been an update in browsable players. */
    private void sendFolderUpdate(
            boolean availablePlayers, boolean addressedPlayers, boolean uids) {
        v("sendFolderUpdate");
        if (mCallback == null) {
            return;
        }

        mCallback.run(availablePlayers, addressedPlayers, uids);
    }

    /** Indicates that there have been a {@link MediaData} update for the current active player. */
    private void sendMediaUpdate(MediaData data) {
        v("sendMediaUpdate");
        if (mCallback == null || data == null) {
            return;
        }

        // Always have items in the queue
        if (data.queue.size() == 0) {
            v("sendMediaUpdate: Creating a one item queue for a player with no queue");
            data.queue.add(data.metadata);
        }

        v("sendMediaUpdate state=" + data.state);
        mCurrMediaData = data;
        mCallback.run(data);
    }

    /**
     * Callback from Media Framework to indicate that the active session changed.
     *
     * <p>As sessions can have multiple {@link android.media.session.MediaController}, we add all
     * the new players, keeping only the highest priority {@link
     * android.media.session.MediaController} per package name (priority is defined by order in the
     * list).
     *
     * <p>Note: This does not set the current active player, only adds the new {@link
     * MediaController} to the {@link #mMediaPlayerIds} and {@link mMediaPlayers} maps.
     *
     * <p>See {@link
     * MediaSessionManager.OnMediaKeyEventSessionChangedListener#onMediaKeyEventSessionChanged}.
     */
    @VisibleForTesting
    final MediaSessionManager.OnActiveSessionsChangedListener mActiveSessionsChangedListener =
            new MediaSessionManager.OnActiveSessionsChangedListener() {
                @Override
                public void onActiveSessionsChanged(
                        List<android.media.session.MediaController> newControllers) {
                    synchronized (MediaPlayerList.this) {
                        v(
                                "onActiveSessionsChanged: number of controllers: "
                                        + newControllers.size());
                        if (newControllers.size() == 0) {
                            if (mPlayerSettingsListener != null) {
                                mPlayerSettingsListener.onActivePlayerChanged(null);
                            }
                            return;
                        }

                        // Apps are allowed to have multiple MediaControllers. If an app does have
                        // multiple controllers then newControllers contains them in highest
                        // priority order. Since we only want to keep the highest priority one,
                        // we keep track of which controllers we updated and skip over ones
                        // we've already looked at.
                        HashSet<String> addedPackages = new HashSet<String>();

                        for (int i = 0; i < newControllers.size(); i++) {
                            if ((newControllers.get(i).getFlags()
                                            & MediaSession.FLAG_EXCLUSIVE_GLOBAL_PRIORITY)
                                    != 0) {
                                v(
                                        "onActiveSessionsChanged: controller: "
                                                + newControllers.get(i).getPackageName()
                                                + " ignored due to global priority flag");
                                continue;
                            }
                            v(
                                    "onActiveSessionsChanged: controller: "
                                            + newControllers.get(i).getPackageName());
                            if (addedPackages.contains(newControllers.get(i).getPackageName())) {
                                continue;
                            }

                            addedPackages.add(newControllers.get(i).getPackageName());
                            addMediaPlayer(newControllers.get(i));
                        }
                    }
                }
            };

    /**
     * {@link android.content.BroadcastReceiver} to catch intents indicating package add, change and
     * removal.
     *
     * <p>If a package is removed while its corresponding {@link MediaPlayerWrapper} is present in
     * the {@link #mMediaPlayerIds} and {@link mMediaPlayers} maps, remove it.
     *
     * <p>If a package is added or changed, currently nothing is done. Ideally, this should add it
     * to the {@link #mMediaPlayerIds} and {@link mMediaPlayers} maps.
     *
     * <p>See {@link #removeMediaPlayer} and {@link
     * #addMediaPlayer(android.media.session.MediaController)}
     */
    private final BroadcastReceiver mPackageChangedBroadcastReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    String action = intent.getAction();
                    v("mPackageChangedBroadcastReceiver: action: " + action);

                    if (action.equals(Intent.ACTION_PACKAGE_REMOVED)
                            || action.equals(Intent.ACTION_PACKAGE_DATA_CLEARED)) {
                        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return;

                        String packageName = intent.getData().getSchemeSpecificPart();
                        Integer playerId = mMediaPlayerIds.get(packageName);
                        if (playerId == null) {
                            return;
                        }
                        if (haveMediaPlayer(playerId)) {
                            removeMediaPlayer(playerId);
                        }
                        if (haveMediaBrowser(playerId)) {
                            Log.i(TAG, "package removed from browsable list: " + packageName);
                            final MediaBrowserWrapper browser =
                                    mMediaBrowserWrappers.remove(playerId);
                            if (browser != null) {
                                browser.disconnect();
                            }
                            if (Util.areMultiplePlayersSupported()) {
                                sendFolderUpdate(true, false, false);
                            }
                        }
                    } else if (action.equals(Intent.ACTION_PACKAGE_ADDED)
                            || action.equals(Intent.ACTION_PACKAGE_CHANGED)) {
                        String packageName = intent.getData().getSchemeSpecificPart();
                        if (packageName == null) {
                            return;
                        }
                        for (ResolveInfo info : getValidBrowsablePlayersPackages()) {
                            // Check if added package is browsable
                            if (!info.serviceInfo.packageName.equals(packageName)) {
                                continue;
                            }
                            // Add it to the existing list
                            MediaBrowserWrapper wrapper =
                                    new MediaBrowserWrapper(
                                            mContext, mLooper, packageName, info.serviceInfo.name);
                            if (havePlayerId(packageName)) {
                                continue;
                            }
                            v("package added to browsable list: " + packageName);
                            int mediaId = getFreeMediaPlayerId();
                            mMediaPlayerIds.put(packageName, mediaId);
                            mMediaBrowserWrappers.put(mediaId, wrapper);
                            if (Util.areMultiplePlayersSupported()) {
                                sendFolderUpdate(true, false, false);
                            }
                        }
                    }
                }
            };

    private final BroadcastReceiver mLocaleChangedBroadcastReceiver =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (Intent.ACTION_LOCALE_CHANGED.equals(intent.getAction())) {
                        v("mLocaleChangedBroadcastReceiver: ACTION_LOCALE_CHANGED");
                        if (Util.areMultiplePlayersSupported()) {
                            sendFolderUpdate(true, false, false);
                        }
                        if (mCallback != null) {
                            mCallback.onLocaleChanged();
                        }
                    }
                }
            };

    /**
     * Retrieves and sends the current {@link MediaData} of the active player (if present) to the
     * AVRCP service or if there is no active player, sends an empty {@link MediaData}.
     *
     * <p>See {@link #sendMediaUpdate}.
     */
    void updateMediaForAudioPlayback() {
        MediaData currMediaData = null;
        PlaybackState currState = null;
        if (getActivePlayer() == null) {
            v("updateMediaForAudioPlayback: no active player");
            PlaybackState.Builder builder =
                    new PlaybackState.Builder().setState(PlaybackState.STATE_STOPPED, 0L, 0f);
            List<Metadata> queue = new ArrayList<Metadata>();
            queue.add(Util.empty_data());
            currMediaData = new MediaData(Util.empty_data(), builder.build(), queue);
        } else {
            currMediaData = getActivePlayer().getCurrentMediaData();
            currState = currMediaData.state;
        }

        if (currState != null && currState.getState() == PlaybackState.STATE_PLAYING) {
            v("updateMediaForAudioPlayback: Active player is playing, drop it");
            return;
        }

        /* Force a "PLAYING" state for peripherals (like car head units) that won't
         * output certain audio streams (nav, ringtones, system speech) unless
         * they receive an AVRCP play signal.
         *
         * This builder handles cases where AudioManager confirms active playback,
         * but the source app lacks a MediaController to report its own state.
         */
        if (mAudioPlaybackIsActive) {
            PlaybackState.Builder builder =
                    new PlaybackState.Builder()
                            .setState(
                                    PlaybackState.STATE_PLAYING,
                                    currState == null ? 0 : currState.getPosition(),
                                    currState == null ? 1.0f : currState.getPlaybackSpeed())
                            .setActions(currState == null ? 0 : currState.getActions());
            currMediaData.state = builder.build();
        }
        mAudioPlaybackStateLogger.logd(
                TAG, "updateMediaForAudioPlayback: update state=" + currMediaData.state);
        sendMediaUpdate(currMediaData);
    }

    /** For testing purposes only, sets the {@link #mAudioPlaybackIsActive} flag. */
    @VisibleForTesting
    void injectAudioPlaybackActive(boolean isActive) {
        mAudioPlaybackIsActive = isActive;
        updateMediaForAudioPlayback();
    }

    /**
     * Saves the reference to {@link MediaPlayerSettingsEventListener} to be called when the active
     * player changed, so that {@link PlayerSettingsManager} always has the right player.
     */
    void setPlayerSettingsCallback(MediaPlayerSettingsEventListener listener) {
        mPlayerSettingsListener = listener;
    }

    /** Returns true if the given playback config is supported for AVRCP. */
    private static boolean isSupportedPlaybackConfig(AudioPlaybackConfiguration config) {
        if (!config.isActive()) {
            return false;
        }
        AudioAttributes audioAttributes = config.getAudioAttributes();
        if (audioAttributes.getUsage() == AudioAttributes.USAGE_ASSISTANCE_NAVIGATION_GUIDANCE
                && audioAttributes.getContentType() == AudioAttributes.CONTENT_TYPE_SPEECH) {
            return true;
        }
        if (audioAttributes.getUsage() == AudioAttributes.USAGE_MEDIA) {
            return true;
        }
        if (audioAttributes.getUsage() == AudioAttributes.USAGE_NOTIFICATION_RINGTONE) {
            AudioDeviceInfo deviceInfo = config.getAudioDeviceInfo();
            if (deviceInfo == null) {
                return false;
            }
            int type = deviceInfo.getType();
            return type == AudioDeviceInfo.TYPE_BLUETOOTH_A2DP
                    || type == AudioDeviceInfo.TYPE_BLE_HEADSET
                    || type == AudioDeviceInfo.TYPE_BLE_SPEAKER
                    || type == AudioDeviceInfo.TYPE_BLE_BROADCAST;
        }
        return false;
    }

    /**
     * Listens to playback configurations changes, to set the {@link #mAudioPlaybackIsActive} flag.
     */
    private final AudioManager.AudioPlaybackCallback mAudioPlaybackCallback =
            new AudioManager.AudioPlaybackCallback() {
                @Override
                public void onPlaybackConfigChanged(List<AudioPlaybackConfiguration> configs) {
                    if (configs == null) {
                        return;
                    }
                    boolean isActive = false;
                    AudioPlaybackConfiguration activeConfig = null;
                    for (AudioPlaybackConfiguration config : configs) {
                        if (isSupportedPlaybackConfig(config)) {
                            activeConfig = config;
                            isActive = true;
                        }
                    }
                    if (isActive != mAudioPlaybackIsActive) {
                        mAudioPlaybackStateLogger.logd(
                                TAG,
                                "onPlaybackConfigChanged: "
                                        + (mAudioPlaybackIsActive ? "Active" : "Non-active")
                                        + " -> "
                                        + (isActive ? "Active" : "Non-active"));
                        if (isActive) {
                            mAudioPlaybackStateLogger.logd(
                                    TAG, "onPlaybackConfigChanged: active config: " + activeConfig);
                        }
                        mAudioPlaybackIsActive = isActive;
                        updateMediaForAudioPlayback();
                    }
                }
            };

    /**
     * Callback from {@link MediaPlayerWrapper}.
     *
     * <p>{@link MediaPlayerWrapper.Callback#mediaUpdatedCallback} listens for {@link MediaData}
     * changes on the active player.
     *
     * <p>{@link MediaPlayerWrapper.Callback#sessionUpdatedCallback} is called when the active
     * session is destroyed so we need to remove the media player from the {@link #mMediaPlayerIds}
     * and {@link mMediaPlayers} maps.
     */
    private final MediaPlayerWrapper.Callback mMediaPlayerCallback =
            new MediaPlayerWrapper.Callback() {
                @Override
                public void mediaUpdatedCallback(MediaData data) {
                    if (data.metadata == null) {
                        return;
                    }

                    if (data.state == null) {
                        return;
                    }

                    if (mAudioPlaybackIsActive
                            && (data.state.getState() != PlaybackState.STATE_PLAYING)) {
                        return;
                    }
                    sendMediaUpdate(data);
                }

                @Override
                public void sessionUpdatedCallback(String packageName) {
                    if (haveMediaPlayer(packageName)) {
                        removeMediaPlayer(mMediaPlayerIds.get(packageName));
                    }
                }
            };

    /**
     * Listens for Media key events session changes.
     *
     * <p>The Media session that listens to key events is considered the active session.
     *
     * <p>This will retrieve the {@link android.media.session.MediaController} for this session with
     * the {@code token} provided and set it as the active one.
     *
     * <p>If the {@link android.media.session.MediaController} flags include the {@link
     * MediaSession.FLAG_EXCLUSIVE_GLOBAL_PRIORITY}, the session change shall be ignored as this
     * flag is used only by Telecom to handle wired headsets key events.
     *
     * <p>It can happen that {@code token} is null, in such case we can still check if we have a
     * {@link MediaController} corresponding to {@code packageName} and set it as active.
     */
    @VisibleForTesting
    final MediaSessionManager.OnMediaKeyEventSessionChangedListener
            mMediaKeyEventSessionChangedListener =
                    new MediaSessionManager.OnMediaKeyEventSessionChangedListener() {
                        @Override
                        public void onMediaKeyEventSessionChanged(
                                String packageName, MediaSession.Token token) {
                            if (mMediaSessionManager == null) {
                                return;
                            }
                            if (TextUtils.isEmpty(packageName)) {
                                return;
                            }
                            if (token != null) {
                                android.media.session.MediaController controller =
                                        new android.media.session.MediaController(mContext, token);
                                if ((controller.getFlags()
                                                & MediaSession.FLAG_EXCLUSIVE_GLOBAL_PRIORITY)
                                        != 0) {
                                    // Skip adding controller for GLOBAL_PRIORITY session.
                                    Log.i(
                                            TAG,
                                            "onMediaKeyEventSessionChanged,"
                                                    + " ignoring global priority session");
                                    return;
                                }
                                if (!haveMediaPlayer(controller.getPackageName())) {
                                    // Since we have a controller, we can try to to recover by
                                    // adding the
                                    // player and then setting it as active.
                                    v(
                                            "onMediaKeyEventSessionChanged(Token): Addressed Player"
                                                + " changed to a player we didn't have a session"
                                                + " for");
                                    addMediaPlayer(controller);
                                }

                                v(
                                        "onMediaKeyEventSessionChanged: token="
                                                + controller.getPackageName());
                                setActivePlayer(mMediaPlayerIds.get(controller.getPackageName()));
                            } else {
                                if (!haveMediaPlayer(packageName)) {
                                    e(
                                            "onMediaKeyEventSessionChanged(PackageName): Media key"
                                                + " event session changed to a player we don't have"
                                                + " a session for");
                                    return;
                                }

                                v("onMediaKeyEventSessionChanged: packageName=" + packageName);
                                setActivePlayer(mMediaPlayerIds.get(packageName));
                            }
                        }
                    };

    /** Dumps all players and browsable players currently listed in this class. */
    public void dump(StringBuilder sb) {
        sb.append("List of MediaControllers: size=").append(mMediaPlayers.size()).append("\n");
        for (int id : mMediaPlayers.keySet()) {
            if (id == mActivePlayerId) {
                sb.append("<Active> ");
            }
            MediaPlayerWrapper player = mMediaPlayers.get(id);
            sb.append("  Media Player ")
                    .append(id)
                    .append(": ")
                    .append(player.getPackageName())
                    .append("\n");
            sb.append(player.toString().replaceAll("(?m)^", "  "));
            sb.append("\n");
        }
        sb.append("List of Browsers: size=").append(mMediaBrowserWrappers.size()).append("\n");
        for (MediaBrowserWrapper player : mMediaBrowserWrappers.values()) {
            sb.append(player.toString().replaceAll("(?m)^", "  "));
            sb.append("\n");
        }
        mActivePlayerLogger.dump(sb);
        sb.append("\n");
        mAudioPlaybackStateLogger.dump(sb);
        sb.append("\n");
    }

    private static void e(String message) {
        Log.e(TAG, message);
    }

    private static void v(String message) {
        Log.v(TAG, message);
    }
}
