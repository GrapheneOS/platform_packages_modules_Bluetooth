/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.bluetooth.auracast

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.media.AudioManager
import android.service.notification.StatusBarNotification
import com.android.bluetooth.le_audio.LeAudioConstants
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.spy
import org.mockito.kotlin.timeout
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@RunWith(BluetoothTestRunner::class)
class AuracastUtilsTest {

    @Test
    fun parseBroadcastURI_withValidNameAndCode_returnsInfo() {
        // "TestName" -> Base64: "VGVzdE5hbWU="
        // "123456" -> Base64: "MTIzNDU2"
        val uri = "BLUETOOTH:UUID:184F;BN:VGVzdE5hbWU=;BC:MTIzNDU2;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNotNull()
        assertThat(info?.name).isEqualTo("TestName")
        assertThat(info?.code).isEqualTo("123456".toByteArray(Charsets.UTF_8))
    }

    @Test
    fun parseBroadcastURI_withNameOnly_returnsInfoWithNullCode() {
        // "TestName" -> Base64: "VGVzdE5hbWU="
        val uri = "BLUETOOTH:UUID:184F;BN:VGVzdE5hbWU=;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNotNull()
        assertThat(info?.name).isEqualTo("TestName")
        assertThat(info?.code).isNull()
    }

    @Test
    fun parseBroadcastURI_withoutPrefixAndSuffix_returnsInfo() {
        // Just the raw elements without "BLUETOOTH:UUID:184F;" or ";;"
        val uri = "BN:VGVzdE5hbWU=;BC:MTIzNDU2"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNotNull()
        assertThat(info?.name).isEqualTo("TestName")
        assertThat(info?.code).isEqualTo("123456".toByteArray(Charsets.UTF_8))
    }

    @Test
    fun parseBroadcastURI_missingName_returnsNull() {
        // Contains code but no broadcast name
        val uri = "BLUETOOTH:UUID:184F;BC:MTIzNDU2;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNull()
    }

    @Test
    fun parseBroadcastURI_emptyName_returnsNull() {
        // BN prefix is present but empty
        val uri = "BLUETOOTH:UUID:184F;BN:;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNull()
    }

    @Test
    fun parseBroadcastURI_invalidBase64Name_fallsBackToRawString() {
        // "Invalid-Base64-!!!" is not proper base64 padding/characters,
        // it should trigger the exception and fallback to returning the raw string.
        val uri = "BLUETOOTH:UUID:184F;BN:Invalid-Base64-!!!;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNotNull()
        assertThat(info?.name).isEqualTo("Invalid-Base64-!!!")
        assertThat(info?.code).isNull()
    }

    @Test
    fun parseBroadcastURI_withExtraElements_ignoresExtraAndReturnsInfo() {
        // Includes arbitrary other fields like AT, AD, XX
        val uri = "BLUETOOTH:UUID:184F;AT:1;BN:VGVzdE5hbWU=;XX:YYY;BC:MTIzNDU2;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNotNull()
        assertThat(info?.name).isEqualTo("TestName")
        assertThat(info?.code).isEqualTo("123456".toByteArray(Charsets.UTF_8))
    }

    @Test
    fun parseBroadcastURI_invalidBase64Code_returnsNullCode() {
        val uri = "BLUETOOTH:UUID:184F;BN:VGVzdE5hbWU=;BC:Invalid-Base64-!!!;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNotNull()
        assertThat(info?.name).isEqualTo("TestName")
        // The code parse catches the IllegalArgumentException and ignores it, leaving code as null
        assertThat(info?.code).isNull()
    }

    @Test
    fun parseBroadcastURI_withValidId_returnsNull() {
        val uri = "BLUETOOTH:UUID:184F;BI:1A2B3C;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNull()
    }

    @Test
    fun parseBroadcastURI_withBothNameAndId() {
        val uri = "BLUETOOTH:UUID:184F;BN:VGVzdE5hbWU=;BI:1A2B3C;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNotNull()
        assertThat(info?.name).isEqualTo("TestName")
        assertThat(info?.broadcastId).isEqualTo(0x1A2B3C)
    }

    @Test
    fun parseBroadcastURI_broadcastIdOutOfRange_returnsInfoWithInvalidId() {
        // "TestName" -> Base64: "VGVzdE5hbWU="
        // Broadcast ID is > 0xFFFFFF
        val uri = "BLUETOOTH:UUID:184F;BN:VGVzdE5hbWU=;BI:1000000;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNotNull()
        assertThat(info?.name).isEqualTo("TestName")
        assertThat(info?.broadcastId).isEqualTo(LeAudioConstants.INVALID_BROADCAST_ID)
    }

    @Test
    fun parseBroadcastURI_malformedBroadcastId_returnsInfoWithInvalidId() {
        // "TestName" -> Base64: "VGVzdE5hbWU="
        // Broadcast ID is not a valid hex string
        val uri = "BLUETOOTH:UUID:184F;BN:VGVzdE5hbWU=;BI:NOT_HEX;;"
        val info = AuracastUtils.parseBroadcastURI(uri)

        assertThat(info).isNotNull()
        assertThat(info?.name).isEqualTo("TestName")
        assertThat(info?.broadcastId).isEqualTo(LeAudioConstants.INVALID_BROADCAST_ID)
    }

    @Test
    fun showNotification_postsNotificationWithCorrectActionsAndIntents() {
        val context =
            androidx.test.core.app.ApplicationProvider.getApplicationContext<
                android.content.Context
            >()
        val mockNotificationManager = mock<android.app.NotificationManager>()
        val mockConnectPending = mock<android.app.PendingIntent>()
        val mockContentIntent = mock<android.app.PendingIntent>()

        AuracastUtils.showNotification(
            context,
            mockNotificationManager,
            "Test Title",
            "Test Message",
            mockConnectPending,
            mockContentIntent,
        )

        val captor = argumentCaptor<android.app.Notification>()
        verify(mockNotificationManager).notify(eq(AuracastUtils.NOTIFICATION_ID), captor.capture())

        val notification = captor.firstValue
        assertThat(notification.extras.getString(android.app.Notification.EXTRA_TITLE))
            .isEqualTo("Test Title")
        assertThat(notification.extras.getString(android.app.Notification.EXTRA_TEXT))
            .isEqualTo("Test Message")
        assertThat(notification.contentIntent).isEqualTo(mockContentIntent)
        assertThat(notification.actions).isNotNull()
        assertThat(notification.actions.size).isEqualTo(1)
        assertThat(notification.actions[0].actionIntent).isEqualTo(mockConnectPending)
    }

    @Test
    fun showNotification_withoutIntents_postsNotification() {
        val context =
            androidx.test.core.app.ApplicationProvider.getApplicationContext<
                android.content.Context
            >()
        val mockNotificationManager = mock<android.app.NotificationManager>()

        AuracastUtils.showNotification(
            context,
            mockNotificationManager,
            "Test Title",
            "Test Message",
            null,
            null,
        )

        val captor = argumentCaptor<android.app.Notification>()
        verify(mockNotificationManager).notify(eq(AuracastUtils.NOTIFICATION_ID), captor.capture())

        val notification = captor.firstValue
        assertThat(notification.contentIntent).isNull()
        assertThat(notification.actions).isNull()
    }

    @Test
    fun showPoorQualityAlert_requestsAndAbandonsAudioFocus() {
        val baseContext =
            androidx.test.core.app.ApplicationProvider.getApplicationContext<Context>()
        val context = spy(baseContext)
        val mockAudioManager = mock<AudioManager>()

        doReturn(mockAudioManager).whenever(context).getSystemService(Context.AUDIO_SERVICE)
        doReturn(AudioManager.AUDIOFOCUS_REQUEST_GRANTED)
            .whenever(mockAudioManager)
            .requestAudioFocus(any())

        AuracastUtils.showPoorQualityAlert(context)

        verify(mockAudioManager).requestAudioFocus(any())
        verify(mockAudioManager, timeout(4000)).abandonAudioFocusRequest(any())
    }

    @Test
    fun showPoorQualityAlert_audioFocusFailed_doesNotPlayOrAbandon() {
        val baseContext =
            androidx.test.core.app.ApplicationProvider.getApplicationContext<Context>()
        val context = spy(baseContext)
        val mockAudioManager = mock<AudioManager>()

        doReturn(mockAudioManager).whenever(context).getSystemService(Context.AUDIO_SERVICE)
        doReturn(AudioManager.AUDIOFOCUS_REQUEST_FAILED)
            .whenever(mockAudioManager)
            .requestAudioFocus(any())

        AuracastUtils.showPoorQualityAlert(context)

        verify(mockAudioManager).requestAudioFocus(any())
        verify(mockAudioManager, never()).abandonAudioFocusRequest(any())
    }

    @Test
    fun showPoorQualityAlert_audioFocusDelayed_doesNotPlayOrAbandon() {
        val baseContext =
            androidx.test.core.app.ApplicationProvider.getApplicationContext<Context>()
        val context = spy(baseContext)
        val mockAudioManager = mock<AudioManager>()

        doReturn(mockAudioManager).whenever(context).getSystemService(Context.AUDIO_SERVICE)
        doReturn(AudioManager.AUDIOFOCUS_REQUEST_DELAYED)
            .whenever(mockAudioManager)
            .requestAudioFocus(any())

        AuracastUtils.showPoorQualityAlert(context)

        verify(mockAudioManager).requestAudioFocus(any())
        verify(mockAudioManager, never()).abandonAudioFocusRequest(any())
    }

    @Test
    fun showNotification_withNfcTap_setsExtraPostedByNfc() {
        val context = androidx.test.core.app.ApplicationProvider.getApplicationContext<Context>()
        val mockNotificationManager = mock<NotificationManager>()

        AuracastUtils.showNotification(
            context = context,
            nm = mockNotificationManager,
            title = "Test Title",
            message = "Test Message",
            connectPending = null,
            isNfcTap = true,
        )

        val captor = argumentCaptor<Notification>()
        verify(mockNotificationManager).notify(eq(AuracastUtils.NOTIFICATION_ID), captor.capture())

        val notification = captor.firstValue
        assertThat(notification.extras.getBoolean(AuracastUtils.EXTRA_POSTED_BY_NFC)).isTrue()
    }

    @Test
    fun showNotification_withoutNfcTap_extraPostedByNfcIsFalse() {
        val context = androidx.test.core.app.ApplicationProvider.getApplicationContext<Context>()
        val mockNotificationManager = mock<NotificationManager>()

        AuracastUtils.showNotification(
            context = context,
            nm = mockNotificationManager,
            title = "Test Title",
            message = "Test Message",
            connectPending = null,
            isNfcTap = false,
        )

        val captor = argumentCaptor<Notification>()
        verify(mockNotificationManager).notify(eq(AuracastUtils.NOTIFICATION_ID), captor.capture())

        val notification = captor.firstValue
        assertThat(notification.extras.getBoolean(AuracastUtils.EXTRA_POSTED_BY_NFC)).isFalse()
    }

    @Test
    fun isNotificationPostedByNfc_returnsTrueWhenNfcExtraPresent() {
        val mockNotificationManager = mock<NotificationManager>()
        val mockNotification = mock<StatusBarNotification>()
        val notification =
            Notification().apply { extras.putBoolean(AuracastUtils.EXTRA_POSTED_BY_NFC, true) }
        doReturn(AuracastUtils.NOTIFICATION_ID).whenever(mockNotification).id
        doReturn(notification).whenever(mockNotification).notification
        doReturn(arrayOf(mockNotification)).whenever(mockNotificationManager).activeNotifications

        assertThat(AuracastUtils.isNotificationPostedByNfc(mockNotificationManager)).isTrue()
    }

    @Test
    fun isNotificationPostedByNfc_returnsFalseWhenNfcExtraFalseOrMissing() {
        val mockNotificationManager = mock<NotificationManager>()
        val mockNotification = mock<StatusBarNotification>()
        val notification = Notification()
        doReturn(AuracastUtils.NOTIFICATION_ID).whenever(mockNotification).id
        doReturn(notification).whenever(mockNotification).notification
        doReturn(arrayOf(mockNotification)).whenever(mockNotificationManager).activeNotifications

        assertThat(AuracastUtils.isNotificationPostedByNfc(mockNotificationManager)).isFalse()
    }

    @Test
    fun isNotificationPostedByNfc_returnsFalseWhenNotificationIdDifferent() {
        val mockNotificationManager = mock<NotificationManager>()
        val mockNotification = mock<StatusBarNotification>()
        val notification =
            Notification().apply { extras.putBoolean(AuracastUtils.EXTRA_POSTED_BY_NFC, true) }
        doReturn(9999).whenever(mockNotification).id
        doReturn(notification).whenever(mockNotification).notification
        doReturn(arrayOf(mockNotification)).whenever(mockNotificationManager).activeNotifications

        assertThat(AuracastUtils.isNotificationPostedByNfc(mockNotificationManager)).isFalse()
    }

    @Test
    fun isNotificationPostedByNfc_returnsFalseWhenNoActiveNotifications() {
        val mockNotificationManager = mock<NotificationManager>()
        doReturn(null).whenever(mockNotificationManager).activeNotifications

        assertThat(AuracastUtils.isNotificationPostedByNfc(mockNotificationManager)).isFalse()
    }
}
