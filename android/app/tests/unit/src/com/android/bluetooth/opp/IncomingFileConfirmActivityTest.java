/*
 * Copyright (C) 2025 The Android Open Source Project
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

package com.android.bluetooth.opp;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.scrollTo;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withText;

import static com.google.common.truth.Truth.assertThat;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.verify;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.platform.test.annotations.EnableFlags;
import android.platform.test.flag.junit.SetFlagsRule;
import android.view.KeyEvent;

import androidx.lifecycle.Lifecycle;
import androidx.test.core.app.ActivityScenario;
import androidx.test.platform.app.InstrumentationRegistry;

import com.android.bluetooth.BluetoothMethodProxy;
import com.android.bluetooth.R;
import com.android.bluetooth.flags.Flags;
import com.android.tests.bluetooth.BluetoothTestRunner;
import com.android.tests.bluetooth.MockitoRule;

import com.google.common.base.Objects;

import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.Spy;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

// Long class name cause problem with Junit4. It will raise java.lang.NoClassDefFoundError
/** Test cases for {@link BluetoothOppIncomingFileConfirmActivity}. */
@RunWith(BluetoothTestRunner.class)
public class IncomingFileConfirmActivityTest {
    @Rule public final MockitoRule mMockitoRule = new MockitoRule();
    @Rule public final SetFlagsRule mSetFlagsRule = new SetFlagsRule();

    @Spy BluetoothMethodProxy mBluetoothMethodProxy;

    @Mock Cursor mCursor;

    private static final Context sContext =
            InstrumentationRegistry.getInstrumentation().getContext();

    private List<BluetoothOppTestUtils.CursorMockData> mCursorMockDataList;
    private Intent mIntent;

    @BeforeClass
    public static void setUpClass() {
        BluetoothOppTestUtils.enableActivity(
                BluetoothOppIncomingFileConfirmActivity.class, true, sContext);
    }

    @AfterClass
    public static void tearDownClass() {
        BluetoothOppTestUtils.enableActivity(
                BluetoothOppIncomingFileConfirmActivity.class, false, sContext);
    }

    @Before
    public void setUp() throws Exception {
        mBluetoothMethodProxy = Mockito.spy(BluetoothMethodProxy.getInstance());
        BluetoothMethodProxy.setInstanceForTesting(mBluetoothMethodProxy);

        Uri dataUrl = Uri.parse("content://com.android.bluetooth.opp.test/random");

        mIntent = new Intent();
        mIntent.setClass(sContext, BluetoothOppIncomingFileConfirmActivity.class);
        mIntent.setData(dataUrl);

        doReturn(mCursor)
                .when(mBluetoothMethodProxy)
                .contentResolverQuery(any(), eq(dataUrl), eq(null), eq(null), eq(null), eq(null));

        doReturn(1)
                .when(mBluetoothMethodProxy)
                .contentResolverUpdate(any(), eq(dataUrl), any(), eq(null), eq(null));

        int idValue = 1234;
        Long timestampValue = 123456789L;
        String destinationValue = "AA:BB:CC:00:11:22";
        String fileTypeValue = "text/plain";

        mCursorMockDataList =
                new ArrayList<>(
                        List.of(
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.STATUS, 1, BluetoothShare.STATUS_PENDING),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.DIRECTION,
                                        2,
                                        BluetoothShare.DIRECTION_OUTBOUND),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.TOTAL_BYTES, 3, 100),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.CURRENT_BYTES, 4, 0),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare._ID, 0, idValue),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.MIMETYPE, 5, fileTypeValue),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.TIMESTAMP, 6, timestampValue),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.DESTINATION, 7, destinationValue),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare._DATA, 8, null),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.FILENAME_HINT, 9, null),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.URI, 10, "content://textfile.txt"),
                                new BluetoothOppTestUtils.CursorMockData(
                                        BluetoothShare.USER_CONFIRMATION,
                                        11,
                                        BluetoothShare.USER_CONFIRMATION_HANDOVER_CONFIRMED)));
    }

    @After
    public void tearDown() throws Exception {
        BluetoothMethodProxy.setInstanceForTesting(null);
    }

    @Test
    public void onCreate_clickConfirmCancel_saveUSER_CONFIRMATION_DENIED() {
        BluetoothOppTestUtils.setUpMockCursor(mCursor, mCursorMockDataList);

        try (ActivityScenario<BluetoothOppIncomingFileConfirmActivity> activityScenario =
                ActivityScenario.launch(mIntent)) {
            activityScenario.onActivity(activity -> {});
            onView(withText(R.string.incoming_file_confirm_cancel))
                    .inRoot(isDialog())
                    .check(matches(isDisplayed()))
                    .perform(scrollTo(), click());

            verify(mBluetoothMethodProxy)
                    .contentResolverUpdate(
                            any(),
                            any(),
                            argThat(
                                    argument ->
                                            Objects.equal(
                                                    BluetoothShare.USER_CONFIRMATION_DENIED,
                                                    argument.get(
                                                            BluetoothShare.USER_CONFIRMATION))),
                            nullable(String.class),
                            nullable(String[].class));
        }
    }

    @Test
    public void onCreate_clickConfirmOk_saveUSER_CONFIRMATION_CONFIRMED() {
        BluetoothOppTestUtils.setUpMockCursor(mCursor, mCursorMockDataList);

        try (ActivityScenario<BluetoothOppIncomingFileConfirmActivity> activityScenario =
                ActivityScenario.launch(mIntent)) {
            onView(withText(R.string.incoming_file_confirm_ok))
                    .inRoot(isDialog())
                    .check(matches(isDisplayed()))
                    .perform(scrollTo(), click());

            verify(mBluetoothMethodProxy)
                    .contentResolverUpdate(
                            any(),
                            any(),
                            argThat(
                                    argument ->
                                            Objects.equal(
                                                    BluetoothShare.USER_CONFIRMATION_CONFIRMED,
                                                    argument.get(
                                                            BluetoothShare.USER_CONFIRMATION))),
                            nullable(String.class),
                            nullable(String[].class));
        }
    }

    @Test
    public void onKeyDown() {
        BluetoothOppTestUtils.setUpMockCursor(mCursor, mCursorMockDataList);
        try (ActivityScenario<BluetoothOppIncomingFileConfirmActivity> activityScenario =
                ActivityScenario.launch(mIntent)) {
            AtomicBoolean atomicBoolean = new AtomicBoolean();
            activityScenario.onActivity(
                    activity -> {
                        var keyEvent = new KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_A);
                        atomicBoolean.set(activity.onKeyDown(KeyEvent.KEYCODE_A, keyEvent));
                    });

            assertThat(atomicBoolean.get()).isFalse();
            assertThat(activityScenario.getState()).isNotEqualTo(Lifecycle.State.DESTROYED);

            activityScenario.onActivity(
                    activity -> {
                        var keyEvent = new KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_BACK);
                        atomicBoolean.set(
                                activity.onKeyDown(KeyEvent.KEYCODE_BACK, keyEvent)
                                        && activity.isFinishing());
                    });

            assertThat(atomicBoolean.get()).isTrue();
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_OPP_FIX_STUCK_NOTIFICATION)
    public void onStatusChanged_finishesActivity() throws InterruptedException {
        // Initial state: PENDING
        mCursorMockDataList.removeIf(
                data -> data.mColumnName.equals(BluetoothShare.USER_CONFIRMATION));
        mCursorMockDataList.add(
                new BluetoothOppTestUtils.CursorMockData(
                        BluetoothShare.USER_CONFIRMATION,
                        11,
                        BluetoothShare.USER_CONFIRMATION_PENDING));
        BluetoothOppTestUtils.setUpMockCursor(mCursor, mCursorMockDataList);

        Context targetContext = InstrumentationRegistry.getInstrumentation().getTargetContext();
        Application app = (Application) targetContext.getApplicationContext();
        CountDownLatch incomingFileConfirmActivityDestroyedLatch = new CountDownLatch(1);
        Application.ActivityLifecycleCallbacks callbacks =
                new Application.ActivityLifecycleCallbacks() {
                    @Override
                    public void onActivityCreated(Activity a, Bundle b) {}

                    @Override
                    public void onActivityStarted(Activity a) {}

                    @Override
                    public void onActivityResumed(Activity a) {}

                    @Override
                    public void onActivityPaused(Activity a) {}

                    @Override
                    public void onActivityStopped(Activity a) {}

                    @Override
                    public void onActivitySaveInstanceState(Activity a, Bundle b) {}

                    @Override
                    public void onActivityDestroyed(Activity a) {
                        if (a instanceof BluetoothOppIncomingFileConfirmActivity) {
                            incomingFileConfirmActivityDestroyedLatch.countDown();
                        }
                    }
                };

        app.registerActivityLifecycleCallbacks(callbacks);

        try (ActivityScenario<BluetoothOppIncomingFileConfirmActivity> activityScenario =
                ActivityScenario.launch(mIntent)) {
            // Simulate status change to CONFIRMED (e.g. accepted from notification)
            mCursorMockDataList.removeIf(
                    data -> data.mColumnName.equals(BluetoothShare.USER_CONFIRMATION));
            mCursorMockDataList.add(
                    new BluetoothOppTestUtils.CursorMockData(
                            BluetoothShare.USER_CONFIRMATION,
                            11,
                            BluetoothShare.USER_CONFIRMATION_CONFIRMED));
            BluetoothOppTestUtils.setUpMockCursor(mCursor, mCursorMockDataList);

            // Trigger the observer manually
            sContext.getContentResolver().notifyChange(BluetoothShare.CONTENT_URI, null);

            // The activity should be finished.
            assertThat(incomingFileConfirmActivityDestroyedLatch.await(3, TimeUnit.SECONDS))
                    .isTrue();
        } finally {
            app.unregisterActivityLifecycleCallbacks(callbacks);
        }
    }
}
