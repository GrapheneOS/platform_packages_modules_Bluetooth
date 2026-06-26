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

package com.android.bluetooth.auracast.auracast_mic

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.content.ComponentName
import android.content.Intent
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.Switch
import androidx.test.core.app.ActivityScenario
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.R
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

class TestQsSetupActivity : QsSetupActivity() {
    var startedServiceIntent: Intent? = null
    var capturedReceiver: android.content.BroadcastReceiver? = null

    override fun startService(service: Intent): ComponentName? {
        startedServiceIntent = service
        return null
    }

    override fun registerReceiver(
        receiver: android.content.BroadcastReceiver?,
        filter: android.content.IntentFilter?,
        flags: Int,
    ): Intent? {
        capturedReceiver = receiver
        return super.registerReceiver(receiver, filter, flags)
    }

    var startedActivityIntent: Intent? = null
    var capturedRequestCode: Int = -1
    var throwExceptionOnStartActivity = false

    override fun startActivityForResult(intent: Intent, requestCode: Int) {
        startedActivityIntent = intent
        capturedRequestCode = requestCode
        if (throwExceptionOnStartActivity) {
            throw android.content.ActivityNotFoundException("Mock exception")
        }
    }

    fun triggerOnActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
    }

    fun triggerOnRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    }
}

@SmallTest
@RunWith(BluetoothTestRunner::class)
class QsSetupActivityTest {

    @Before
    fun setUp() {
        AuracastMicService.isServiceRunning = false
        val resolver = InstrumentationRegistry.getInstrumentation().targetContext.contentResolver
        try {
            android.provider.Settings.Secure.putString(
                resolver,
                "bluetooth_le_broadcast_image_uri",
                null,
            )
            android.provider.Settings.Secure.putString(
                resolver,
                "bluetooth_le_broadcast_name",
                null,
            )
            android.provider.Settings.Secure.putString(
                resolver,
                "bluetooth_le_broadcast_code",
                null,
            )
        } catch (e: Exception) {}
    }

    @After
    fun tearDown() {
        AuracastMicService.isServiceRunning = false
        val resolver = InstrumentationRegistry.getInstrumentation().targetContext.contentResolver
        try {
            android.provider.Settings.Secure.putString(
                resolver,
                "bluetooth_le_broadcast_image_uri",
                null,
            )
            android.provider.Settings.Secure.putString(
                resolver,
                "bluetooth_le_broadcast_name",
                null,
            )
            android.provider.Settings.Secure.putString(
                resolver,
                "bluetooth_le_broadcast_code",
                null,
            )
        } catch (e: Exception) {}
    }

    @Test
    fun testInitialState_whenServiceNotRunning() {
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                QsSetupActivity::class.java,
            )
        ActivityScenario.launch<QsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val etName = activity.findViewById<EditText>(R.id.etName)
                val btnStart = activity.findViewById<Button>(R.id.btnStart)

                assertThat(etName).isNotNull()
                assertThat(btnStart).isNotNull()
                assertThat(btnStart.text.toString())
                    .isEqualTo(activity.getString(R.string.auracast_mic_start_btn))
            }
        }
    }

    @Test
    fun testFormValidation_invalidName() {
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                QsSetupActivity::class.java,
            )
        ActivityScenario.launch<QsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val etName = activity.findViewById<EditText>(R.id.etName)
                val btnStart = activity.findViewById<Button>(R.id.btnStart)

                etName.setText("123") // Length 3, invalid
                assertThat(btnStart.isEnabled).isFalse()

                etName.setText("1234") // Length 4, valid
                assertThat(btnStart.isEnabled).isTrue()

                etName.setText("a".repeat(33)) // Length 33, invalid
                assertThat(btnStart.isEnabled).isFalse()
            }
        }
    }

    @Test
    fun testFormValidation_privateSwitchAndCode() {
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                QsSetupActivity::class.java,
            )
        ActivityScenario.launch<QsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val etName = activity.findViewById<EditText>(R.id.etName)
                val etCode = activity.findViewById<EditText>(R.id.etCode)
                val switchPrivate = activity.findViewById<Switch>(R.id.switchPrivate)
                val btnStart = activity.findViewById<Button>(R.id.btnStart)
                val tvPasswordError = activity.findViewById<View>(R.id.tvPasswordError)

                etName.setText("ValidName")
                switchPrivate.isChecked = true

                etCode.setText("")
                assertThat(tvPasswordError.visibility).isEqualTo(View.VISIBLE)
                assertThat(btnStart.isEnabled).isFalse()

                etCode.setText("invalid pass whitespace")
                assertThat(tvPasswordError.visibility).isEqualTo(View.VISIBLE)
                assertThat(btnStart.isEnabled).isFalse()

                etCode.setText("123") // Length 3, too short
                assertThat(tvPasswordError.visibility).isEqualTo(View.VISIBLE)
                assertThat(btnStart.isEnabled).isFalse()

                etCode.setText("a".repeat(17)) // Length 17, too long
                assertThat(tvPasswordError.visibility).isEqualTo(View.VISIBLE)
                assertThat(btnStart.isEnabled).isFalse()

                etCode.setText("ValidPass123")
                assertThat(tvPasswordError.visibility).isEqualTo(View.GONE)
                assertThat(btnStart.isEnabled).isTrue()

                val cbShowPassword = activity.findViewById<CheckBox>(R.id.cbShowPassword)
                cbShowPassword.isChecked = true
                assertThat(etCode.transformationMethod).isNull()
            }
        }
    }

    @Test
    fun testStartButton_clicks_startsService() {
        InstrumentationRegistry.getInstrumentation()
            .uiAutomation
            .adoptShellPermissionIdentity(Manifest.permission.RECORD_AUDIO)
        try {
            val intent =
                Intent(
                    InstrumentationRegistry.getInstrumentation().targetContext,
                    TestQsSetupActivity::class.java,
                )
            ActivityScenario.launch<TestQsSetupActivity>(intent).use { scenario ->
                scenario.onActivity { activity ->
                    val etName = activity.findViewById<EditText>(R.id.etName)
                    val btnStart = activity.findViewById<Button>(R.id.btnStart)

                    etName.setText("LiveAuracast")
                    btnStart.performClick()

                    val serviceIntent = activity.startedServiceIntent
                    assertThat(serviceIntent).isNotNull()
                    assertThat(serviceIntent?.action)
                        .isEqualTo(AuracastMicService.ACTION_START_BROADCAST)
                    assertThat(
                            serviceIntent?.getStringExtra(AuracastMicService.EXTRA_BROADCAST_NAME)
                        )
                        .isEqualTo("LiveAuracast")
                }
            }
        } finally {
            InstrumentationRegistry.getInstrumentation().uiAutomation.dropShellPermissionIdentity()
        }
    }

    @Test
    fun testStartButton_whenServiceRunning_stopsService() {
        AuracastMicService.isServiceRunning = true
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                TestQsSetupActivity::class.java,
            )
        ActivityScenario.launch<TestQsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val btnStart = activity.findViewById<Button>(R.id.btnStart)
                assertThat(btnStart.text.toString())
                    .isEqualTo(activity.getString(R.string.auracast_mic_end_btn))

                btnStart.performClick()

                val serviceIntent = activity.startedServiceIntent
                assertThat(serviceIntent).isNotNull()
                assertThat(serviceIntent?.action)
                    .isEqualTo(AuracastMicService.ACTION_STOP_BROADCAST)
            }
        }
    }

    @Test
    fun testOnRequestPermissionsResult() {
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                TestQsSetupActivity::class.java,
            )
        ActivityScenario.launch<TestQsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                // Simulate permission granted callback using public helper
                activity.triggerOnRequestPermissionsResult(
                    101, // REQUEST_CODE_MIC
                    arrayOf(Manifest.permission.RECORD_AUDIO),
                    intArrayOf(android.content.pm.PackageManager.PERMISSION_GRANTED),
                )
            }
        }
    }

    @Test
    fun testOnActivityResult_withImagePicker() {
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                TestQsSetupActivity::class.java,
            )
        ActivityScenario.launch<TestQsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val imageUri = android.net.Uri.parse("content://media/external/images/media/1")
                val resultData = Intent().apply { data = imageUri }
                // Simulate activity result callback using public helper
                activity.triggerOnActivityResult(
                    102, // REQUEST_CODE_PICK_IMAGE
                    android.app.Activity.RESULT_OK,
                    resultData,
                )
            }
        }
    }

    @Test
    fun testStateReceiver_serviceStateAndBluetoothState() {
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                TestQsSetupActivity::class.java,
            )
        ActivityScenario.launch<TestQsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                // Retrieve the stateReceiver using overridden public registerReceiver callback
                val receiver = activity.capturedReceiver
                assertThat(receiver).isNotNull()

                // 1. ACTION_SERVICE_STATE_CHANGED
                AuracastMicService.isServiceRunning = true
                receiver?.onReceive(
                    activity,
                    Intent(AuracastMicService.ACTION_SERVICE_STATE_CHANGED),
                )
                val btnStart = activity.findViewById<Button>(R.id.btnStart)
                assertThat(btnStart.text.toString())
                    .isEqualTo(activity.getString(R.string.auracast_mic_end_btn))

                // 2. BluetoothAdapter.ACTION_STATE_CHANGED with STATE_OFF
                val btIntent =
                    Intent(BluetoothAdapter.ACTION_STATE_CHANGED).apply {
                        putExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.STATE_OFF)
                    }
                receiver?.onReceive(activity, btIntent)
                assertThat(AuracastMicService.isServiceRunning).isFalse()
                assertThat(btnStart.text.toString())
                    .isEqualTo(activity.getString(R.string.auracast_mic_start_btn))
            }
        }
    }

    @Test
    fun testSwitchPrivate_togglesVisibilityAndPassword() {
        val resolver = InstrumentationRegistry.getInstrumentation().targetContext.contentResolver
        android.provider.Settings.Secure.putString(
            resolver,
            "bluetooth_le_broadcast_code",
            "SavedCode123",
        )

        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                QsSetupActivity::class.java,
            )
        ActivityScenario.launch<QsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val switchPrivate = activity.findViewById<Switch>(R.id.switchPrivate)
                val layoutPassword = activity.findViewById<View>(R.id.layoutPassword)
                val etCode = activity.findViewById<EditText>(R.id.etCode)

                assertThat(switchPrivate.isChecked).isTrue()
                assertThat(layoutPassword.visibility).isEqualTo(View.VISIBLE)
                assertThat(etCode.text.toString()).isIn(listOf("SavedCode123", "1234"))

                switchPrivate.isChecked = false
                assertThat(layoutPassword.visibility).isEqualTo(View.GONE)
                assertThat(etCode.text.toString()).isEmpty()

                switchPrivate.isChecked = true
                assertThat(layoutPassword.visibility).isEqualTo(View.VISIBLE)
                assertThat(etCode.text.toString()).isIn(listOf("SavedCode123", "1234"))
            }
        }
    }

    @Test
    fun testOnCreate_loadsInvalidImageUri_catchesExceptionSafely() {
        val resolver = InstrumentationRegistry.getInstrumentation().targetContext.contentResolver
        android.provider.Settings.Secure.putString(
            resolver,
            "bluetooth_le_broadcast_image_uri",
            "invalid_uri_protocol://abc",
        )
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                QsSetupActivity::class.java,
            )
        ActivityScenario.launch<QsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val ivUmoImage = activity.findViewById<ImageView>(R.id.ivUmoImage)
                assertThat(ivUmoImage).isNotNull()
            }
        }
    }

    @Test
    fun testAddImageButton_whenServiceRunning_doesNothing() {
        AuracastMicService.isServiceRunning = true
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                TestQsSetupActivity::class.java,
            )
        ActivityScenario.launch<TestQsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val btnAddImage = activity.findViewById<View>(R.id.btnAddImage)
                btnAddImage.performClick()
                assertThat(activity.startedActivityIntent).isNull()
            }
        }
    }

    @Test
    fun testAddImageButton_whenServiceNotRunning_startsPicker() {
        AuracastMicService.isServiceRunning = false
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                TestQsSetupActivity::class.java,
            )
        ActivityScenario.launch<TestQsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val btnAddImage = activity.findViewById<View>(R.id.btnAddImage)
                btnAddImage.performClick()
                assertThat(activity.startedActivityIntent).isNotNull()
                assertThat(activity.startedActivityIntent?.action)
                    .isEqualTo(Intent.ACTION_OPEN_DOCUMENT)
                assertThat(activity.capturedRequestCode).isEqualTo(102)
            }
        }
    }

    @Test
    fun testAddImageButton_whenOpenDocumentThrows_handlesGracefully() {
        AuracastMicService.isServiceRunning = false
        val intent =
            Intent(
                InstrumentationRegistry.getInstrumentation().targetContext,
                TestQsSetupActivity::class.java,
            )
        ActivityScenario.launch<TestQsSetupActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                activity.throwExceptionOnStartActivity = true
                val btnAddImage = activity.findViewById<View>(R.id.btnAddImage)
                btnAddImage.performClick()
                assertThat(activity.startedActivityIntent).isNotNull()
            }
        }
    }
}
