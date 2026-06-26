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
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.media.AudioManager
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.util.Log
import android.view.View
import android.view.Window
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.Switch
import android.widget.Toast
import androidx.annotation.ColorInt
import com.android.bluetooth.R
import kotlin.time.Duration.Companion.seconds

open class QsSetupActivity : Activity() {

    private var stateReceiver: android.content.BroadcastReceiver? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Log.i(TAG, "onCreate")

        // Remove title bar if any, make window float like a dialog
        requestWindowFeature(Window.FEATURE_NO_TITLE)
        setContentView(R.layout.activity_auracast_mic_setup)
        setFinishOnTouchOutside(true)

        val etName = findViewById<EditText>(R.id.etName)
        val etCode = findViewById<EditText>(R.id.etCode)
        val btnStart = findViewById<Button>(R.id.btnStart)
        val btnMute = findViewById<Button>(R.id.btnMute)
        val switchPrivate = findViewById<Switch>(R.id.switchPrivate)
        val layoutPassword = findViewById<View>(R.id.layoutPassword)
        val tvPasswordError = findViewById<View>(R.id.tvPasswordError)
        val ivUmoImage = findViewById<ImageView>(R.id.ivUmoImage)
        val btnAddImage = findViewById<View>(R.id.btnAddImage)
        val ivClearName = findViewById<View>(R.id.ivClearName)
        val ivClearCode = findViewById<View>(R.id.ivClearCode)

        val dialogRoot = findViewById<View>(R.id.dialogRoot)
        dialogRoot?.applyShapeBackground(getThemeColor(android.R.attr.colorBackground), 28f)
        ivUmoImage.applyShapeBackground(getThemeColor(android.R.attr.colorButtonNormal), 16f)
        btnAddImage.applyShapeBackground(
            Color.TRANSPARENT,
            8f,
            1f,
            getThemeColor(android.R.attr.textColorSecondary),
        )
        etName.applyShapeBackground(
            getThemeColor(android.R.attr.colorBackground),
            12f,
            1f,
            getThemeColor(android.R.attr.textColorSecondary),
        )
        etCode.applyShapeBackground(
            getThemeColor(android.R.attr.colorBackground),
            12f,
            1f,
            getThemeColor(android.R.attr.textColorSecondary),
        )
        btnStart.applyShapeBackground(getThemeColor(android.R.attr.colorAccent), 20f)
        btnMute?.applyShapeBackground(getThemeColor(android.R.attr.colorAccent), 20f)

        ivClearName?.setOnClickListener { etName.setText("") }
        ivClearCode?.setOnClickListener { etCode.setText("") }

        btnMute?.setOnClickListener {
            Log.d(TAG, "btnMute clicked")
            val toggleIntent =
                Intent(this, AuracastMicService::class.java).apply {
                    action = AuracastMicService.ACTION_TOGGLE_MUTE
                }
            startService(toggleIntent)
        }

        ivUmoImage.clipToOutline = true

        val audioManager = getSystemService(AudioManager::class.java)
        val allDevices = audioManager?.getDevices(AudioManager.GET_DEVICES_INPUTS) ?: emptyArray()

        // Filter out only TYPE_BUILTIN_MIC and wired accessories
        // (TYPE_WIRED_HEADSET, TYPE_WIRED_HEADPHONES, TYPE_USB_HEADSET)
        val filteredDevices = allDevices.filter { info ->
            info.type == android.media.AudioDeviceInfo.TYPE_BUILTIN_MIC ||
                info.type == android.media.AudioDeviceInfo.TYPE_WIRED_HEADSET ||
                info.type == android.media.AudioDeviceInfo.TYPE_WIRED_HEADPHONES ||
                info.type == android.media.AudioDeviceInfo.TYPE_USB_HEADSET
        }

        // Check if we have any wired microphone connected
        val wiredDevice = filteredDevices.firstOrNull { info ->
            info.type == android.media.AudioDeviceInfo.TYPE_WIRED_HEADSET ||
                info.type == android.media.AudioDeviceInfo.TYPE_WIRED_HEADPHONES ||
                info.type == android.media.AudioDeviceInfo.TYPE_USB_HEADSET
        }

        val targetDevice =
            if (wiredDevice != null) {
                Log.i(TAG, "Wired mic detected, selecting exclusively: ID: ${wiredDevice.id}")
                wiredDevice
            } else {
                val builtinMic = filteredDevices.firstOrNull {
                    it.type == android.media.AudioDeviceInfo.TYPE_BUILTIN_MIC
                }
                Log.i(
                    TAG,
                    "No wired mic detected, falling back to built-in mic: ID: ${builtinMic?.id}",
                )
                builtinMic
            }

        val isActive = AuracastMicService.isServiceRunning

        val secureImageUri =
            try {
                android.provider.Settings.Secure.getString(
                    contentResolver,
                    "bluetooth_le_broadcast_image_uri",
                )
            } catch (e: Exception) {
                null
            }
        if (!secureImageUri.isNullOrEmpty()) {
            try {
                ivUmoImage.setImageURI(android.net.Uri.parse(secureImageUri))
            } catch (e: Exception) {
                Log.w(TAG, "Failed to load secure image uri", e)
            }
        }

        btnAddImage.setOnClickListener {
            if (AuracastMicService.isServiceRunning) return@setOnClickListener
            Log.d(TAG, "btnAddImage clicked")
            try {
                val intent =
                    Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                        type = "image/*"
                        addCategory(Intent.CATEGORY_OPENABLE)
                    }
                startActivityForResult(intent, REQUEST_CODE_PICK_IMAGE)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to start image picker", e)
                Toast.makeText(
                        this,
                        getString(R.string.auracast_mic_add_image_error),
                        Toast.LENGTH_SHORT,
                    )
                    .show()
            }
        }

        val secureName =
            try {
                android.provider.Settings.Secure.getString(
                    contentResolver,
                    "bluetooth_le_broadcast_name",
                )
            } catch (e: Exception) {
                null
            }
        val cleanName =
            if (!secureName.isNullOrEmpty()) {
                secureName
            } else {
                getString(R.string.auracast_mic_default_broadcast_name)
            }

        val secureCode =
            try {
                android.provider.Settings.Secure.getString(
                    contentResolver,
                    "bluetooth_le_broadcast_code",
                )
            } catch (e: Exception) {
                null
            }
        val cleanCode = if (secureCode == null) etCode.text.toString() else secureCode
        val isEncrypted = cleanCode.isNotEmpty()

        etName.setText(cleanName)
        switchPrivate.isChecked = isEncrypted
        if (isEncrypted) {
            layoutPassword.visibility = View.VISIBLE
            etCode.setText(cleanCode)
        } else {
            layoutPassword.visibility = View.GONE
            etCode.setText("")
        }

        etName.isEnabled = !isActive
        etCode.isEnabled = !isActive
        switchPrivate.isEnabled = !isActive
        btnAddImage.isEnabled = !isActive
        btnAddImage.alpha = if (!isActive) 1.0f else 0.5f

        if (isActive) {
            btnStart.text = getString(R.string.auracast_mic_end_btn)
            btnMute?.visibility = View.VISIBLE
            btnMute?.text =
                if (AuracastMicService.isMuted) getString(R.string.auracast_mic_unmute_btn)
                else getString(R.string.auracast_mic_mute_btn)
        } else {
            btnStart.text = getString(R.string.auracast_mic_start_btn)
            btnStart.backgroundTintList = null
            btnMute?.visibility = View.GONE
        }

        val textWatcher =
            object : TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?,
                    start: Int,
                    count: Int,
                    after: Int,
                ) {}

                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}

                override fun afterTextChanged(s: Editable?) {
                    validateForm(etName, etCode, switchPrivate, btnStart, tvPasswordError)
                    val ivClearName = findViewById<View>(R.id.ivClearName)
                    val ivClearCode = findViewById<View>(R.id.ivClearCode)
                    ivClearName?.visibility =
                        if (AuracastMicService.isServiceRunning || etName.text.isEmpty()) View.GONE
                        else View.VISIBLE
                    ivClearCode?.visibility =
                        if (
                            AuracastMicService.isServiceRunning ||
                                etCode.text.isEmpty() ||
                                !switchPrivate.isChecked
                        )
                            View.GONE
                        else View.VISIBLE
                }
            }
        etName.addTextChangedListener(textWatcher)
        etCode.addTextChangedListener(textWatcher)

        val imm = getSystemService(android.view.inputmethod.InputMethodManager::class.java)

        switchPrivate.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked) {
                layoutPassword.visibility = View.VISIBLE
                val savedCode =
                    try {
                        android.provider.Settings.Secure.getString(
                            contentResolver,
                            "bluetooth_le_broadcast_code",
                        )
                    } catch (e: Exception) {
                        null
                    }
                val codeToSet =
                    if (!savedCode.isNullOrEmpty()) savedCode
                    else getString(R.string.auracast_mic_default_password)
                etCode.setText(codeToSet)
                etCode.setSelection(etCode.text.length)
            } else {
                layoutPassword.visibility = View.GONE
                etCode.setText("")
                imm?.hideSoftInputFromWindow(etCode.windowToken, 0)
            }
            validateForm(etName, etCode, switchPrivate, btnStart, tvPasswordError)
            val ivClearCode = findViewById<View>(R.id.ivClearCode)
            ivClearCode?.visibility =
                if (AuracastMicService.isServiceRunning || etCode.text.isEmpty() || !isChecked)
                    View.GONE
                else View.VISIBLE
        }

        // Initial validation
        validateForm(etName, etCode, switchPrivate, btnStart, tvPasswordError)
        ivClearName?.visibility = if (isActive || etName.text.isEmpty()) View.GONE else View.VISIBLE
        ivClearCode?.visibility =
            if (isActive || etCode.text.isEmpty() || !switchPrivate.isChecked) View.GONE
            else View.VISIBLE

        val cbShowPassword = findViewById<CheckBox>(R.id.cbShowPassword)
        cbShowPassword.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked) {
                etCode.transformationMethod = null
            } else {
                etCode.transformationMethod =
                    android.text.method.PasswordTransformationMethod.getInstance()
            }
            etCode.setSelection(etCode.text.length)
        }
        cbShowPassword.isEnabled = !isActive

        stateReceiver =
            object : android.content.BroadcastReceiver() {
                override fun onReceive(context: android.content.Context?, intent: Intent?) {
                    val action = intent?.action
                    if (action == AuracastMicService.ACTION_SERVICE_STATE_CHANGED) {
                        Log.i(TAG, "Received SERVICE_STATE_CHANGED broadcast, synchronizing UI...")
                        val active = AuracastMicService.isServiceRunning
                        etName.isEnabled = !active
                        etCode.isEnabled = !active
                        switchPrivate.isEnabled = !active
                        cbShowPassword.isEnabled = !active
                        val btnAddImage = findViewById<View>(R.id.btnAddImage)
                        btnAddImage?.isEnabled = !active
                        btnAddImage?.alpha = if (!active) 1.0f else 0.5f
                        val btnMute = findViewById<Button>(R.id.btnMute)
                        if (active) {
                            btnStart.text = getString(R.string.auracast_mic_end_btn)
                            btnMute?.visibility = View.VISIBLE
                            btnMute?.text =
                                if (AuracastMicService.isMuted)
                                    getString(R.string.auracast_mic_unmute_btn)
                                else getString(R.string.auracast_mic_mute_btn)
                        } else {
                            btnStart.text = getString(R.string.auracast_mic_start_btn)
                            btnStart.backgroundTintList = null
                            btnMute?.visibility = View.GONE
                        }
                        validateForm(etName, etCode, switchPrivate, btnStart, tvPasswordError)
                        val ivClearName = findViewById<View>(R.id.ivClearName)
                        val ivClearCode = findViewById<View>(R.id.ivClearCode)
                        ivClearName?.visibility =
                            if (active || etName.text.isEmpty()) View.GONE else View.VISIBLE
                        ivClearCode?.visibility =
                            if (active || etCode.text.isEmpty() || !switchPrivate.isChecked)
                                View.GONE
                            else View.VISIBLE
                    } else if (action == android.bluetooth.BluetoothAdapter.ACTION_STATE_CHANGED) {
                        val state =
                            intent.getIntExtra(android.bluetooth.BluetoothAdapter.EXTRA_STATE, -1)
                        if (
                            state == android.bluetooth.BluetoothAdapter.STATE_TURNING_OFF ||
                                state == android.bluetooth.BluetoothAdapter.STATE_OFF
                        ) {
                            Log.i(TAG, "Bluetooth turning off detected, resetting UI to start")
                            AuracastMicService.isServiceRunning = false
                            etName.isEnabled = true
                            etCode.isEnabled = true
                            switchPrivate.isEnabled = true
                            cbShowPassword.isEnabled = true
                            val btnAddImage = findViewById<View>(R.id.btnAddImage)
                            btnAddImage?.isEnabled = true
                            btnAddImage?.alpha = 1.0f
                            btnStart.text = getString(R.string.auracast_mic_start_btn)
                            btnStart.backgroundTintList = null
                            val btnMute = findViewById<Button>(R.id.btnMute)
                            btnMute?.visibility = View.GONE
                            validateForm(etName, etCode, switchPrivate, btnStart, tvPasswordError)
                            val ivClearName = findViewById<View>(R.id.ivClearName)
                            val ivClearCode = findViewById<View>(R.id.ivClearCode)
                            ivClearName?.visibility =
                                if (etName.text.isEmpty()) View.GONE else View.VISIBLE
                            ivClearCode?.visibility =
                                if (etCode.text.isEmpty() || !switchPrivate.isChecked) View.GONE
                                else View.VISIBLE
                        }
                    }
                }
            }
        val filter =
            android.content.IntentFilter().apply {
                addAction(AuracastMicService.ACTION_SERVICE_STATE_CHANGED)
                addAction(android.bluetooth.BluetoothAdapter.ACTION_STATE_CHANGED)
            }
        registerReceiver(stateReceiver, filter, android.content.Context.RECEIVER_NOT_EXPORTED)

        btnStart.setOnClickListener {
            Log.i(
                TAG,
                "btnStart clicked: isMicServiceActive=${AuracastMicService.isServiceRunning}",
            )
            // Debounce locking mechanism: disable button immediately upon click
            // to prevent rapid multi-tap race conditions
            btnStart.isEnabled = false
            btnStart.alpha = 0.5f
            btnStart.postDelayed(
                { validateForm(etName, etCode, switchPrivate, btnStart, tvPasswordError) },
                1.5.seconds.inWholeMilliseconds,
            )

            if (AuracastMicService.isServiceRunning) {
                Log.i(
                    TAG,
                    "Stopping Broadcast via dialog, waiting for SERVICE_STATE_CHANGED broadcast...",
                )
                val stopIntent =
                    Intent(this, AuracastMicService::class.java).apply {
                        action = AuracastMicService.ACTION_STOP_BROADCAST
                    }
                startService(stopIntent)
                return@setOnClickListener
            }

            val name = etName.text.toString().trim()
            val code = if (switchPrivate.isChecked) etCode.text.toString().trim() else ""

            val broadcastName = name

            if (
                checkSelfPermission(Manifest.permission.RECORD_AUDIO) !=
                    PackageManager.PERMISSION_GRANTED
            ) {
                Log.i(TAG, "Requesting RECORD_AUDIO permission")
                validateForm(etName, etCode, switchPrivate, btnStart, tvPasswordError)
                requestPermissions(arrayOf(Manifest.permission.RECORD_AUDIO), REQUEST_CODE_MIC)
                return@setOnClickListener
            }

            Log.i(
                TAG,
                "Starting AuracastMicService name=$broadcastName, hasCode=${code.isNotEmpty()}",
            )

            val serviceIntent =
                Intent(this, AuracastMicService::class.java).apply {
                    action = AuracastMicService.ACTION_START_BROADCAST
                    putExtra(AuracastMicService.EXTRA_BROADCAST_NAME, broadcastName)
                    if (code.isNotEmpty()) {
                        putExtra(AuracastMicService.EXTRA_BROADCAST_CODE, code)
                    }

                    val selectedDeviceId = targetDevice?.id ?: 0
                    val isBuiltIn =
                        targetDevice?.type == android.media.AudioDeviceInfo.TYPE_BUILTIN_MIC
                    val cleanMicName =
                        if (isBuiltIn) {
                            getString(R.string.auracast_mic_default_built_in_mic_name)
                        } else {
                            targetDevice?.productName?.toString()
                                ?: getString(R.string.auracast_mic_default_wired_mic_name)
                        }
                    Log.i(
                        TAG,
                        "Exclusively bundle target mic ID: $selectedDeviceId, Name: $cleanMicName",
                    )
                    putExtra(AuracastMicService.EXTRA_MIC_DEVICE_ID, selectedDeviceId)
                    putExtra(AuracastMicService.EXTRA_MIC_DEVICE_NAME, cleanMicName)
                }

            try {
                android.provider.Settings.Secure.putString(
                    contentResolver,
                    "bluetooth_le_broadcast_name",
                    broadcastName,
                )
                android.provider.Settings.Secure.putString(
                    contentResolver,
                    "bluetooth_le_broadcast_code",
                    code,
                )
                Log.i(
                    TAG,
                    "Successfully synchronized broadcast name and code back to Settings.Secure",
                )
            } catch (e: Exception) {
                Log.w(TAG, "Failed to write secure settings", e)
            }

            startService(serviceIntent)
            Log.i(TAG, "Start intent sent, waiting for SERVICE_STATE_CHANGED broadcast...")
        }
    }

    private fun validateForm(
        etName: EditText,
        etCode: EditText,
        switchPrivate: Switch,
        btnStart: Button,
        tvPasswordError: View,
    ) {
        if (AuracastMicService.isServiceRunning) {
            btnStart.isEnabled = true
            btnStart.alpha = 1.0f
            tvPasswordError.visibility = View.GONE
            return
        }

        val name = etName.text.toString().trim()
        val isValidName = name.length in 4..32

        if (!switchPrivate.isChecked) {
            tvPasswordError.visibility = View.GONE
            btnStart.isEnabled = isValidName
            btnStart.alpha = if (btnStart.isEnabled) 1.0f else 0.5f
        } else {
            val code = etCode.text.toString()
            val codeBytes = code.toByteArray(Charsets.UTF_8)
            // Must contain 4-16 characters
            // and use only letters, numbers and symbols (no whitespace or control chars)
            val isValidPassword =
                code.matches(Regex("^[\\p{L}\\p{N}\\p{P}\\p{S}]+$")) && (codeBytes.size in 4..16)
            if (code.isEmpty()) {
                tvPasswordError.visibility = View.VISIBLE
                btnStart.isEnabled = false
            } else if (!isValidPassword) {
                tvPasswordError.visibility = View.VISIBLE
                btnStart.isEnabled = false
            } else {
                tvPasswordError.visibility = View.GONE
                btnStart.isEnabled = isValidName
            }
            btnStart.alpha = if (btnStart.isEnabled) 1.0f else 0.5f
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQUEST_CODE_MIC) {
            if (grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                val btnStart = findViewById<Button>(R.id.btnStart)
                btnStart.isEnabled = true
                btnStart.performClick()
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_CODE_PICK_IMAGE || resultCode != Activity.RESULT_OK) return

        data?.data?.let { uri ->
            Log.d(TAG, "Selected image uri: $uri")
            try {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            } catch (e: Exception) {
                Log.w(TAG, "takePersistableUriPermission not applicable", e)
            }
            findViewById<ImageView>(R.id.ivUmoImage)?.setImageURI(uri)
            try {
                android.provider.Settings.Secure.putString(
                    contentResolver,
                    "bluetooth_le_broadcast_image_uri",
                    uri.toString(),
                )
            } catch (e: Exception) {
                Log.w(TAG, "Failed to save secure image uri", e)
            }
        }
    }

    override fun onDestroy() {
        stateReceiver?.let { unregisterReceiver(it) }
        super.onDestroy()
        Log.i(TAG, "onDestroy")
    }

    companion object {
        private const val TAG = "QsSetupActivity"
        private const val REQUEST_CODE_MIC = 101
        private const val REQUEST_CODE_PICK_IMAGE = 102
    }
}

fun android.content.Context.getThemeColor(attribute: Int): Int {
    val a = obtainStyledAttributes(intArrayOf(attribute))
    val color = a.getColor(0, android.graphics.Color.TRANSPARENT)
    a.recycle()
    return color
}

fun View.applyShapeBackground(
    @ColorInt solidColor: Int,
    cornerRadiusDp: Float,
    strokeWidthDp: Float = 0f,
    @ColorInt strokeColor: Int = android.graphics.Color.TRANSPARENT,
) {
    val density = resources.displayMetrics.density
    background =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            setColor(solidColor)
            cornerRadius = cornerRadiusDp * density
            if (strokeWidthDp > 0f) {
                setStroke((strokeWidthDp * density).toInt(), strokeColor)
            }
        }
}
