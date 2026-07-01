/*
 * Copyright 2026 The Android Open Source Project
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

package com.android.bluetooth.leaudio

import android.animation.ObjectAnimator
import android.bluetooth.BluetoothDevice
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.floatingactionbutton.FloatingActionButton

abstract class BaseRoleFragment : Fragment() {
    protected lateinit var leAudioViewModel: LeAudioViewModel
    protected lateinit var recyclerViewAdapter: LeAudioRecycleViewAdapter

    protected abstract fun getRole(): LeAudioRecycleViewAdapter.Role

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View? {
        return inflater.inflate(R.layout.role_fragment, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        leAudioViewModel = ViewModelProvider(requireActivity()).get(LeAudioViewModel::class.java)

        setupRecyclerViewAdapter(view)
        setupViewModelObservers()
        setupGlobalMediaPlayer(view)

        val propertyCard = view.findViewById<View>(R.id.property_flipper_card)
        if (getRole() == LeAudioRecycleViewAdapter.Role.PERIPHERAL) {
            propertyCard?.visibility = View.VISIBLE
            setupPropertyFlipper(view)
        } else {
            propertyCard?.visibility = View.GONE
        }

        val fab = view.findViewById<FloatingActionButton>(R.id.fab)
        fab.setOnClickListener {
            leAudioViewModel.queryDevices()
            ObjectAnimator.ofFloat(fab, "rotation", 0f, 360f).setDuration(500).start()
        }
    }

    private fun setupGlobalMediaPlayer(view: View) {
        if (getRole() != LeAudioRecycleViewAdapter.Role.PERIPHERAL) {
            return
        }

        val mediaPlayerLayout = view.findViewById<View>(R.id.global_media_player) ?: return
        mediaPlayerLayout.visibility = View.VISIBLE

        val mediaTrackTitle =
            mediaPlayerLayout.findViewById<android.widget.TextView>(R.id.media_track_title)
        val mediaTrackArtist =
            mediaPlayerLayout.findViewById<android.widget.TextView>(R.id.media_track_artist)
        val mediaPlaybackStatus =
            mediaPlayerLayout.findViewById<android.widget.TextView>(R.id.media_playback_status)
        val btnMediaPrev =
            mediaPlayerLayout.findViewById<android.widget.Button>(R.id.btn_media_prev)
        val btnMediaPlayPause =
            mediaPlayerLayout.findViewById<android.widget.Button>(R.id.btn_media_play_pause)
        val btnMediaStop =
            mediaPlayerLayout.findViewById<android.widget.Button>(R.id.btn_media_stop)
        val btnMediaNext =
            mediaPlayerLayout.findViewById<android.widget.Button>(R.id.btn_media_next)

        leAudioViewModel.mediaTrackTitle.observe(viewLifecycleOwner) { title ->
            mediaTrackTitle?.text = title
        }
        leAudioViewModel.mediaTrackArtist.observe(viewLifecycleOwner) { artist ->
            mediaTrackArtist?.text = artist
        }
        leAudioViewModel.mediaPlaybackStatus.observe(viewLifecycleOwner) { status ->
            mediaPlaybackStatus?.text = status
            if (btnMediaPlayPause != null) {
                if (status == "Playing") {
                    btnMediaPlayPause.text = "⏸"
                } else {
                    btnMediaPlayPause.text = "▶"
                }
            }
        }

        btnMediaPlayPause?.setOnClickListener {
            val isPlaying = leAudioViewModel.mediaPlaybackStatus.value == "Playing"
            if (isPlaying) {
                leAudioViewModel.mediaPause()
            } else {
                leAudioViewModel.mediaPlay()
            }
        }
        btnMediaStop?.setOnClickListener { leAudioViewModel.mediaStop() }
        btnMediaPrev?.setOnClickListener { leAudioViewModel.mediaPrev() }
        btnMediaNext?.setOnClickListener { leAudioViewModel.mediaNext() }
    }

    internal fun setupRecyclerViewAdapter(view: View) {
        recyclerViewAdapter =
            LeAudioRecycleViewAdapter(requireActivity() as AppCompatActivity, getRole())

        // Set listeners
        setupViewsProfileUiEventListeners()

        // Generic stuff
        val recyclerView = view.findViewById<RecyclerView>(R.id.recycler_view)
        recyclerView.layoutManager = LinearLayoutManager(context)
        recyclerView.adapter = recyclerViewAdapter
        recyclerView.setHasFixedSize(true)
    }

    private fun setupViewsProfileUiEventListeners() {
        recyclerViewAdapter.setOnLeAudioPeripheralInteractionListener(
            object : LeAudioRecycleViewAdapter.OnLeAudioPeripheralInteractionListener {
                override fun onStreamTypeToggled(
                    device: LeAudioDeviceStateWrapper,
                    streamType: Int,
                    enabled: Boolean,
                ) {
                    leAudioViewModel.setPeripheralStreamTypesEnabled(
                        device.device,
                        streamType,
                        enabled,
                    )
                }

                override fun onGetEnabledStreamTypesClicked(device: LeAudioDeviceStateWrapper) {
                    leAudioViewModel.getPeripheralEnabledStreamTypes(device.device)
                }

                override fun onDirectedAdvTargetToggled(
                    device: LeAudioDeviceStateWrapper,
                    isSelected: Boolean,
                ) {
                    leAudioViewModel.setDirectedAdvTarget(device, isSelected)
                }
            }
        )

        recyclerViewAdapter.setOnLeAudioInteractionListener(
            object : LeAudioRecycleViewAdapter.OnLeAudioInteractionListener {
                override fun onConnectClick(leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper) {
                    Toast.makeText(
                            context,
                            "Connecting Le Audio to " + leAudioDeviceStateWrapper.device.toString(),
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                    leAudioViewModel.connectLeAudio(leAudioDeviceStateWrapper.device, true)
                }

                override fun onDisconnectClick(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper
                ) {
                    Toast.makeText(
                            context,
                            "Disconnecting Le Audio from " +
                                leAudioDeviceStateWrapper.device.toString(),
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                    leAudioViewModel.connectLeAudio(leAudioDeviceStateWrapper.device, false)
                }

                override fun onStreamActionClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    groupId: Int?,
                    contentType: Int?,
                    action: Int?,
                ) {
                    leAudioViewModel.streamAction(groupId, action ?: 0, contentType)
                }

                override fun onGroupSetClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    groupId: Int?,
                ) {
                    leAudioViewModel.groupSet(leAudioDeviceStateWrapper.device, groupId)
                }

                override fun onGroupUnsetClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    groupId: Int?,
                ) {
                    leAudioViewModel.groupUnset(leAudioDeviceStateWrapper.device, groupId)
                }

                override fun onGroupDestroyClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    groupId: Int?,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onGroupSetLockClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    groupId: Int?,
                    lock: Boolean,
                ) {
                    leAudioViewModel.groupSetLock(groupId, lock)
                }

                override fun onMicrophoneMuteChanged(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    mute: Boolean,
                    isFromUser: Boolean,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }
            }
        )

        recyclerViewAdapter.setOnVolumeControlInteractionListener(
            object : LeAudioRecycleViewAdapter.OnVolumeControlInteractionListener {
                override fun onConnectClick(leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onDisconnectClick(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onVolumeChanged(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    volume: Int,
                    isFromUser: Boolean,
                ) {
                    if (isFromUser) {
                        leAudioViewModel.setVolume(leAudioDeviceStateWrapper.device, volume)
                    }
                }

                override fun onCheckedChanged(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    isChecked: Boolean,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onInputGetStateButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    inputId: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onInputGainValueChanged(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    inputId: Int,
                    value: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onInputMuteSwitched(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    inputId: Int,
                    isMuted: Boolean,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onInputSetGainModeButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    inputId: Int,
                    isAuto: Boolean,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onInputGetGainPropsButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    inputId: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onInputGetTypeButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    inputId: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onInputGetStatusButton(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    inputId: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onInputGetDescriptionButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    inputId: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onInputSetDescriptionButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    inputId: Int,
                    description: String,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onOutputGetGainButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    outputId: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onOutputGainOffsetGainValueChanged(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    outputId: Int,
                    value: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onOutputGetLocationButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    outputId: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onOutputSetLocationButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    outputId: Int,
                    location: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onOutputGetDescriptionButtonClicked(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    outputId: Int,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }

                override fun onOutputSetDescriptionButton(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    outputId: Int,
                    description: String,
                ) {
                    // Not available anymore
                    Toast.makeText(
                            context,
                            "Operation not supported on this API version",
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                }
            }
        )

        recyclerViewAdapter.setOnGattBrConnectListener(
            object : LeAudioRecycleViewAdapter.OnGattBrListener {
                override fun onToggleSwitch(
                    deviceWrapper: LeAudioDeviceStateWrapper,
                    switchState: Boolean,
                ) {
                    Toast.makeText(
                            context,
                            "Connecting GATT BR to " + deviceWrapper.device.toString(),
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                    leAudioViewModel.connectGattBr(context, deviceWrapper, switchState)
                }
            }
        )

        recyclerViewAdapter.setOnHapInteractionListener(
            object : LeAudioRecycleViewAdapter.OnHapInteractionListener {
                override fun onConnectClick(leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper) {
                    Toast.makeText(
                            context,
                            "Connecting HAP to " + leAudioDeviceStateWrapper.device.toString(),
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                    leAudioViewModel.connectHap(leAudioDeviceStateWrapper.device, true)
                }

                override fun onDisconnectClick(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper
                ) {
                    Toast.makeText(
                            context,
                            "Disconnecting HAP from " + leAudioDeviceStateWrapper.device.toString(),
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                    leAudioViewModel.connectHap(leAudioDeviceStateWrapper.device, false)
                }

                override fun onReadPresetInfoClicked(device: BluetoothDevice, presetIndex: Int) {
                    leAudioViewModel.hapReadPresetInfo(device, presetIndex)
                }

                override fun onSetActivePresetClicked(device: BluetoothDevice, presetIndex: Int) {
                    leAudioViewModel.hapSetActivePreset(device, presetIndex)
                }

                override fun onSetActivePresetForGroupClicked(
                    device: BluetoothDevice,
                    presetIndex: Int,
                ) {
                    leAudioViewModel.hapSetActivePresetForGroup(device, presetIndex)
                }

                override fun onChangePresetNameClicked(
                    device: BluetoothDevice,
                    presetIndex: Int,
                    name: String,
                ) {
                    leAudioViewModel.hapChangePresetName(device, presetIndex, name)
                }

                override fun onPreviousDevicePresetClicked(device: BluetoothDevice) {
                    leAudioViewModel.hapPreviousDevicePreset(device)
                }

                override fun onNextDevicePresetClicked(device: BluetoothDevice) {
                    leAudioViewModel.hapNextDevicePreset(device)
                }

                override fun onPreviousGroupPresetClicked(device: BluetoothDevice) {
                    val groupId = leAudioViewModel.hapGetHapGroup(device)
                    val sent = leAudioViewModel.hapPreviousGroupPreset(groupId)
                    if (!sent)
                        Toast.makeText(
                                context,
                                "Group $groupId operation failed",
                                Toast.LENGTH_SHORT,
                            )
                            .show()
                }

                override fun onNextGroupPresetClicked(device: BluetoothDevice) {
                    val groupId = leAudioViewModel.hapGetHapGroup(device)
                    val sent = leAudioViewModel.hapNextGroupPreset(groupId)
                    if (!sent)
                        Toast.makeText(
                                context,
                                "Group $groupId operation failed",
                                Toast.LENGTH_SHORT,
                            )
                            .show()
                }
            }
        )

        recyclerViewAdapter.setOnBassInteractionListener(
            object : LeAudioRecycleViewAdapter.OnBassInteractionListener {
                override fun onConnectClick(leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper) {
                    Toast.makeText(
                            context,
                            "Connecting BASS to " + leAudioDeviceStateWrapper.device.toString(),
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                    leAudioViewModel.connectBass(leAudioDeviceStateWrapper.device, true)
                }

                override fun onDisconnectClick(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper
                ) {
                    Toast.makeText(
                            context,
                            "Disconnecting BASS from " +
                                leAudioDeviceStateWrapper.device.toString(),
                            Toast.LENGTH_SHORT,
                        )
                        .show()
                    leAudioViewModel.connectBass(leAudioDeviceStateWrapper.device, false)
                }

                override fun onReceiverSelected(
                    leAudioDeviceStateWrapper: LeAudioDeviceStateWrapper,
                    receiverId: Int,
                ) {
                    // Do nothing here, the UI is updated elsewhere and we already have the
                    // latest state value as well
                }

                override fun onBroadcastCodeEntered(
                    device: BluetoothDevice,
                    receiverId: Int,
                    broadcastCode: ByteArray,
                ) {
                    leAudioViewModel.setBroadcastCode(device, receiverId, broadcastCode)
                }

                override fun onStopSyncReq(device: BluetoothDevice, receiverId: Int) {
                    // Do nothing
                }

                override fun onRemoveSourceReq(device: BluetoothDevice, receiverId: Int) {
                    leAudioViewModel.removeBroadcastSource(device, receiverId)
                }

                override fun onStopObserving() {
                    leAudioViewModel.stopBroadcastObserving()
                }
            }
        )
    }

    private fun setupViewModelObservers() {
        val devices = leAudioViewModel.allLeAudioDevicesLive.value

        if (devices != null) recyclerViewAdapter.updateLeAudioDeviceList(devices)
        leAudioViewModel.allLeAudioDevicesLive.observe(viewLifecycleOwner) { bluetoothDevices ->
            recyclerViewAdapter.updateLeAudioDeviceList(bluetoothDevices)
        }
        leAudioViewModel.showAllBondedDevicesLive.observe(viewLifecycleOwner) { showAll ->
            recyclerViewAdapter.setShowAllBondedDevices(showAll)
            leAudioViewModel.allLeAudioDevicesLive.value?.let {
                recyclerViewAdapter.updateLeAudioDeviceList(it)
            }
        }
    }

    private fun getSystemProperty(name: String): String {
        return try {
            android.os.SystemProperties.get(name) ?: ""
        } catch (e: Exception) {
            ""
        }
    }

    private fun setSystemProperty(name: String, value: String) {
        try {
            android.os.SystemProperties.set(name, value)
        } catch (e: java.lang.SecurityException) {
            Toast.makeText(
                    requireContext(),
                    "Permission denied to write system property $name",
                    Toast.LENGTH_LONG,
                )
                .show()
        } catch (e: Exception) {
            Toast.makeText(
                    requireContext(),
                    "Failed to set property $name: ${e.message}",
                    Toast.LENGTH_SHORT,
                )
                .show()
        }
    }

    private fun setupPropertyFlipper(view: View) {
        val header = view.findViewById<View>(R.id.property_flipper_header) ?: return
        val content = view.findViewById<View>(R.id.property_flipper_content) ?: return
        val indicator =
            view.findViewById<android.widget.TextView>(R.id.property_flipper_indicator) ?: return

        val propNames =
            listOf(
                "bluetooth.profile.tmap.call_terminal.enabled",
                "bluetooth.profile.tmap.unicast_media_receiver.enabled",
                "bluetooth.leaudio.peripheral.use_legacy_hal_client",
            )

        val propStatuses =
            listOf(
                view.findViewById<android.widget.TextView>(R.id.prop_status_1),
                view.findViewById<android.widget.TextView>(R.id.prop_status_2),
                view.findViewById<android.widget.TextView>(R.id.prop_status_3),
            )

        val propCheckboxes =
            listOf(
                view.findViewById<android.widget.CheckBox>(R.id.prop_checkbox_1),
                view.findViewById<android.widget.CheckBox>(R.id.prop_checkbox_2),
                view.findViewById<android.widget.CheckBox>(R.id.prop_checkbox_3),
            )

        var allPropertiesSet = true

        for (i in propNames.indices) {
            val name = propNames[i]
            val statusText = propStatuses[i]
            val checkbox = propCheckboxes[i]

            val rawValue = getSystemProperty(name)
            val isEnabled = rawValue.equals("true", ignoreCase = true)

            if (rawValue.isEmpty()) {
                allPropertiesSet = false
            }

            // Update status text (green tick vs red cross)
            statusText?.text = if (isEnabled) "✓" else "✗"
            statusText?.setTextColor(
                android.graphics.Color.parseColor(if (isEnabled) "#10B981" else "#EF4444")
            )

            // Checkbox state
            checkbox?.setOnCheckedChangeListener(null)
            checkbox?.isChecked = isEnabled

            var listener: android.widget.CompoundButton.OnCheckedChangeListener? = null
            listener =
                android.widget.CompoundButton.OnCheckedChangeListener { _, isChecked ->
                    setSystemProperty(name, isChecked.toString())
                    // Re-evaluate and update this property's status after change
                    val updatedValue = getSystemProperty(name)
                    val updatedIsEnabled = updatedValue.equals("true", ignoreCase = true)
                    statusText?.text = if (updatedIsEnabled) "✓" else "✗"
                    statusText?.setTextColor(
                        android.graphics.Color.parseColor(
                            if (updatedIsEnabled) "#10B981" else "#EF4444"
                        )
                    )
                    if (isChecked != updatedIsEnabled) {
                        checkbox?.setOnCheckedChangeListener(null)
                        checkbox?.isChecked = updatedIsEnabled
                        checkbox?.setOnCheckedChangeListener(listener)
                    }
                }
            checkbox?.setOnCheckedChangeListener(listener)
        }

        // Contract / Expand initially
        if (allPropertiesSet) {
            content.visibility = View.GONE
            indicator.text = "▼"
        } else {
            content.visibility = View.VISIBLE
            indicator.text = "▲"
        }

        // Toggle expand/collapse on click
        header.setOnClickListener {
            if (content.visibility == View.VISIBLE) {
                content.visibility = View.GONE
                indicator.text = "▼"
            } else {
                content.visibility = View.VISIBLE
                indicator.text = "▲"
            }
        }
    }
}
