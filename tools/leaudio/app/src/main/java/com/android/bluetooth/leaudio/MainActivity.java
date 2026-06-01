/*
 * Copyright 2021 HIMSA II K/S - www.himsa.com.
 * Represented by EHIMA - www.ehima.com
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

package com.android.bluetooth.leaudio;

import android.Manifest;
import android.bluetooth.BluetoothAdapter;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuInflater;
import android.view.MenuItem;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.Toolbar;
import androidx.core.content.ContextCompat;
import androidx.lifecycle.ViewModelProviders;
import androidx.viewpager2.widget.ViewPager2;

import com.google.android.material.tabs.TabLayout;
import com.google.android.material.tabs.TabLayoutMediator;

import java.util.List;
import java.util.Objects;

public class MainActivity extends AppCompatActivity {
    private static final String[] REQUIRED_PERMISSIONS =
            new String[] {
                Manifest.permission.BLUETOOTH_ADMIN, Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_PRIVILEGED,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                        Manifest.permission.INTERACT_ACROSS_USERS_FULL,
                Manifest.permission.ACCESS_FINE_LOCATION,
            };
    private LeAudioViewModel leAudioViewModel;

    /** Returns true if any of the required permissions is missing. */
    private boolean isPermissionMissing() {
        for (String permission : REQUIRED_PERMISSIONS) {
            if (ContextCompat.checkSelfPermission(this, permission)
                    != PackageManager.PERMISSION_GRANTED) {
                return true;
            }
        }
        return false;
    }

    private void initialize() {
        setContentView(R.layout.activity_main);
        Toolbar toolbar = findViewById(R.id.toolbar);
        setSupportActionBar(toolbar);

        setupLeAudioViewModel();

        ViewPager2 viewPager = findViewById(R.id.view_pager);
        TabLayout tabs = findViewById(R.id.tabs);

        ViewPagerAdapter adapter = new ViewPagerAdapter(this);
        viewPager.setAdapter(adapter);

        new TabLayoutMediator(
                        tabs,
                        viewPager,
                        (tab, position) -> {
                            switch (position) {
                                case 0:
                                    tab.setText("Central");
                                    break;
                                case 1:
                                    tab.setText("Peripheral");
                                    break;
                            }
                        })
                .attach();
    }

    /** Request permission if missing. */
    private void setupPermissions() {
        if (isPermissionMissing()) {
            ActivityResultLauncher<String[]> permissionLauncher =
                    registerForActivityResult(
                            new ActivityResultContracts.RequestMultiplePermissions(),
                            result -> {
                                for (String permission : REQUIRED_PERMISSIONS) {
                                    if (!Objects.requireNonNull(result.get(permission))) {
                                        Toast.makeText(
                                                        getApplicationContext(),
                                                        "LeAudio test apk permission denied.",
                                                        Toast.LENGTH_SHORT)
                                                .show();
                                        finish();
                                        return;
                                    }
                                }
                                initialize();
                            });

            permissionLauncher.launch(REQUIRED_PERMISSIONS);
        } else {
            initialize();
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        setupPermissions();
        super.onCreate(savedInstanceState);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        cleanupLeAudioViewModel();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        MenuInflater inflater = getMenuInflater();
        inflater.inflate(R.menu.menu_main, menu);
        return true;
    }

    @Override
    public boolean onPrepareOptionsMenu(Menu menu) {
        MenuItem advItem = menu.findItem(R.id.action_advertise);
        MenuItem bapGenItem = menu.findItem(R.id.action_advertise_general_announcement);
        MenuItem bapTgtItem = menu.findItem(R.id.action_advertise_targeted_announcement);
        MenuItem showAllItem = menu.findItem(R.id.action_show_all_bonded_devices);

        boolean isBtEnabled =
                leAudioViewModel.getBluetoothEnabledLive().getValue() != null
                        && leAudioViewModel.getBluetoothEnabledLive().getValue();

        if (showAllItem != null) {
            showAllItem.setChecked(
                    Boolean.TRUE.equals(leAudioViewModel.getShowAllBondedDevicesLive().getValue()));
        }

        if (advItem != null) {
            advItem.setEnabled(isBtEnabled);
            advItem.setChecked(
                    isBtEnabled
                            && Boolean.TRUE.equals(
                                    leAudioViewModel.getLeAudioAdvertisingState().getValue()));
        }
        if (bapGenItem != null) {
            bapGenItem.setEnabled(isBtEnabled);
            bapGenItem.setChecked(
                    isBtEnabled
                            && Boolean.TRUE.equals(
                                    leAudioViewModel.getBapGeneralAnnouncementState().getValue()));
        }
        if (bapTgtItem != null) {
            bapTgtItem.setEnabled(isBtEnabled);
            bapTgtItem.setChecked(
                    isBtEnabled
                            && Boolean.TRUE.equals(
                                    leAudioViewModel.getBapTargetedAnnouncementState().getValue()));
        }

        return super.onPrepareOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        Intent intent = null;

        switch (item.getItemId()) {
            case R.id.action_scan:
                // Clicking this gives no device or receiver context - no extras for this intent.
                intent = new Intent(MainActivity.this, BroadcastScanActivity.class);
                startActivity(intent);
                return true;

            case R.id.action_broadcast:
                if (leAudioViewModel.getBluetoothEnabledLive().getValue() == null
                        || !leAudioViewModel.getBluetoothEnabledLive().getValue()) {
                    Intent enableBtIntent = new Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE);
                    startActivityForResult(enableBtIntent, 1);
                } else if (leAudioViewModel.isLeAudioBroadcastSourceSupported()) {
                    intent = new Intent(MainActivity.this, BroadcasterActivity.class);
                    intent.addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT);
                    startActivityForResult(intent, 0);
                } else {
                    Toast.makeText(
                                    MainActivity.this,
                                    "Broadcast Source is not supported.",
                                    Toast.LENGTH_SHORT)
                            .show();
                }
                return true;

            case R.id.action_show_all_bonded_devices:
                boolean showAll = !item.isChecked();
                leAudioViewModel.setShowAllBondedDevices(showAll);
                return true;

            case R.id.action_advertise:
                if (leAudioViewModel.getBluetoothEnabledLive().getValue() == null
                        || !leAudioViewModel.getBluetoothEnabledLive().getValue()) {
                    Toast.makeText(
                                    MainActivity.this,
                                    "Bluetooth is not enabled",
                                    Toast.LENGTH_SHORT)
                            .show();
                    return true;
                }
                boolean enable = !item.isChecked();
                leAudioViewModel.setAdvertising(enable);
                Toast.makeText(
                                MainActivity.this,
                                (enable ? "Started" : "Stopped") + " Advertising LE Audio",
                                Toast.LENGTH_SHORT)
                        .show();
                return true;

            case R.id.action_advertise_general_announcement:
                if (leAudioViewModel.getBluetoothEnabledLive().getValue() == null
                        || !leAudioViewModel.getBluetoothEnabledLive().getValue()) {
                    Toast.makeText(
                                    MainActivity.this,
                                    "Bluetooth is not enabled",
                                    Toast.LENGTH_SHORT)
                            .show();
                    return true;
                }
                boolean enableGeneral = !item.isChecked();
                leAudioViewModel.startBapAnnouncement(enableGeneral, false);
                Toast.makeText(
                                MainActivity.this,
                                (enableGeneral ? "Started" : "Stopped")
                                        + " BAP General Announcement",
                                Toast.LENGTH_SHORT)
                        .show();
                return true;

            case R.id.action_advertise_targeted_announcement:
                if (leAudioViewModel.getBluetoothEnabledLive().getValue() == null
                        || !leAudioViewModel.getBluetoothEnabledLive().getValue()) {
                    Toast.makeText(
                                    MainActivity.this,
                                    "Bluetooth is not enabled",
                                    Toast.LENGTH_SHORT)
                            .show();
                    return true;
                }
                boolean enableTargeted = !item.isChecked();
                leAudioViewModel.startBapAnnouncement(enableTargeted, true);
                Toast.makeText(
                                MainActivity.this,
                                (enableTargeted ? "Started" : "Stopped")
                                        + " BAP Targeted Announcement",
                                Toast.LENGTH_SHORT)
                        .show();
                return true;

            default:
                // If we got here, the user's action was not recognized.
                // Invoke the superclass to handle it.onCreate
                return super.onOptionsItemSelected(item);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent intent) {
        super.onActivityResult(requestCode, resultCode, intent);

        // check if the request code is same as what was passed in request
        if (requestCode == 0xc0de) {
            if (intent != null) {
                String message = intent.getStringExtra("MESSAGE");
                Toast.makeText(
                                MainActivity.this,
                                message + "(" + resultCode + ")",
                                Toast.LENGTH_SHORT)
                        .show();
            }

            // TODO: Depending on the resultCode we should either stop the sync or try the PAST
            leAudioViewModel.stopBroadcastObserving();
        }
    }

    @Override
    public void onBackPressed() {
        finishActivity(0);
        super.onBackPressed();
    }

    private void setupLeAudioViewModel() {
        leAudioViewModel = ViewModelProviders.of(this).get(LeAudioViewModel.class);

        // Observe bluetooth adapter state
        leAudioViewModel
                .getBluetoothEnabledLive()
                .observe(
                        this,
                        is_enabled -> {
                            if (is_enabled) {
                                List<LeAudioDeviceStateWrapper> deviceList =
                                        leAudioViewModel.getAllLeAudioDevicesLive().getValue();
                                if (deviceList == null || deviceList.size() == 0)
                                    leAudioViewModel.queryDevices();
                            } else {
                                Intent enableBtIntent =
                                        new Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE);
                                startActivityForResult(enableBtIntent, 1);
                            }
                            invalidateOptionsMenu();

                            Toast.makeText(
                                            MainActivity.this,
                                            "Bluetooth is " + (is_enabled ? "enabled" : "disabled"),
                                            Toast.LENGTH_SHORT)
                                    .show();
                        });

        leAudioViewModel
                .getLeAudioAdvertisingState()
                .observe(this, state -> invalidateOptionsMenu());
        leAudioViewModel
                .getBapGeneralAnnouncementState()
                .observe(this, state -> invalidateOptionsMenu());
        leAudioViewModel
                .getBapTargetedAnnouncementState()
                .observe(this, state -> invalidateOptionsMenu());
        leAudioViewModel
                .getShowAllBondedDevicesLive()
                .observe(this, state -> invalidateOptionsMenu());
    }

    private void cleanupLeAudioViewModel() {
        leAudioViewModel.getBluetoothEnabledLive().removeObservers(this);
        leAudioViewModel.getLeAudioAdvertisingState().removeObservers(this);
        leAudioViewModel.getBapGeneralAnnouncementState().removeObservers(this);
        leAudioViewModel.getBapTargetedAnnouncementState().removeObservers(this);
        leAudioViewModel.getShowAllBondedDevicesLive().removeObservers(this);
    }
}
