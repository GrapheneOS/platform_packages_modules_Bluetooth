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

package com.android.bluetooth.scanningapp

import android.Manifest
import android.annotation.SuppressLint
import android.app.PendingIntent
import android.bluetooth.BluetoothManager
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.android.bluetooth.scanningapp.extensions.toCallbackTypeString
import com.android.bluetooth.scanningapp.extensions.toScanErrorMessage
import com.android.bluetooth.scanningapp.extensions.toScanModeString
import com.android.bluetooth.scanningapp.extensions.toast
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private const val TAG = "MainActivity"

@SuppressLint("MissingPermission")
class ScanSession(val id: Int, val tag: String, private val activity: MainActivity) {
    val scanResults = mutableStateListOf<ScanResult>()
    var rssiThreshold by mutableFloatStateOf(-100f)
    var batchScan by mutableStateOf(false)
    var scanMode by mutableIntStateOf(ScanSettings.SCAN_MODE_LOW_LATENCY)
    var callbackType by mutableIntStateOf(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
    var isScanning by mutableStateOf(false)
    var showScanModeMenu by mutableStateOf(false)
    var showCallbackTypeMenu by mutableStateOf(false)
    var useForegroundService by mutableStateOf(false)
    var usePendingIntent by mutableStateOf(true) // Default to toggled
    var nameFilter by mutableStateOf("")
    var startStopDelaySeconds by mutableIntStateOf(0)
    var showDelayMenu by mutableStateOf(false)
    var isWaitingForDelay by mutableStateOf(false)

    private val leScanner: BluetoothLeScanner? by lazy {
        val attributionContext = activity.createAttributionContext(tag)
        val bluetoothManager = attributionContext.getSystemService(BluetoothManager::class.java)
        bluetoothManager?.adapter?.bluetoothLeScanner
    }

    private val leScanCallback: ScanCallback =
        object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                handleScanResult(result)
            }

            override fun onBatchScanResults(results: MutableList<ScanResult>?) {
                results?.forEach { handleScanResult(it) }
            }

            override fun onScanFailed(errorCode: Int) {
                activity.runOnUiThread {
                    activity.toast("Scan $id failed: ${errorCode.toScanErrorMessage()}")
                    stopScan()
                }
            }
        }

    private val scanPendingIntent: PendingIntent by lazy {
        val intent =
            Intent(activity, ScanReceiver::class.java).apply {
                action = "com.android.bluetooth.scanningapp.ACTION_SCAN_RESULT"
                putExtra("session_id", id)
            }
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        PendingIntent.getBroadcast(activity, id, intent, flags)
    }

    fun handleScanResult(result: ScanResult) {
        val index = scanResults.indexOfFirst { it.device?.address == result.device?.address }
        if (index == -1) {
            scanResults.add(result)
        } else {
            scanResults[index] = result
        }
    }

    fun startScan() {
        if (!activity.checkPermissions()) return

        scanResults.clear()

        if (useForegroundService) {
            activity.incrementForegroundService()
        }

        val scanSettings =
            ScanSettings.Builder()
                .setReportDelay(if (batchScan) 5000 else 0)
                .setRssiThreshold(rssiThreshold.toInt())
                .setScanMode(scanMode)
                .setCallbackType(callbackType)
                .build()

        val filters = mutableListOf<ScanFilter>()
        if (nameFilter.isNotBlank()) {
            filters.add(ScanFilter.Builder().setDeviceName(nameFilter).build())
        }

        isScanning = true
        if (usePendingIntent) {
            leScanner?.startScan(filters, scanSettings, scanPendingIntent)
        } else {
            leScanner?.startScan(filters, scanSettings, leScanCallback)
        }
    }

    fun stopScan() {
        if (!isScanning) return
        if (!activity.checkPermissions()) return

        if (usePendingIntent) {
            leScanner?.stopScan(scanPendingIntent)
        } else {
            leScanner?.stopScan(leScanCallback)
        }

        if (useForegroundService) {
            activity.decrementForegroundService()
        }

        activity.toast("Scan $id stopped")
        isScanning = false
    }

    suspend fun toggleScan() {
        if (isWaitingForDelay) return

        if (startStopDelaySeconds > 0) {
            isWaitingForDelay = true
            activity.toast("Action delayed by ${startStopDelaySeconds}s...")
            delay(startStopDelaySeconds * 1000L)
            isWaitingForDelay = false
        }

        if (isScanning) {
            stopScan()
        } else {
            if (activity.checkPermissions()) {
                startScan()
            } else {
                activity.requestPermissionsAndStartScan(this)
            }
        }
    }

    fun updateScanMode(mode: Int) {
        scanMode = mode
        showScanModeMenu = false
        if (isScanning) stopScan()
    }

    fun updateCallbackType(type: Int) {
        callbackType = type
        showCallbackTypeMenu = false
        if (isScanning) stopScan()
    }
}

class MainActivity : ComponentActivity() {

    val requiredPermissions =
        arrayOf(
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.ACCESS_COARSE_LOCATION,
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.POST_NOTIFICATIONS,
        )

    private var pendingSession: ScanSession? = null
    private var foregroundServiceRefCount = 0

    private val requestBluetoothPermissions =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
            permissions ->
            val allPermissionsGranted =
                permissions.entries
                    .filter { !it.value }
                    .onEach { Log.w(TAG, "Permission not granted: ${it.key}") }
                    .isEmpty()

            if (allPermissionsGranted) {
                pendingSession?.startScan()
            }
            pendingSession = null
        }

    fun requestPermissionsAndStartScan(session: ScanSession) {
        pendingSession = session
        requestBluetoothPermissions.launch(requiredPermissions)
    }

    fun incrementForegroundService() {
        foregroundServiceRefCount++
        if (foregroundServiceRefCount == 1) {
            startForegroundService(Intent(this, ScanService::class.java))
        }
    }

    fun decrementForegroundService() {
        foregroundServiceRefCount--
        if (foregroundServiceRefCount <= 0) {
            foregroundServiceRefCount = 0
            stopService(Intent(this, ScanService::class.java))
        }
    }

    internal val scanSessions = mutableStateListOf(ScanSession(0, "scanning_app_0", this))
    private var nextSessionId = 1

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        instance = this

        setContent {
            MaterialTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    MainScreen()
                }
            }
        }
    }

    companion object {
        @SuppressLint("StaticFieldLeak") var instance: MainActivity? = null
    }

    override fun onDestroy() {
        super.onDestroy()
        scanSessions.forEach { it.stopScan() }
        instance = null
    }

    private fun addScanSession() {
        if (scanSessions.size < 5) {
            val tag = "scanning_app_$nextSessionId"
            scanSessions.add(ScanSession(nextSessionId, tag, this))
            nextSessionId++
        } else {
            toast("Maximum 5 scans allowed")
        }
    }

    private fun removeScanSession(session: ScanSession) {
        session.stopScan()
        scanSessions.remove(session)
    }

    @Preview
    @Composable
    fun MainScreen() {
        val pagerState = rememberPagerState(pageCount = { scanSessions.size })
        val scope = rememberCoroutineScope()

        Scaffold(modifier = Modifier.fillMaxSize().systemBarsPadding()) { innerPadding ->
            Column(modifier = Modifier.padding(innerPadding).fillMaxSize()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    PrimaryTabRow(
                        selectedTabIndex =
                            minOf(pagerState.currentPage, scanSessions.size - 1).coerceAtLeast(0),
                        modifier = Modifier.weight(1f),
                        divider = {},
                    ) {
                        scanSessions.forEachIndexed { index, session ->
                            Tab(
                                selected = pagerState.currentPage == index,
                                onClick = { scope.launch { pagerState.animateScrollToPage(index) } },
                            ) {
                                Row(
                                    modifier = Modifier.padding(8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.Center,
                                ) {
                                    Text(
                                        text = "Scan ${session.id}",
                                        fontSize = 12.sp,
                                        modifier = Modifier.padding(end = 4.dp),
                                    )
                                    if (scanSessions.size > 1) {
                                        IconButton(
                                            onClick = { removeScanSession(session) },
                                            modifier = Modifier.size(24.dp),
                                        ) {
                                            Icon(
                                                painter = painterResource(id = R.drawable.close),
                                                contentDescription = "Remove Scan",
                                                modifier = Modifier.size(16.dp),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (scanSessions.size < 5) {
                        IconButton(
                            onClick = {
                                addScanSession()
                                scope.launch {
                                    pagerState.animateScrollToPage(scanSessions.size - 1)
                                }
                            },
                            modifier = Modifier.padding(horizontal = 4.dp),
                        ) {
                            Icon(
                                painter = painterResource(id = R.drawable.add),
                                contentDescription = "Add Scan",
                            )
                        }
                    }
                }

                HorizontalPager(
                    state = pagerState,
                    key = { if (it < scanSessions.size) scanSessions[it].id else it },
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    beyondViewportPageCount = 5,
                ) { page ->
                    if (page < scanSessions.size) {
                        ScanContent(scanSessions[page])
                    }
                }
            }
        }
    }

    @Composable
    fun ScanContent(session: ScanSession) {
        val scope = rememberCoroutineScope()
        Column(modifier = Modifier.padding(8.dp).fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = session.nameFilter,
                    onValueChange = { session.nameFilter = it },
                    label = { Text("Filter by Device Name") },
                    modifier = Modifier.weight(1f),
                    enabled = !session.isScanning && !session.isWaitingForDelay,
                    singleLine = true,
                )

                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier.padding(start = 8.dp),
                ) {
                    Text("Pending Intent", fontSize = 10.sp, fontWeight = FontWeight.Bold)
                    Switch(
                        checked = session.usePendingIntent,
                        onCheckedChange = { session.usePendingIntent = it },
                        enabled = !session.isScanning,
                    )
                }
            }

            LazyColumn(modifier = Modifier.weight(1f).fillMaxWidth()) {
                items(session.scanResults) { result ->
                    ScanResultItem(result)
                    HorizontalDivider()
                }
            }

            Column(modifier = Modifier.fillMaxWidth()) {
                Text(text = "RSSI threshold: ${session.rssiThreshold.toInt()} dBm")
                Slider(
                    value = session.rssiThreshold,
                    onValueChange = {
                        session.rssiThreshold = it
                        if (session.isScanning) session.stopScan()
                    },
                    valueRange = -120f..-50f,
                    steps = 13,
                )

                Row(
                    modifier = Modifier.fillMaxWidth().padding(bottom = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = session.batchScan,
                            onCheckedChange = { session.batchScan = it },
                        )
                        Text("Batch Scan")
                    }

                    Box {
                        Button(
                            onClick = { session.showScanModeMenu = true },
                            colors = ButtonDefaults.buttonColors(containerColor = Green),
                        ) {
                            Text(session.scanMode.toScanModeString())
                        }

                        DropdownMenu(
                            expanded = session.showScanModeMenu,
                            onDismissRequest = { session.showScanModeMenu = false },
                        ) {
                            DropdownMenuItem(
                                text = { Text("Low Power") },
                                onClick = {
                                    session.updateScanMode(ScanSettings.SCAN_MODE_LOW_POWER)
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("Balanced") },
                                onClick = {
                                    session.updateScanMode(ScanSettings.SCAN_MODE_BALANCED)
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("Low Latency") },
                                onClick = {
                                    session.updateScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
                                },
                            )
                        }
                    }

                    Box {
                        Button(
                            onClick = { session.showCallbackTypeMenu = true },
                            colors = ButtonDefaults.buttonColors(containerColor = Green),
                        ) {
                            Text(session.callbackType.toCallbackTypeString())
                        }

                        DropdownMenu(
                            expanded = session.showCallbackTypeMenu,
                            onDismissRequest = { session.showCallbackTypeMenu = false },
                        ) {
                            DropdownMenuItem(
                                text = { Text("All Matches") },
                                onClick = {
                                    session.updateCallbackType(
                                        ScanSettings.CALLBACK_TYPE_ALL_MATCHES
                                    )
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("Auto Batch") },
                                onClick = {
                                    session.updateCallbackType(
                                        ScanSettings.CALLBACK_TYPE_ALL_MATCHES_AUTO_BATCH
                                    )
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("First Match") },
                                onClick = {
                                    session.updateCallbackType(
                                        ScanSettings.CALLBACK_TYPE_FIRST_MATCH
                                    )
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("Match Lost") },
                                onClick = {
                                    session.updateCallbackType(
                                        ScanSettings.CALLBACK_TYPE_MATCH_LOST
                                    )
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("First Match | Match Lost") },
                                onClick = {
                                    session.updateCallbackType(
                                        ScanSettings.CALLBACK_TYPE_FIRST_MATCH or
                                            ScanSettings.CALLBACK_TYPE_MATCH_LOST
                                    )
                                },
                            )
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth().padding(bottom = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("Foreground Service", fontWeight = FontWeight.Bold)
                        Switch(
                            checked = session.useForegroundService,
                            onCheckedChange = { session.useForegroundService = it },
                            enabled = !session.isScanning,
                        )
                    }

                    Box {
                        Button(
                            onClick = { session.showDelayMenu = true },
                            enabled = !session.isScanning && !session.isWaitingForDelay,
                        ) {
                            Text(
                                if (session.startStopDelaySeconds == 0) "No Delay"
                                else "${session.startStopDelaySeconds}s"
                            )
                        }
                        DropdownMenu(
                            expanded = session.showDelayMenu,
                            onDismissRequest = { session.showDelayMenu = false },
                        ) {
                            listOf(0, 1, 2, 3, 4, 5, 6).forEach { sec ->
                                DropdownMenuItem(
                                    text = { Text(if (sec == 0) "No Delay" else "${sec}s") },
                                    onClick = {
                                        session.startStopDelaySeconds = sec
                                        session.showDelayMenu = false
                                    },
                                )
                            }
                        }
                    }

                    Button(
                        onClick = { scope.launch { session.toggleScan() } },
                        enabled = !session.isWaitingForDelay,
                        colors =
                            ButtonDefaults.buttonColors(
                                containerColor = if (session.isScanning) Red else Blue
                            ),
                    ) {
                        Text(
                            when {
                                session.isWaitingForDelay -> "Wait..."
                                session.isScanning -> "Stop Scan"
                                else -> "Start Scan"
                            }
                        )
                    }
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    @Composable
    fun ScanResultItem(result: ScanResult) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = result.device?.name ?: "N/A",
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
            )
            Text(text = result.device?.address ?: "N/A", fontSize = 14.sp)
            Text(text = "RSSI: ${result.rssi} dBm", fontSize = 14.sp)
        }
    }

    fun checkPermissions() = requiredPermissions.all {
        ContextCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
    }
}

class ScanReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val sessionId = intent.getIntExtra("session_id", -1)
        val results: List<ScanResult>? =
            intent.getParcelableArrayListExtra(BluetoothLeScanner.EXTRA_LIST_SCAN_RESULT)

        results?.forEach { result ->
            MainActivity.instance
                ?.scanSessions
                ?.find { it.id == sessionId }
                ?.handleScanResult(result)
        }
    }
}
