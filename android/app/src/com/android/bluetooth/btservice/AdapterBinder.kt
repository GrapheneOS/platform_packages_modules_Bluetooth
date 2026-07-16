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

package com.android.bluetooth.btservice

import android.Manifest.permission.BLUETOOTH_PRIVILEGED
import android.Manifest.permission.DUMP
import android.annotation.RequiresPermission
import android.bluetooth.IAdapter
import android.bluetooth.IBluetoothCallback
import android.util.Log
import com.android.bluetooth.PermissionUtil.callerIsSystemOrActiveOrManagedUser
import com.android.bluetooth.Util
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.PrintWriter

private const val TAG = Util.BT_PREFIX + "AdapterBinder"

class AdapterBinder(private val adapterService: AdapterService) : IAdapter.Stub() {

    @RequiresPermission(BLUETOOTH_PRIVILEGED)
    private fun getServiceAndEnforcePrivileged(): AdapterService? {
        val service = getService() ?: return null
        service.enforceCallingOrSelfPermission(BLUETOOTH_PRIVILEGED, null)
        return service
    }

    private fun getService() = adapterService.takeIf { it.isAvailable }

    override fun killBluetoothProcess() {
        Log.v(TAG, "killBluetoothProcess")
        adapterService.enforceCallingPermission(BLUETOOTH_PRIVILEGED, null)

        val killAction = Runnable {
            Log.i(TAG, "killBluetoothProcess: Calling System.exit")
            System.exit(0)
        }

        // Post on the main handler to let the cleanup complete before calling exit
        adapterService.handler.post(killAction)

        try {
            // Wait for Bluetooth to be killed from its main thread
            Thread.sleep(1_000) // SystemServer is waiting 2000 ms, we need to wait less here
        } catch (e: InterruptedException) {
            Log.e(TAG, "killBluetoothProcess: Interrupted while waiting for kill")
        }

        // Bluetooth cannot be killed on the main thread; it is in a deadlock.
        // Trying to recover by killing the Bluetooth from the binder thread.
        // This is bad :(
        Log.wtf(TAG, "killBluetoothProcess: Deadlock on main thread. Trying from binder")
        killAction.run()
    }

    override fun offToBleOn() {
        Log.v(TAG, "offToBleOn()")
        val service = getServiceAndEnforcePrivileged() ?: return
        if (!service.callerIsSystemOrActiveOrManagedUser(TAG, "offToBleOn")) {
            return
        }
        service.offToBleOn()
    }

    override fun onToBleOn() {
        Log.v(TAG, "onToBleOn()")
        val service = getServiceAndEnforcePrivileged() ?: return
        if (!service.callerIsSystemOrActiveOrManagedUser(TAG, "onToBleOn")) {
            return
        }
        service.onToBleOn()
    }

    override fun registerCallback(callback: IBluetoothCallback) {
        Log.v(TAG, "registerCallback($callback)")
        val service = getServiceAndEnforcePrivileged() ?: return
        if (!service.callerIsSystemOrActiveOrManagedUser(TAG, "registerCallback")) {
            return
        }
        service.registerRemoteCallback(callback)
    }

    override fun unregisterCallback(callback: IBluetoothCallback) {
        Log.v(TAG, "unregisterCallback($callback)")
        val service = getServiceAndEnforcePrivileged() ?: return
        if (!service.callerIsSystemOrActiveOrManagedUser(TAG, "unregisterCallback")) {
            return
        }
        service.unregisterRemoteCallback(callback)
    }

    override fun bleOnToOn(quietMode: Boolean) {
        Log.v(TAG, "bleOnToOn($quietMode)")
        val service = getServiceAndEnforcePrivileged() ?: return
        if (!service.callerIsSystemOrActiveOrManagedUser(TAG, "bleOnToOn")) {
            return
        }
        service.bleOnToOn(quietMode)
    }

    override fun bleOnToOff() {
        Log.v(TAG, "bleOnToOff()")
        val service = getServiceAndEnforcePrivileged() ?: return
        if (!service.callerIsSystemOrActiveOrManagedUser(TAG, "bleOnToOff")) {
            return
        }
        service.bleOnToOff()
    }

    override fun setName(name: String) {
        Log.v(TAG, "setName($name)")
        val service = getServiceAndEnforcePrivileged() ?: return
        service.handler.post { service.setName(name) }
    }

    override fun dump(fd: FileDescriptor, args: Array<String>?) {
        Log.v(TAG, "dump()")
        val writer = PrintWriter(FileOutputStream(fd))
        val service = getService() ?: return
        service.enforceCallingOrSelfPermission(DUMP, null)
        service.dump(fd, writer, args)
        writer.close()
    }
}
