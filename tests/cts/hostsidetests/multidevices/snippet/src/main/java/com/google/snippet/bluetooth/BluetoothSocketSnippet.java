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

package com.google.snippet.bluetooth;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothServerSocket;
import android.bluetooth.BluetoothSocket;
import android.content.Context;
import android.os.Build;
import android.util.Base64;
import androidx.annotation.RequiresApi;
import androidx.test.platform.app.InstrumentationRegistry;
import com.google.android.mobly.snippet.Snippet;
import com.google.android.mobly.snippet.bundled.utils.Utils;
import com.google.android.mobly.snippet.event.EventCache;
import com.google.android.mobly.snippet.event.SnippetEvent;
import com.google.android.mobly.snippet.rpc.AsyncRpc;
import com.google.android.mobly.snippet.rpc.Rpc;
import com.google.android.mobly.snippet.rpc.RpcMinSdk;
import com.google.android.mobly.snippet.util.Log;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.json.JSONObject;

/** Snippet class exposing Android APIs for Bluetooth Sockets. */
public class BluetoothSocketSnippet implements Snippet {

  /** Exception thrown by BluetoothSocketSnippet. */
  public static class BluetoothSocketSnippetException extends Exception {
    private static final long serialVersionUID = 1;

    public BluetoothSocketSnippetException(String msg) {
      super(msg);
    }

    public BluetoothSocketSnippetException(String msg, Throwable err) {
      super(msg, err);
    }
  }

  private final Context context;
  private final BluetoothAdapter bluetoothAdapter = BluetoothAdapter.getDefaultAdapter();

  private static final ConcurrentHashMap<String, BluetoothServerSocket> serverSockets =
      new ConcurrentHashMap<>();
  private static final ConcurrentHashMap<String, BluetoothSocket> sockets =
      new ConcurrentHashMap<>();

  private final AtomicInteger serverSocketIdCounter = new AtomicInteger(0);
  private final AtomicInteger socketIdCounter = new AtomicInteger(0);

  public BluetoothSocketSnippet() throws Throwable {
    context = InstrumentationRegistry.getInstrumentation().getContext();
    Utils.adaptShellPermissionIfRequired(context);
  }

  @RequiresApi(Build.VERSION_CODES.Q)
  @RpcMinSdk(Build.VERSION_CODES.Q)
  @Rpc(description = "Listen for insecure L2CAP connection-oriented channels.")
  public JSONObject btListenUsingInsecureL2capChannel() throws Throwable {
    BluetoothServerSocket serverSocket;
    try {
      serverSocket = bluetoothAdapter.listenUsingInsecureL2capChannel();
    } catch (IOException e) {
      throw new BluetoothSocketSnippetException("Failed to listen using L2CAP", e);
    }
    String id = "ServerSocket-" + serverSocketIdCounter.incrementAndGet();
    serverSockets.put(id, serverSocket);

    JSONObject result = new JSONObject();
    result.put("Id", id);
    result.put("Psm", serverSocket.getPsm());
    return result;
  }

  @RequiresApi(Build.VERSION_CODES.Q)
  @RpcMinSdk(Build.VERSION_CODES.Q)
  @Rpc(description = "Listen for secure L2CAP connection-oriented channels.")
  public JSONObject btListenUsingL2capChannel() throws Throwable {
    BluetoothServerSocket serverSocket;
    try {
      serverSocket = bluetoothAdapter.listenUsingL2capChannel();
    } catch (IOException e) {
      throw new BluetoothSocketSnippetException("Failed to listen using L2CAP", e);
    }
    String id = "ServerSocket-" + serverSocketIdCounter.incrementAndGet();
    serverSockets.put(id, serverSocket);

    JSONObject result = new JSONObject();
    result.put("Id", id);
    result.put("Psm", serverSocket.getPsm());
    return result;
  }

  @AsyncRpc(description = "Accept incoming connection on a server socket.")
  public void btServerSocketAccept(String callbackId, String serverSocketId) throws Throwable {
    BluetoothServerSocket serverSocket = serverSockets.get(serverSocketId);
    if (serverSocket == null) {
      throw new BluetoothSocketSnippetException("No server socket with ID: " + serverSocketId);
    }
    new Thread(
            () -> {
              try {
                BluetoothSocket socket = serverSocket.accept();
                String socketId = "Socket-" + socketIdCounter.incrementAndGet();
                sockets.put(socketId, socket);

                SnippetEvent event = new SnippetEvent(callbackId, "onConnectionAccepted");
                event.getData().putString("SocketId", socketId);
                event.getData().putString("RemoteAddress", socket.getRemoteDevice().getAddress());
                EventCache.getInstance().postEvent(event);
              } catch (IOException e) {
                Log.e("Failed to accept connection", e);
                SnippetEvent event = new SnippetEvent(callbackId, "onAcceptFailed");
                event.getData().putString("Error", e.getMessage());
                EventCache.getInstance().postEvent(event);
              }
            })
        .start();
  }

  @RequiresApi(Build.VERSION_CODES.Q)
  @RpcMinSdk(Build.VERSION_CODES.Q)
  @AsyncRpc(description = "Connect to a remote L2CAP PSM.")
  public void btL2capConnect(String callbackId, String deviceAddress, int psm, boolean secure)
      throws Throwable {
    BluetoothDevice device = bluetoothAdapter.getRemoteDevice(deviceAddress);
    new Thread(
            () -> {
              try {
                BluetoothSocket socket;
                if (secure) {
                  socket = device.createL2capChannel(psm);
                } else {
                  socket = device.createInsecureL2capChannel(psm);
                }

                socket.connect();

                String socketId = "Socket-" + socketIdCounter.incrementAndGet();
                sockets.put(socketId, socket);

                SnippetEvent event = new SnippetEvent(callbackId, "onConnectSuccess");
                event.getData().putString("SocketId", socketId);
                EventCache.getInstance().postEvent(event);
              } catch (IOException e) {
                Log.e("Failed to connect", e);
                SnippetEvent event = new SnippetEvent(callbackId, "onConnectFailed");
                event.getData().putString("Error", e.getMessage());
                EventCache.getInstance().postEvent(event);
              }
            })
        .start();
  }

  @Rpc(description = "Listen for insecure RFCOMM connection-oriented channels.")
  public JSONObject btListenUsingInsecureRfcommWithServiceRecord(String name, String uuid)
      throws Throwable {
    BluetoothServerSocket serverSocket;
    try {
      serverSocket =
          bluetoothAdapter.listenUsingInsecureRfcommWithServiceRecord(name, UUID.fromString(uuid));
    } catch (IOException e) {
      throw new BluetoothSocketSnippetException("Failed to listen using RFCOMM", e);
    }
    String id = "ServerSocket-" + serverSocketIdCounter.incrementAndGet();
    serverSockets.put(id, serverSocket);

    JSONObject result = new JSONObject();
    result.put("Id", id);
    return result;
  }

  @Rpc(description = "Listen for secure RFCOMM connection-oriented channels.")
  public JSONObject btListenUsingRfcommWithServiceRecord(String name, String uuid)
      throws Throwable {
    BluetoothServerSocket serverSocket;
    try {
      serverSocket =
          bluetoothAdapter.listenUsingRfcommWithServiceRecord(name, UUID.fromString(uuid));
    } catch (IOException e) {
      throw new BluetoothSocketSnippetException("Failed to listen using RFCOMM", e);
    }
    String id = "ServerSocket-" + serverSocketIdCounter.incrementAndGet();
    serverSockets.put(id, serverSocket);

    JSONObject result = new JSONObject();
    result.put("Id", id);
    return result;
  }

  @AsyncRpc(description = "Connect to a remote RFCOMM UUID.")
  public void btRfcommConnect(String callbackId, String deviceAddress, String uuid, boolean secure)
      throws Throwable {
    BluetoothDevice device = bluetoothAdapter.getRemoteDevice(deviceAddress);
    new Thread(
            () -> {
              try {
                BluetoothSocket socket;
                if (secure) {
                  socket = device.createRfcommSocketToServiceRecord(UUID.fromString(uuid));
                } else {
                  socket = device.createInsecureRfcommSocketToServiceRecord(UUID.fromString(uuid));
                }

                socket.connect();

                String socketId = "Socket-" + socketIdCounter.incrementAndGet();
                sockets.put(socketId, socket);

                SnippetEvent event = new SnippetEvent(callbackId, "onConnectSuccess");
                event.getData().putString("SocketId", socketId);
                EventCache.getInstance().postEvent(event);
              } catch (IOException e) {
                Log.e("Failed to connect", e);
                SnippetEvent event = new SnippetEvent(callbackId, "onConnectFailed");
                event.getData().putString("Error", e.getMessage());
                EventCache.getInstance().postEvent(event);
              }
            })
        .start();
  }

  @Rpc(description = "Write data to a socket.")
  public void btSocketWrite(String socketId, String dataB64) throws Throwable {
    BluetoothSocket socket = sockets.get(socketId);
    if (socket == null) {
      throw new BluetoothSocketSnippetException("No socket with ID: " + socketId);
    }
    try {
      OutputStream os = socket.getOutputStream();
      os.write(Base64.decode(dataB64, Base64.DEFAULT));
      os.flush();
    } catch (IOException e) {
      throw new BluetoothSocketSnippetException("Failed to write to socket", e);
    }
  }

  @AsyncRpc(description = "Start reading data from a socket.")
  public void btSocketStartReadLoop(String callbackId, String socketId) throws Throwable {
    BluetoothSocket socket = sockets.get(socketId);
    if (socket == null) {
      throw new BluetoothSocketSnippetException("No socket with ID: " + socketId);
    }
    new Thread(
            () -> {
              try {
                InputStream is = socket.getInputStream();
                byte[] buffer = new byte[1024];
                int bytes;
                while (true) {
                  bytes = is.read(buffer);
                  if (bytes == -1) {
                    SnippetEvent event = new SnippetEvent(callbackId, "onSocketEvent");
                    event.getData().putString("Type", "Closed");
                    EventCache.getInstance().postEvent(event);
                    break;
                  }
                  byte[] data = Arrays.copyOf(buffer, bytes);
                  String dataB64 = Base64.encodeToString(data, Base64.DEFAULT);

                  SnippetEvent event = new SnippetEvent(callbackId, "onSocketEvent");
                  event.getData().putString("Type", "Data");
                  event.getData().putString("Data", dataB64);
                  EventCache.getInstance().postEvent(event);
                }
              } catch (IOException e) {
                Log.e("Read error or socket closed", e);
                SnippetEvent event = new SnippetEvent(callbackId, "onSocketEvent");
                event.getData().putString("Type", "Error");
                event.getData().putString("Error", e.getMessage());
                EventCache.getInstance().postEvent(event);
              }
            })
        .start();
  }

  @Rpc(description = "Get the connection type of a socket.")
  public int btSocketGetConnectionType(String socketId) throws Throwable {
    BluetoothSocket socket = sockets.get(socketId);
    if (socket == null) {
      throw new BluetoothSocketSnippetException("No socket with ID: " + socketId);
    }
    return socket.getConnectionType();
  }

  @Rpc(description = "Close a socket.")
  public void btSocketClose(String socketId) throws Throwable {
    BluetoothSocket socket = sockets.remove(socketId);
    if (socket != null) {
      try {
        socket.close();
      } catch (IOException e) {
        throw new BluetoothSocketSnippetException("Failed to close socket", e);
      }
    }
  }

  @Rpc(description = "Close a server socket.")
  public void btServerSocketClose(String serverSocketId) throws Throwable {
    BluetoothServerSocket serverSocket = serverSockets.remove(serverSocketId);
    if (serverSocket != null) {
      try {
        serverSocket.close();
      } catch (IOException e) {
        throw new BluetoothSocketSnippetException("Failed to close server socket", e);
      }
    }
  }

  @Override
  public void shutdown() {
    for (BluetoothSocket socket : sockets.values()) {
      try {
        socket.close();
      } catch (IOException e) {
        Log.e("Failed to close socket during shutdown", e);
      }
    }
    sockets.clear();

    for (BluetoothServerSocket serverSocket : serverSockets.values()) {
      try {
        serverSocket.close();
      } catch (IOException e) {
        Log.e("Failed to close server socket during shutdown", e);
      }
    }
    serverSockets.clear();
  }
}
