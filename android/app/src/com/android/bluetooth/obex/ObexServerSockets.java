/*
 * Copyright (C) 2015 Samsung System LSI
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

package com.android.bluetooth.obex;

import android.annotation.IntDef;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothServerSocket;
import android.bluetooth.BluetoothSocket;
import android.bluetooth.State;
import android.util.Log;

import com.android.bluetooth.btservice.AdapterService;
import com.android.obex.ResponseCodes;
import com.android.obex.ServerSession;

import java.io.IOException;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.util.Objects;
import java.util.Optional;

/**
 * Wraps multiple BluetoothServerSocket objects to make it possible to accept connections on RFCOMM,
 * L2CAP, or both channels in parallel.<br>
 * Create an instance using {@link Builder}, which will block until the sockets have been created
 * and channel numbers have been assigned.<br>
 * Use {@link #getRfcommChannel()} and {@link #getL2capPsm()} to get the channel numbers to put into
 * the SDP record.<br>
 * Call {@link #shutdown(boolean)} to terminate the accept threads.<br>
 * A reference to an object of this type cannot be reused, and the {@link BluetoothServerSocket}
 * object references passed to this object will be closed by this object, hence cannot be reused
 * either (This is needed, as the only way to interrupt an accept call is to close the socket...)
 * <br>
 * When a connection is accepted, {@link IObexConnectionHandler#onConnect(BluetoothDevice,
 * BluetoothSocket)} will be called.<br>
 * If the an error occur while waiting for an incoming connection {@link
 * IObexConnectionHandler#onConnect(BluetoothDevice, BluetoothSocket)} will be called.<br>
 * In both cases the {@link ObexServerSockets} object have terminated, and a new must be created.
 */
public class ObexServerSockets {
    private static final String TAG = ObexServerSockets.class.getSimpleName();

    public static final int TRANSPORT_RFCOMM = 1 << 0;
    public static final int TRANSPORT_L2CAP = 1 << 1;
    public static final int TRANSPORT_DUAL = TRANSPORT_RFCOMM | TRANSPORT_L2CAP;

    @Retention(RetentionPolicy.SOURCE)
    @IntDef(
            flag = true,
            prefix = {"TRANSPORT_"},
            value = {TRANSPORT_RFCOMM, TRANSPORT_L2CAP, TRANSPORT_DUAL})
    public @interface Transport {}

    /**
     * Builder for {@link ObexServerSockets}.
     *
     * <p>By default, the builder configures secure sockets ({@code isSecure = true}) and dual
     * transport ({@link #TRANSPORT_DUAL}).
     */
    public static class Builder {
        private final AdapterService mAdapterService;
        private final IObexConnectionHandler mConnHandler;
        private boolean mIsSecure = true;
        private @Transport int mTransport = TRANSPORT_DUAL;

        public Builder(AdapterService adapterService, IObexConnectionHandler connHandler) {
            mAdapterService = Objects.requireNonNull(adapterService);
            mConnHandler = Objects.requireNonNull(connHandler);
        }

        /**
         * Set whether the created server sockets should be secure or insecure.
         *
         * <p>The default value is {@code true} (secure).
         *
         * @param isSecure true for secure sockets, false for insecure sockets
         * @return this Builder instance
         */
        public Builder setSecure(boolean isSecure) {
            mIsSecure = isSecure;
            return this;
        }

        /**
         * Set the transport types (RFCOMM, L2CAP, or DUAL) for the server sockets.
         *
         * <p>The default value is {@link #TRANSPORT_DUAL}.
         *
         * @param transport transport flags
         * @return this Builder instance
         */
        public Builder setTransport(@Transport int transport) {
            mTransport = transport;
            return this;
        }

        /**
         * Build and return an {@link ObexServerSockets} instance.
         *
         * @return a reference to a {@link ObexServerSockets} object instance, or null if error.
         */
        public ObexServerSockets build() {
            return ObexServerSockets.create(mAdapterService, mConnHandler, mIsSecure, mTransport);
        }
    }

    private final AdapterService mAdapterService;
    private final IObexConnectionHandler mConnHandler;
    private final Optional<BluetoothServerSocket> mRfcommSocket;
    private final Optional<BluetoothServerSocket> mL2capSocket;

    /* Handles to the accept threads. Needed for shutdown. */
    private SocketAcceptThread mRfcommThread;
    private SocketAcceptThread mL2capThread;

    private ObexServerSockets(
            AdapterService adapterService,
            IObexConnectionHandler connHandler,
            BluetoothServerSocket rfcommSocket,
            BluetoothServerSocket l2capSocket) {
        mAdapterService = adapterService;
        mConnHandler = connHandler;
        mRfcommSocket = Optional.ofNullable(rfcommSocket);
        mL2capSocket = Optional.ofNullable(l2capSocket);
    }

    private static final int CREATE_RETRY_TIME = 10;

    /**
     * Creates an RFCOMM {@link BluetoothServerSocket} and a L2CAP {@link BluetoothServerSocket}
     * with specific l2cap and RFCOMM channel numbers. It is the responsibility of the caller to
     * ensure the numbers are free and can be used, e.g. by calling {@link #getL2capPsm()} and
     * {@link #getRfcommChannel()} in {@link ObexServerSockets}.
     *
     * @param validator a reference to the {@link IObexConnectionHandler} object to call to validate
     *     an incoming connection.
     * @param isSecure boolean flag to determine whether socket would be secured or insecure.
     * @return a reference to a {@link ObexServerSockets} object instance.
     *     <p>TODO: Make public when it becomes possible to determine that the listen-call failed
     *     due to channel-in-use.
     */
    private static ObexServerSockets create(
            AdapterService adapterService,
            IObexConnectionHandler validator,
            boolean isSecure,
            @Transport int transport) {
        Log.d(TAG, "create()");

        if ((transport & TRANSPORT_DUAL) == 0) {
            throw new IllegalArgumentException("At least one transport must be specified");
        }

        BluetoothServerSocket rfcommSocket = null;
        BluetoothServerSocket l2capSocket = null;
        boolean initSocketOK = false;

        final var adapter =
                adapterService
                        .createAttributionContext("Bluetooth/OBEX")
                        .getSystemService(BluetoothManager.class)
                        .getAdapter();

        // It's possible that create will fail in some cases. retry for 10 times
        for (int i = 0; i < CREATE_RETRY_TIME; i++) {
            initSocketOK = true;
            try {
                if ((transport & TRANSPORT_RFCOMM) != 0 && rfcommSocket == null) {
                    if (isSecure) {
                        rfcommSocket = adapter.listenUsingRfcommOn();
                    } else {
                        rfcommSocket = adapter.listenUsingInsecureRfcommOn();
                    }
                }
                if ((transport & TRANSPORT_L2CAP) != 0 && l2capSocket == null) {
                    if (isSecure) {
                        l2capSocket =
                                adapter.listenUsingL2capOn(
                                        BluetoothAdapter.SOCKET_CHANNEL_AUTO_STATIC_NO_SDP);
                    } else {
                        l2capSocket =
                                adapter.listenUsingInsecureL2capOn(
                                        BluetoothAdapter.SOCKET_CHANNEL_AUTO_STATIC_NO_SDP);
                    }
                }
            } catch (IOException e) {
                Log.e(TAG, "Error create ServerSockets ", e);
                initSocketOK = false;
            } catch (SecurityException e) {
                Log.e(TAG, "Error create ServerSockets ", e);
                initSocketOK = false;
                break;
            }
            if (!initSocketOK) {
                // Need to break out of this loop if BT is being turned off.
                int state = adapter.getState();
                if ((state != State.TURNING_ON) && (state != State.ON)) {
                    Log.w(TAG, "initServerSockets failed as BT is (being) turned off");
                    break;
                }
                try {
                    Log.v(TAG, "waiting 300 ms...");
                    Thread.sleep(300);
                } catch (InterruptedException e) {
                    Log.e(TAG, "create() was interrupted");
                }
            } else {
                break;
            }
        }

        if (initSocketOK) {
            Log.d(TAG, "Succeed to create listening sockets ");
            ObexServerSockets sockets =
                    new ObexServerSockets(adapterService, validator, rfcommSocket, l2capSocket);
            sockets.startAccept();
            return sockets;
        } else {
            Log.e(TAG, "Error to create listening socket after " + CREATE_RETRY_TIME + " try");
            return null;
        }
    }

    /**
     * Returns the channel number assigned to the RFCOMM socket. This will be a static value, that
     * should be reused for multiple connections.
     *
     * @return the RFCOMM channel number
     */
    public int getRfcommChannel() {
        return mRfcommSocket.map(BluetoothServerSocket::getChannel).orElse(-1);
    }

    /**
     * Returns the channel number assigned to the L2CAP socket. This will be a static value, that
     * should be reused for multiple connections.
     *
     * @return the L2CAP channel number
     */
    public int getL2capPsm() {
        return mL2capSocket.map(BluetoothServerSocket::getChannel).orElse(-1);
    }

    /**
     * Initiate the accept threads. Will create a thread for each socket type. an incoming
     * connection will be signaled to the {@link IObexConnectionValidator#onConnect()}, at which
     * point both threads will exit.
     */
    private void startAccept() {
        Log.d(TAG, "startAccept()");

        mRfcommSocket.ifPresent(
                socket -> {
                    mRfcommThread = new SocketAcceptThread(socket);
                    mRfcommThread.start();
                });

        mL2capSocket.ifPresent(
                socket -> {
                    mL2capThread = new SocketAcceptThread(socket);
                    mL2capThread.start();
                });
    }

    /**
     * Called from the AcceptThreads to signal an incoming connection.
     *
     * @param device the connecting device.
     * @param conSocket the socket associated with the connection.
     * @return true if the connection is accepted, false otherwise.
     */
    private synchronized boolean onConnect(BluetoothDevice device, BluetoothSocket conSocket) {
        Log.d(TAG, "onConnect() socket: " + conSocket);
        return mConnHandler.onConnect(device, conSocket);
    }

    /** Signal to the {@link IObexConnectionHandler} that an error have occurred. */
    private synchronized void onAcceptFailed() {
        shutdown(false);
        if (mAdapterService.getState() == State.ON) {
            Log.d(TAG, "onAcceptFailed() calling shutdown...");
            mConnHandler.onAcceptFailed();
        }
    }

    /**
     * Terminate any running accept threads
     *
     * @param block Set true to block the calling thread until the AcceptThreads has ended execution
     */
    public synchronized void shutdown(boolean block) {
        Log.d(TAG, "shutdown(block = " + block + ")");
        if (mRfcommThread != null) {
            mRfcommThread.shutdown();
        }
        if (mL2capThread != null) {
            mL2capThread.shutdown();
        }
        if (block) {
            while (mRfcommThread != null || mL2capThread != null) {
                try {
                    if (mRfcommThread != null) {
                        mRfcommThread.join();
                        mRfcommThread = null;
                    }
                    if (mL2capThread != null) {
                        mL2capThread.join();
                        mL2capThread = null;
                    }
                } catch (InterruptedException e) {
                    Log.i(TAG, "shutdown() interrupted, continue waiting...", e);
                }
            }
        } else {
            mRfcommThread = null;
            mL2capThread = null;
        }
    }

    /**
     * A thread that runs in the background waiting for remote an incoming connect. Once a remote
     * socket connects, this thread will be shutdown. When the remote disconnect, this thread shall
     * be restarted to accept a new connection.
     */
    private class SocketAcceptThread extends Thread {

        private boolean mStopped = false;
        private final BluetoothServerSocket mServerSocket;

        /**
         * Create a SocketAcceptThread
         *
         * @param serverSocket shall never be null.
         * @throws IllegalArgumentException if {@code serverSocket} is null
         */
        SocketAcceptThread(BluetoothServerSocket serverSocket) {
            if (serverSocket == null) {
                throw new IllegalArgumentException("serverSocket cannot be null");
            }
            mServerSocket = serverSocket;
        }

        /**
         * Run until shutdown of BT. Accept incoming connections and reject if needed. Keep
         * accepting incoming connections.
         */
        @Override
        public void run() {
            try {
                while (!mStopped) {
                    BluetoothSocket connSocket;
                    BluetoothDevice device;

                    try {
                        Log.d(TAG, "Accepting socket connection...");

                        connSocket = mServerSocket.accept();
                        Log.d(TAG, "Accepted socket connection from: " + mServerSocket);

                        if (connSocket == null) {
                            // TODO: Do we need a max error count, to avoid spinning?
                            Log.w(TAG, "connSocket is null - reattempt accept");
                            continue;
                        }
                        device = connSocket.getRemoteDevice();

                        if (device == null) {
                            Log.i(TAG, "getRemoteDevice() = null - reattempt accept");
                            try {
                                connSocket.close();
                            } catch (IOException e) {
                                Log.w(TAG, "Error closing the socket. ignoring...", e);
                            }
                            continue;
                        }

                        /* Signal to the service that we have received an incoming connection.
                         */
                        boolean isValid = ObexServerSockets.this.onConnect(device, connSocket);

                        if (!isValid) {
                            /* Close connection if we already have a connection with another device
                             * by responding to the OBEX connect request. */
                            Log.i(TAG, "RemoteDevice is invalid - creating ObexRejectServer.");
                            BluetoothObexTransport obexTrans =
                                    new BluetoothObexTransport(mAdapterService, connSocket);
                            // Create and detach a self destructing ServerSession to respond to any
                            // incoming OBEX signals.
                            new ServerSession(
                                    obexTrans,
                                    new ObexRejectServer(
                                            ResponseCodes.OBEX_HTTP_UNAVAILABLE, connSocket),
                                    null);
                            // Close the connection socket to prevent resource leaks.

                            connSocket.close();

                            // now wait for a new connect
                        } else {
                            // now wait for a new connect
                        }
                    } catch (IOException ex) {
                        if (mStopped) {
                            // Expected exception because of shutdown.
                        } else {
                            Log.w(TAG, "Accept exception for " + mServerSocket, ex);
                            ObexServerSockets.this.onAcceptFailed();
                        }
                        mStopped = true;
                    }
                } // End while()
            } finally {
                Log.d(TAG, "AcceptThread ended for: " + mServerSocket);
            }
        }

        /**
         * Shuts down the accept threads, and closes the ServerSockets, causing all related
         * BluetoothSockets to disconnect, hence do not call until all all accepted connections are
         * ready to be disconnected.
         */
        void shutdown() {
            if (!mStopped) {
                mStopped = true;
                // TODO: According to the documentation, this should not close the accepted
                //       sockets - and that is true, but it closes the l2cap connections, and
                //       therefore it implicitly also closes the accepted sockets...
                try {
                    mServerSocket.close();
                } catch (IOException e) {
                    Log.w(TAG, "Exception while thread shutdown:", e);
                }
            }
            // If called from another thread, interrupt the thread
            if (!Thread.currentThread().equals(this)) {
                // TODO: Will this interrupt the thread if it is blocked in synchronized?
                // Else: change to use InterruptibleLock
                Log.d(TAG, "shutdown called from another thread - interrupt().");
                interrupt();
            }
        }
    }
}
