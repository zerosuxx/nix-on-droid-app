package com.termux.nix;

import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;

import com.termux.shared.logger.Logger;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.Timer;
import java.util.TimerTask;

/** Private, versioned control socket for the Peerimeter VPN integration. */
public final class PeerimeterVpnIpcServer {

    public static final String SOCKET_NAME = "peerimeter-vpn-v1";

    private static final String LOG_TAG = "PeerimeterVpnIpc";
    private static final int PROTOCOL_VERSION = 1;
    static final int MAX_MESSAGE_BYTES = 65_536;
    private static final int REQUEST_TIMEOUT_MILLIS = 5_000;
    private static final int MAX_BIND_ATTEMPTS = 5;
    private static final long BIND_RETRY_DELAY_MILLIS = 1_000;
    private static final long MAX_BIND_RETRY_DELAY_MILLIS = 30_000;
    private static final Timer REQUEST_TIMEOUTS = new Timer("peerimeter-vpn-request-timeouts", true);
    private static final Object START_TRANSACTION_LOCK = new Object();
    private static Thread listener;

    private PeerimeterVpnIpcServer() {}

    public static synchronized void start(android.content.Context context) {
        if (listener != null) return;

        listener = new Thread(() -> serve(context), "peerimeter-vpn-ipc");
        listener.setDaemon(true);
        listener.start();
    }

    private static void serve(android.content.Context context) {
        long retryDelay = BIND_RETRY_DELAY_MILLIS;
        try {
            while (!Thread.currentThread().isInterrupted()) {
                try (LocalServerSocket server = bind()) {
                    Logger.logInfo(LOG_TAG, "Listening on the private Peerimeter VPN socket");
                    serveClients(context, server);
                    retryDelay = BIND_RETRY_DELAY_MILLIS;
                } catch (IOException e) {
                    if (Thread.currentThread().isInterrupted()) break;
                    Logger.logStackTraceWithMessage(LOG_TAG, "VPN control socket stopped; retrying", e);
                    try {
                        Thread.sleep(retryDelay);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                    retryDelay = nextBindRetryDelay(retryDelay);
                }
            }
        } finally {
            synchronized (PeerimeterVpnIpcServer.class) {
                if (listener == Thread.currentThread()) listener = null;
            }
        }
    }

    private static void serveClients(android.content.Context context, LocalServerSocket server) throws IOException {
        ThreadPoolExecutor clients = new ThreadPoolExecutor(4, 4, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(16), new ThreadPoolExecutor.AbortPolicy());
        try {
            while (!Thread.currentThread().isInterrupted()) {
                LocalSocket client = server.accept();
                if (client.getPeerCredentials().getUid() != context.getApplicationInfo().uid) {
                    client.close();
                    continue;
                }
                try {
                    clients.execute(new ClientRequest(context, client));
                } catch (RejectedExecutionException e) {
                    client.close();
                    Logger.logDebug(LOG_TAG, "Rejected a request while VPN control workers are busy");
                }
            }
        } finally {
            for (Runnable queued : clients.shutdownNow()) {
                if (queued instanceof ClientRequest) ((ClientRequest) queued).closeSocket();
            }
        }
    }

    static long nextBindRetryDelay(long currentDelay) {
        return Math.min(currentDelay * 2, MAX_BIND_RETRY_DELAY_MILLIS);
    }

    private static void handleClient(android.content.Context context, LocalSocket client) {
        try (LocalSocket accepted = client) {
            handle(context, accepted);
        } catch (IOException | JSONException | RuntimeException e) {
            Logger.logDebug(LOG_TAG, "Rejected an invalid local request");
        }
    }

    private static final class ClientRequest implements Runnable {
        private final android.content.Context context;
        private final LocalSocket client;

        ClientRequest(android.content.Context context, LocalSocket client) {
            this.context = context;
            this.client = client;
        }

        @Override public void run() { handleClient(context, client); }

        void closeSocket() {
            try {
                client.close();
            } catch (IOException e) {
                Logger.logDebug(LOG_TAG, "Failed to close a queued VPN control socket");
            }
        }
    }

    private static LocalServerSocket bind() throws IOException {
        IOException lastError = null;
        for (int attempt = 1; attempt <= MAX_BIND_ATTEMPTS; attempt++) {
            try {
                return new LocalServerSocket(SOCKET_NAME);
            } catch (IOException e) {
                lastError = e;
                if (attempt == MAX_BIND_ATTEMPTS) break;
                try {
                    Thread.sleep(BIND_RETRY_DELAY_MILLIS);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted while starting VPN control socket", interrupted);
                }
            }
        }
        throw lastError;
    }

    private static void handle(android.content.Context context, LocalSocket client) throws IOException, JSONException {
        IpcRequest ipcRequest = readMessage(client);
        FileDescriptor[] receivedFileDescriptors = ipcRequest.fileDescriptors;
        ParcelFileDescriptor responseFileDescriptor = null;
        try {
        JSONObject request = new JSONObject(ipcRequest.json);
        String requestId = request.optString("request_id", "");
        int version = request.optInt("version", -1);
        String operation = request.optString("operation", "");
        boolean validRequestId = isValidRequestId(requestId);

        JSONObject response = new JSONObject();
        response.put("version", PROTOCOL_VERSION);
        if (validRequestId) response.put("request_id", requestId);
        if (!validRequestId) {
            response.put("ok", false);
            response.put("error", error("invalid_request", "request_id must contain 1 to 64 characters"));
        } else if (version != PROTOCOL_VERSION) {
            response.put("ok", false);
            response.put("error", error("unsupported_version", "supported protocol version is 1"));
        } else if (receivedFileDescriptors != null && receivedFileDescriptors.length > 0
                && !"PROTECT_SOCKET".equals(operation)) {
            response.put("ok", false);
            response.put("error", error("unexpected_descriptor", "file descriptors are accepted only by PROTECT_SOCKET"));
        } else {
            try {
                JSONObject result;
                switch (operation) {
                    case "PING":
                        result = new JSONObject();
                        result.put("service_state", "ready");
                        result.put("capabilities", new org.json.JSONArray()
                                .put("START").put("STATUS").put("WG").put("STOP")
                                .put("PROTECT_SOCKET"));
                        break;
                    case "START": {
                        synchronized (START_TRANSACTION_LOCK) {
                            String networkId = request.optString("network_id", "");
                            String sessionId = request.optString("session_id", "");
                            String engine = request.optString("engine", "");
                            boolean reusable = "userspace".equals(engine)
                                    && PeerimeterVpnController.ownsReusableUserspaceTunnel(networkId, sessionId,
                                    request.optString("interface_name", ""),
                                    request.optString("wireguard_config", ""));
                            result = PeerimeterVpnController.start(context, request);
                            if ("userspace".equals(engine)) {
                                try {
                                    responseFileDescriptor = PeerimeterVpnController.duplicateAgentTun(networkId, sessionId);
                                } catch (Exception e) {
                                    if (!reusable) {
                                        try {
                                            PeerimeterVpnController.stop(networkId, sessionId);
                                        } catch (Exception rollbackError) {
                                            e.addSuppressed(rollbackError);
                                        }
                                    }
                                    throw e;
                                }
                            }
                        }
                        break;
                    }
                    case "STATUS":
                    case "WG":
                        result = PeerimeterVpnController.status(context);
                        break;
                    case "STOP":
                        result = PeerimeterVpnController.stop(request.optString("network_id", ""),
                                request.optString("session_id", ""));
                        break;
                    case "PROTECT_SOCKET":
                        if (receivedFileDescriptors == null || receivedFileDescriptors.length != 1) {
                            throw new PeerimeterVpnController.RequestException(
                                    "socket_descriptor_required", "PROTECT_SOCKET requires exactly one UDP socket descriptor");
                        }
                        PeerimeterVpnController.protectAgentSocket(request.optString("network_id", ""),
                                request.optString("session_id", ""), receivedFileDescriptors[0]);
                        result = new JSONObject();
                        result.put("protected", true);
                        break;
                    default:
                        throw new PeerimeterVpnController.RequestException(
                                "unsupported_operation", "supported operations are PING, START, STATUS, WG, STOP and PROTECT_SOCKET");
                }
                response.put("ok", true);
                java.util.Iterator<String> keys = result.keys();
                while (keys.hasNext()) {
                    String key = keys.next();
                    response.put(key, result.get(key));
                }
            } catch (PeerimeterVpnController.RequestException e) {
                response.put("ok", false);
                response.put("error", error(e.code, e.getMessage()));
            } catch (Exception e) {
                response.put("ok", false);
                response.put("error", error("operation_failed", "VPN operation failed; check app permission and tunnel state"));
            }
        }

        writeResponse(client, response, responseFileDescriptor, validRequestId, requestId);
        } finally {
            closeReceivedDescriptors(receivedFileDescriptors);
            if (responseFileDescriptor != null) responseFileDescriptor.close();
        }
    }

    private static void writeResponse(LocalSocket client, JSONObject response, ParcelFileDescriptor descriptor,
                                      boolean validRequestId, String requestId) throws IOException, JSONException {
        byte[] encoded = (response.toString() + "\n").getBytes(StandardCharsets.UTF_8);
        if (encoded.length > MAX_MESSAGE_BYTES) {
            response = new JSONObject();
            response.put("version", PROTOCOL_VERSION);
            if (validRequestId) response.put("request_id", requestId);
            response.put("ok", false);
            response.put("error", error("response_too_large", "VPN status exceeds the 64 KiB response limit"));
            encoded = (response.toString() + "\n").getBytes(StandardCharsets.UTF_8);
            descriptor = null;
        }
        if (descriptor != null) {
            client.setFileDescriptorsForSend(new FileDescriptor[]{descriptor.getFileDescriptor()});
        }
        OutputStream output = client.getOutputStream();
        output.write(encoded);
        output.flush();
    }

    private static void closeReceivedDescriptors(FileDescriptor[] descriptors) {
        if (descriptors == null) return;
        for (FileDescriptor descriptor : descriptors) {
            if (descriptor == null || !descriptor.valid()) continue;
            try {
                Os.close(descriptor);
            } catch (ErrnoException e) {
                Logger.logDebug(LOG_TAG, "Failed to close a received UDP socket descriptor");
            }
        }
    }

    private static JSONObject error(String code, String message) throws JSONException {
        JSONObject error = new JSONObject();
        error.put("code", code);
        error.put("message", message);
        return error;
    }

    static boolean isValidRequestId(String requestId) {
        return !requestId.isEmpty() && requestId.length() <= 64;
    }

    private static IpcRequest readMessage(LocalSocket client) throws IOException {
        InputStream input = client.getInputStream();
        long deadline = SystemClock.elapsedRealtime() + REQUEST_TIMEOUT_MILLIS;
        TimerTask timeout = new TimerTask() {
            @Override
            public void run() {
                closeTimedOutClient(client);
            }
        };
        REQUEST_TIMEOUTS.schedule(timeout, REQUEST_TIMEOUT_MILLIS);
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        List<FileDescriptor> fileDescriptors = new ArrayList<>();
        boolean descriptorsTransferred = false;
        try {
            while (message.size() <= MAX_MESSAGE_BYTES) {
                long remainingMillis = deadline - SystemClock.elapsedRealtime();
                if (remainingMillis <= 0) throw new IOException("request timed out");
                client.setSoTimeout((int) remainingMillis);
                int value = input.read();
                if (value < 0) throw new IOException("request ended before newline");
                FileDescriptor[] received = client.getAncillaryFileDescriptors();
                if (received != null) {
                    for (FileDescriptor descriptor : received) fileDescriptors.add(descriptor);
                }
                if (fileDescriptors.size() > 8) throw new IOException("request contains too many file descriptors");
                if (value == '\n') {
                    IpcRequest request = new IpcRequest(message.toString("UTF-8"),
                            fileDescriptors.toArray(new FileDescriptor[0]));
                    descriptorsTransferred = true;
                    return request;
                }
                message.write(value);
            }
            throw new IOException("request exceeds the maximum size");
        } finally {
            timeout.cancel();
            if (!descriptorsTransferred && !fileDescriptors.isEmpty()) {
                closeReceivedDescriptors(fileDescriptors.toArray(new FileDescriptor[0]));
            }
        }
    }

    private static final class IpcRequest {
        final String json;
        final FileDescriptor[] fileDescriptors;

        IpcRequest(String requestJson, FileDescriptor[] descriptors) {
            json = requestJson;
            fileDescriptors = descriptors;
        }
    }

    private static void closeTimedOutClient(LocalSocket client) {
        try {
            client.shutdownInput();
        } catch (IOException e) {
            Logger.logDebug(LOG_TAG, "Failed to stop a timed out IPC read");
        }
        try {
            client.close();
        } catch (IOException e) {
            Logger.logDebug(LOG_TAG, "Failed to close a timed out IPC client");
        }
    }
}
