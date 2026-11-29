package com.termux.nix;

import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.SystemClock;

import com.termux.shared.logger.Logger;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Timer;
import java.util.TimerTask;

/** Private, versioned control socket for the Peerimeter VPN integration. */
public final class PeerimeterVpnIpcServer {

    public static final String SOCKET_NAME = "peerimeter-vpn-v1";

    private static final String LOG_TAG = "PeerimeterVpnIpc";
    private static final int PROTOCOL_VERSION = 1;
    private static final int MAX_MESSAGE_BYTES = 65_536;
    private static final int REQUEST_TIMEOUT_MILLIS = 5_000;
    private static final int MAX_BIND_ATTEMPTS = 5;
    private static final long BIND_RETRY_DELAY_MILLIS = 1_000;
    private static final Timer REQUEST_TIMEOUTS = new Timer("peerimeter-vpn-request-timeouts", true);
    private static Thread listener;

    private PeerimeterVpnIpcServer() {}

    public static synchronized void start(android.content.Context context) {
        if (listener != null) return;

        listener = new Thread(() -> serve(context), "peerimeter-vpn-ipc");
        listener.setDaemon(true);
        listener.start();
    }

    private static void serve(android.content.Context context) {
        try (LocalServerSocket server = bind()) {
            Logger.logInfo(LOG_TAG, "Listening on the private Peerimeter VPN socket");
            while (!Thread.currentThread().isInterrupted()) {
                try (LocalSocket client = server.accept()) {
                    if (client.getPeerCredentials().getUid() != context.getApplicationInfo().uid) {
                        continue;
                    }
                    handle(client);
                } catch (IOException | JSONException | RuntimeException e) {
                    Logger.logDebug(LOG_TAG, "Rejected an invalid local request");
                }
            }
        } catch (IOException e) {
            Logger.logStackTraceWithMessage(LOG_TAG, "VPN control socket stopped", e);
        } finally {
            synchronized (PeerimeterVpnIpcServer.class) {
                if (listener == Thread.currentThread()) listener = null;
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

    private static void handle(LocalSocket client) throws IOException, JSONException {
        JSONObject request = new JSONObject(readMessage(client));
        String requestId = request.optString("request_id", "");
        int version = request.optInt("version", -1);
        String operation = request.optString("operation", "");

        JSONObject response = new JSONObject();
        response.put("version", PROTOCOL_VERSION);
        response.put("request_id", requestId);
        if (requestId.isEmpty() || requestId.length() > 64) {
            response.put("ok", false);
            response.put("error", error("invalid_request", "request_id must contain 1 to 64 characters"));
        } else if (version != PROTOCOL_VERSION) {
            response.put("ok", false);
            response.put("error", error("unsupported_version", "supported protocol version is 1"));
        } else if (!"PING".equals(operation)) {
            response.put("ok", false);
            response.put("error", error("unsupported_operation", "only PING is currently available"));
        } else {
            response.put("ok", true);
            response.put("service_state", "unavailable");
            response.put("capabilities", new org.json.JSONArray());
        }

        OutputStream output = client.getOutputStream();
        output.write((response.toString() + "\n").getBytes(StandardCharsets.UTF_8));
        output.flush();
    }

    private static JSONObject error(String code, String message) throws JSONException {
        JSONObject error = new JSONObject();
        error.put("code", code);
        error.put("message", message);
        return error;
    }

    private static String readMessage(LocalSocket client) throws IOException {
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
        try {
            while (message.size() <= MAX_MESSAGE_BYTES) {
                long remainingMillis = deadline - SystemClock.elapsedRealtime();
                if (remainingMillis <= 0) throw new IOException("request timed out");
                client.setSoTimeout((int) remainingMillis);
                int value = input.read();
                if (value < 0) throw new IOException("request ended before newline");
                if (value == '\n') return message.toString("UTF-8");
                message.write(value);
            }
            throw new IOException("request exceeds the maximum size");
        } finally {
            timeout.cancel();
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
