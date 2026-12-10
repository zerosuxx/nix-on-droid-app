package com.termux.nix;

import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;

import com.wireguard.android.backend.GoBackend;
import com.wireguard.android.backend.Statistics;
import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.Config;
import com.wireguard.config.InetAddresses;
import com.wireguard.config.Peer;
import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyFormatException;
import com.termux.shared.logger.Logger;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.FileDescriptor;
import java.io.IOException;
import java.net.InetAddress;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Owns the single Peerimeter tunnel managed through the private local API. */
final class PeerimeterVpnController {
    private static final String LOG_TAG = "PeerimeterVpnController";
    private static final String ENGINE_LIBRARY = "library";
    private static final String ENGINE_USERSPACE = "userspace";
    private static final Object LOCK = new Object();
    private static final long CONSENT_TIMEOUT_SECONDS = 120;
    private static final long BACKEND_STOP_TIMEOUT_MILLIS = 10_000;
    private static final int MAX_RUNTIME_ENDPOINT_BYTES = 96;
    private static final ScheduledExecutorService CLEANUP = Executors.newSingleThreadScheduledExecutor(runnable -> {
        Thread thread = new Thread(runnable, "peerimeter-vpn-cleanup");
        thread.setDaemon(true);
        return thread;
    });
    private static Context appContext;
    private static GoBackend backend;
    private static ManagedTunnel tunnel;
    private static Config activeConfig;
    private static String activeNetworkId;
    private static String activeSessionId;
    private static String activeNetworkName;
    private static String activeInterface;
    private static String activeEngine;
    private static PendingStart pendingStart;

    private PeerimeterVpnController() {}

    static JSONObject start(Context context, JSONObject request) throws Exception {
        appContext = context.getApplicationContext();
        String networkId = request.optString("network_id", "");
        String sessionId = request.optString("session_id", "");
        String networkName = request.optString("network_name", "");
        String interfaceName = request.optString("interface_name", "");
        String configText = request.optString("wireguard_config", "");
        String engine = request.optString("engine", ENGINE_LIBRARY);
        if (!ENGINE_LIBRARY.equals(engine) && !ENGINE_USERSPACE.equals(engine)) {
            throw new RequestException("unsupported_engine", "Android supports only the userspace VPN engine");
        }
        if (networkId.isEmpty() || networkId.length() > 128 || sessionId.isEmpty()
                || sessionId.length() > 64 || networkName.isEmpty()
                || interfaceName.isEmpty() || Tunnel.isNameInvalid(interfaceName)
                || configText.isEmpty() || configText.length() > 60_000) {
            throw new RequestException("invalid_config", "network identity or WireGuard configuration is invalid");
        }

        Config parsed;
        try {
            parsed = Config.parse(new BufferedReader(new StringReader(configText)));
        } catch (Exception e) {
            throw new RequestException("invalid_config", "WireGuard configuration could not be parsed");
        }
        validateNumericEndpoints(parsed);
        validateInterfaceAddresses(parsed);
        validateStatusResponseSize(networkId, networkName, interfaceName, parsed);

        PendingStart pending = null;
        synchronized (LOCK) {
            PreviousTunnel previousTunnel = null;
            if (activeNetworkId != null && !activeTunnelIsRunning()) {
                clearActive();
                contextStopForegroundService();
            }
            if (activeNetworkId != null) {
                if (!activeNetworkId.equals(networkId)) {
                    throw new RequestException("vpn_conflict", "another Peerimeter network is already active");
                }
                if (!sessionId.equals(activeSessionId)) {
                    throw new RequestException("vpn_session_conflict", "another agent session owns the active Peerimeter tunnel");
                }
                if (engine.equals(activeEngine) && activeInterface.equals(interfaceName) && activeConfig.equals(parsed)
                        && activeTunnelIsRunning()) {
                    activeNetworkName = networkName;
                    return stateResponse("connected");
                }
                previousTunnel = new PreviousTunnel(activeNetworkId, activeSessionId, activeNetworkName,
                        activeInterface, activeConfig, activeEngine);
            }
            try {
                if (previousTunnel != null) stopActiveTunnel();
                if (pendingStart != null) {
                    throw new RequestException("start_in_progress", "a VPN permission request is already in progress");
                }
                awaitOwnedVpnServiceStopped(context);
                if (previousTunnel != null) awaitPreviousVpnNetworkStopped(context);
                if (hasExistingVpn(context)) {
                    throw new RequestException("vpn_conflict", "another VPN is active; stop it before starting Peerimeter VPN");
                }
                if (VpnService.prepare(context) != null) {
                    pending = new PendingStart(networkId, sessionId, networkName, interfaceName, parsed, previousTunnel, engine);
                    pendingStart = pending;
                    Intent consent = new Intent(context, PeerimeterVpnConsentActivity.class)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            .putExtra(PeerimeterVpnConsentActivity.EXTRA_OPERATION_TOKEN, pending.token);
                    try {
                        context.startActivity(consent);
                    } catch (RuntimeException e) {
                        pendingStart = null;
                        throw new RequestException("consent_unavailable", "cannot open Android VPN permission prompt");
                    }
                } else {
                    activate(networkId, sessionId, networkName, interfaceName, parsed, engine);
                    return stateResponse("connected");
                }
            } catch (Exception e) {
                if (previousTunnel != null && activeNetworkId == null && pendingStart == null) {
                    restorePreviousTunnel(previousTunnel, e);
                }
                throw e;
            }
        }
        boolean completed;
        try {
            completed = pending.completed.await(CONSENT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            synchronized (LOCK) {
                if (pendingStart == pending) {
                    pending.expired = true;
                    pending.error = new RequestException("start_interrupted", "VPN start was interrupted");
                    pendingStart = null;
                    pending.completed.countDown();
                    PeerimeterVpnConsentActivity.cancelOperation(pending.token);
                    restorePreviousTunnel(pending.previousTunnel, pending.error);
                }
            }
            Thread.currentThread().interrupt();
            throw new RequestException("start_interrupted", "VPN start was interrupted");
        }
        if (!completed) {
            synchronized (LOCK) {
                if (pending.completed.getCount() == 0) {
                    if (pending.error != null) throw pending.error;
                    return stateResponse("connected");
                }
                pending.expired = true;
                if (pendingStart == pending) pendingStart = null;
                PeerimeterVpnConsentActivity.cancelOperation(pending.token);
                restorePreviousTunnel(pending.previousTunnel,
                        new RequestException("permission_required", "VPN permission request expired"));
            }
            throw new RequestException("permission_required", "VPN permission was not granted; rerun pma run after approving the system prompt");
        }
        if (pending.error != null) throw pending.error;
        return stateResponse("connected");
    }

    static void completeConsent(Context context, String operationToken, boolean approved) {
        synchronized (LOCK) {
            PendingStart pending = pendingStart;
            if (pending == null || !pending.token.equals(operationToken)) return;
            try {
                if (pending.expired || SystemClock.elapsedRealtime() >= pending.expiresAtElapsedMs) {
                    pending.error = new RequestException("permission_required", "VPN permission request expired; run pma run again");
                } else if (!approved || VpnService.prepare(context) != null) {
                    pending.error = new RequestException("permission_denied", "Android VPN permission was denied");
                } else {
                    activate(pending.networkId, pending.sessionId, pending.networkName,
                            pending.interfaceName, pending.config, pending.engine);
                }
            } catch (Exception e) {
                pending.error = new RequestException("start_failed", "WireGuard VPN service could not start");
            } finally {
                if (pending.error != null) restorePreviousTunnel(pending.previousTunnel, pending.error);
                pendingStart = null;
                pending.completed.countDown();
            }
        }
    }

    static JSONObject status(Context context) throws JSONException {
        synchronized (LOCK) {
            appContext = context.getApplicationContext();
            boolean connected = activeNetworkId != null && activeTunnelIsRunning();
            if (activeNetworkId != null && !connected) {
                clearActive();
                contextStopForegroundService();
            }
            String state = connected ? "connected"
                    : VpnService.prepare(context) != null ? "permission_required" : "disconnected";
            JSONObject response = stateResponse(state);
            if (!connected || activeConfig == null || ENGINE_USERSPACE.equals(activeEngine)) return response;
            response.put("snapshot", snapshot(connected));
            return response;
        }
    }

    static JSONObject stop(String requestedNetworkId, String requestedSessionId) throws Exception {
        synchronized (LOCK) {
            if (pendingStart != null) {
                if (!requestedNetworkId.isEmpty() && !requestedNetworkId.equals(pendingStart.networkId)) {
                    throw new RequestException("network_mismatch", "requested network does not match the pending Peerimeter tunnel");
                }
                if (!requestedSessionId.isEmpty() && !requestedSessionId.equals(pendingStart.sessionId)) {
                    throw new RequestException("session_mismatch", "requested session does not own the pending Peerimeter tunnel");
                }
                pendingStart.expired = true;
                pendingStart.error = new RequestException("start_cancelled", "pending VPN start was cancelled by stop");
                pendingStart.completed.countDown();
                PeerimeterVpnConsentActivity.cancelOperation(pendingStart.token);
                pendingStart = null;
            }
            if (activeNetworkId == null) {
                awaitOwnedVpnServiceStopped(appContext);
                return stateResponse("disconnected");
            }
            if (!requestedNetworkId.isEmpty() && !requestedNetworkId.equals(activeNetworkId)) {
                throw new RequestException("network_mismatch", "requested network does not match the active Peerimeter tunnel");
            }
            if (!requestedSessionId.isEmpty() && !requestedSessionId.equals(activeSessionId)) {
                throw new RequestException("session_mismatch", "requested session does not own the active Peerimeter tunnel");
            }
            stopActiveTunnel();
            awaitOwnedVpnServiceStopped(appContext);
            return stateResponse("disconnected");
        }
    }

    private static GoBackend getBackend(Context context) {
        if (context != null) appContext = context.getApplicationContext();
        if (backend == null) backend = new GoBackend(appContext);
        return backend;
    }

    private static void activate(String networkId, String sessionId, String networkName,
                                 String interfaceName, Config config, String engine) throws Exception {
        if (ENGINE_USERSPACE.equals(engine)) {
            activateAgentUserspace(networkId, sessionId, networkName, interfaceName, config);
            return;
        }
        activateLegacyBackend(getBackend(appContext), networkId, sessionId, networkName, interfaceName, config);
    }

    private static void activateLegacyBackend(GoBackend selectedBackend, String networkId, String sessionId,
                                             String networkName, String interfaceName, Config config) throws Exception {
        ManagedTunnel selectedTunnel = new ManagedTunnel(interfaceName);
        Context context = appContext;
        Intent keepAlive = new Intent(context, PeerimeterVpnForegroundService.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(keepAlive);
        else context.startService(keepAlive);
        try {
            selectedBackend.setState(selectedTunnel, Tunnel.State.UP, config);
            context.startService(keepAlive.putExtra(PeerimeterVpnForegroundService.EXTRA_CONNECTED, true));
        } catch (Exception e) {
            clearActive();
            context.stopService(keepAlive);
            context.stopService(new Intent(context, GoBackend.VpnService.class));
            backend = null;
            throw e;
        }
        backend = selectedBackend;
        tunnel = selectedTunnel;
        activeConfig = config;
        activeNetworkId = networkId;
        activeSessionId = sessionId;
        activeNetworkName = networkName;
        activeInterface = interfaceName;
        activeEngine = ENGINE_LIBRARY;
    }

    private static void activateAgentUserspace(String networkId, String sessionId, String networkName,
                                               String interfaceName, Config config) throws Exception {
        Set<String> addresses = new java.util.LinkedHashSet<>();
        for (Object address : config.getInterface().getAddresses()) addresses.add(address.toString());
        Set<String> routes = new java.util.LinkedHashSet<>();
        for (Peer peer : config.getPeers()) {
            for (Object allowedIp : peer.getAllowedIps()) routes.add(allowedIp.toString());
        }
        Set<String> dnsServers = new java.util.LinkedHashSet<>();
        for (InetAddress address : config.getInterface().getDnsServers()) dnsServers.add(address.getHostAddress());
        Set<String> dnsSearchDomains = new java.util.LinkedHashSet<>(config.getInterface().getDnsSearchDomains());
        PeerimeterAgentVpnService.startTunnel(appContext, networkId, sessionId, networkName,
                addresses.toArray(new String[0]), routes.toArray(new String[0]),
                dnsServers.toArray(new String[0]), dnsSearchDomains.toArray(new String[0]),
                config.getInterface().getMtu().orElse(1420));
        backend = null;
        tunnel = null;
        activeConfig = config;
        activeNetworkId = networkId;
        activeSessionId = sessionId;
        activeNetworkName = networkName;
        activeInterface = interfaceName;
        activeEngine = ENGINE_USERSPACE;
    }

    private static void stopActiveTunnel() throws Exception {
        if (ENGINE_USERSPACE.equals(activeEngine)) {
            PeerimeterAgentVpnService.stopTunnel(appContext, activeNetworkId, activeSessionId);
            clearActive();
            return;
        }
        GoBackend activeBackend = getBackend(null);
        ManagedTunnel activeTunnel = tunnel;
        activeBackend.setState(activeTunnel, Tunnel.State.DOWN, null);
        clearActive();
        contextStopForegroundService();
        appContext.stopService(new Intent(appContext, GoBackend.VpnService.class));
        backend = null;
    }

    private static boolean activeTunnelIsRunning() {
        if (ENGINE_USERSPACE.equals(activeEngine)) {
            return PeerimeterAgentVpnService.isActive(activeNetworkId, activeSessionId);
        }
        return backend != null && tunnel != null && backend.getState(tunnel) == Tunnel.State.UP;
    }

    static ParcelFileDescriptor duplicateAgentTun(String networkId, String sessionId) throws IOException {
        synchronized (LOCK) {
            if (!ENGINE_USERSPACE.equals(activeEngine) || !networkId.equals(activeNetworkId)
                    || !sessionId.equals(activeSessionId)) {
                throw new IOException("requested session does not own the active userspace VPN tunnel");
            }
            return PeerimeterAgentVpnService.duplicateTun(networkId, sessionId);
        }
    }

    static boolean ownsReusableUserspaceTunnel(String networkId, String sessionId,
                                               String interfaceName, String configText) {
        Config requestedConfig;
        try {
            requestedConfig = Config.parse(new BufferedReader(new StringReader(configText)));
        } catch (Exception e) {
            return false;
        }
        synchronized (LOCK) {
            return ENGINE_USERSPACE.equals(activeEngine) && networkId.equals(activeNetworkId)
                    && sessionId.equals(activeSessionId)
                    && interfaceName.equals(activeInterface) && requestedConfig.equals(activeConfig)
                    && PeerimeterAgentVpnService.isActive(networkId, sessionId);
        }
    }

    static void protectAgentSocket(String networkId, String sessionId, FileDescriptor socket) throws IOException {
        synchronized (LOCK) {
            if (!ENGINE_USERSPACE.equals(activeEngine) || !networkId.equals(activeNetworkId)
                    || !sessionId.equals(activeSessionId)) {
                throw new IOException("requested session does not own the active userspace VPN tunnel");
            }
            if (!PeerimeterAgentVpnService.protectSocket(networkId, sessionId, socket)) {
                throw new IOException("Android could not protect the WireGuard UDP socket");
            }
        }
    }

    private static void awaitOwnedVpnServiceStopped(Context context) throws Exception {
        awaitBackendServiceStopped();
        long deadline = SystemClock.elapsedRealtime() + BACKEND_STOP_TIMEOUT_MILLIS;
        while (PeerimeterAgentVpnService.isRunning()) {
            if (SystemClock.elapsedRealtime() >= deadline) {
                throw new RequestException("vpn_service_stopping", "Android VPN service is still stopping; retry the request shortly");
            }
            Thread.sleep(100);
        }
    }

    private static void awaitPreviousVpnNetworkStopped(Context context) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + BACKEND_STOP_TIMEOUT_MILLIS;
        while (hasExistingVpn(context)) {
            if (SystemClock.elapsedRealtime() >= deadline) {
                throw new RequestException("vpn_service_stopping",
                        "previous Android VPN connection is still stopping; retry shortly");
            }
            Thread.sleep(100);
        }
    }

    private static void awaitBackendServiceStopped() throws Exception {
        long deadline = SystemClock.elapsedRealtime() + BACKEND_STOP_TIMEOUT_MILLIS;
        do {
            if (!backendVpnServiceIsRunning()) return;
            Thread.sleep(100);
        } while (SystemClock.elapsedRealtime() < deadline);
        throw new RequestException("vpn_service_stopping", "Android VPN service is still stopping; retry the request shortly");
    }

    private static boolean backendVpnServiceIsRunning() throws RequestException {
        try {
            // The pinned library resets this future only from VpnService.onDestroy().
            Field serviceFuture = GoBackend.class.getDeclaredField("vpnService");
            serviceFuture.setAccessible(true);
            Object future = serviceFuture.get(null);
            Method isDone = future.getClass().getDeclaredMethod("isDone");
            isDone.setAccessible(true);
            return (Boolean) isDone.invoke(future);
        } catch (ReflectiveOperationException | RuntimeException e) {
            throw new RequestException("vpn_service_state_unavailable", "cannot verify Android VPN service shutdown");
        }
    }

    private static void clearActive() {
        tunnel = null;
        activeConfig = null;
        activeNetworkId = null;
        activeSessionId = null;
        activeNetworkName = null;
        activeInterface = null;
        activeEngine = null;
    }

    private static void validateNumericEndpoints(Config config) throws RequestException {
        for (Peer peer : config.getPeers()) {
            if (!peer.getEndpoint().isPresent()) continue;
            if (!isNumericEndpointHost(peer.getEndpoint().get().getHost())) {
                throw new RequestException("invalid_endpoint", "peer endpoints must use numeric IP addresses");
            }
        }
    }

    private static void validateInterfaceAddresses(Config config) throws RequestException {
        if (!hasInterfaceAddress(config)) {
            throw new RequestException("invalid_config", "WireGuard interface must have at least one address");
        }
    }

    static boolean hasInterfaceAddress(Config config) {
        return !config.getInterface().getAddresses().isEmpty();
    }

    private static void validateStatusResponseSize(String networkId, String networkName, String interfaceName,
                                                  Config config) throws RequestException {
        if (!statusResponseFits(networkId, networkName, interfaceName, config)) {
            throw new RequestException("status_too_large", "WireGuard configuration exceeds the 64 KiB STATUS response limit");
        }
    }

    static boolean statusResponseFits(String networkId, String networkName, String interfaceName, Config config) {
        try {
            JSONObject response = new JSONObject();
            response.put("version", 1);
            response.put("request_id", repeatString("x", 64));
            response.put("ok", true);
            response.put("service_state", "connected");

            JSONObject snapshot = new JSONObject();
            snapshot.put("network_id", networkId);
            snapshot.put("network_name", networkName);
            snapshot.put("interface_name", interfaceName);
            snapshot.put("public_key", config.getInterface().getKeyPair().getPublicKey().toBase64());
            snapshot.put("listen_port", config.getInterface().getListenPort().orElse(0));
            snapshot.put("state", "connected");

            JSONArray peers = new JSONArray();
            for (Peer peer : config.getPeers()) {
                JSONObject item = new JSONObject();
                item.put("public_key", peer.getPublicKey().toBase64());
                JSONArray allowed = new JSONArray();
                for (Object prefix : peer.getAllowedIps()) allowed.put(prefix.toString());
                item.put("allowed_ips", allowed);
                item.put("persistent_keepalive_seconds", peer.getPersistentKeepalive().orElse(0));
                item.put("endpoint", repeatString("x", MAX_RUNTIME_ENDPOINT_BYTES));
                item.put("received_bytes", Long.MAX_VALUE);
                item.put("sent_bytes", Long.MAX_VALUE);
                item.put("last_handshake", "9999-12-31T23:59:59.999Z");
                peers.put(item);
            }
            snapshot.put("peers", peers);
            response.put("snapshot", snapshot);
            return response.toString().getBytes(StandardCharsets.UTF_8).length + 1 <= PeerimeterVpnIpcServer.MAX_MESSAGE_BYTES;
        } catch (JSONException e) {
            return false;
        }
    }

    private static String repeatString(String value, int count) {
        StringBuilder repeated = new StringBuilder(value.length() * count);
        for (int i = 0; i < count; i++) repeated.append(value);
        return repeated.toString();
    }

    private static void restorePreviousTunnel(PreviousTunnel previous, Exception startFailure) {
        if (previous == null || appContext == null) return;
        try {
            awaitOwnedVpnServiceStopped(appContext);
            activate(previous.networkId, previous.sessionId, previous.networkName,
                    previous.interfaceName, previous.config, previous.engine);
        } catch (Exception restoreFailure) {
            startFailure.addSuppressed(restoreFailure);
            Logger.logStackTraceWithMessage(LOG_TAG, "Failed to restore the previous WireGuard tunnel", restoreFailure);
        }
    }

    static boolean isNumericEndpointHost(String host) {
        String address = host;
        if (address.startsWith("[") && address.endsWith("]")) {
            address = address.substring(1, address.length() - 1);
        }
        try {
            InetAddresses.parse(address);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean hasExistingVpn(Context context) {
        ConnectivityManager connectivity = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (connectivity == null) return false;
        for (Network network : connectivity.getAllNetworks()) {
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
            if (capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return true;
            }
        }
        return false;
    }

    private static void contextStopForegroundService() {
        Context context = appContext;
        context.stopService(new Intent(context, PeerimeterVpnForegroundService.class));
    }

    private static JSONObject stateResponse(String state) throws JSONException {
        JSONObject response = new JSONObject();
        response.put("service_state", state);
        return response;
    }

    private static JSONObject snapshot(boolean connected) throws JSONException {
        JSONObject snapshot = new JSONObject();
        snapshot.put("network_id", activeNetworkId);
        snapshot.put("network_name", activeNetworkName);
        snapshot.put("interface_name", activeInterface);
        snapshot.put("public_key", activeConfig.getInterface().getKeyPair().getPublicKey().toBase64());
        snapshot.put("listen_port", activeConfig.getInterface().getListenPort().orElse(0));
        snapshot.put("state", connected ? "connected" : "disconnected");
        snapshot.put("peers", peers());
        return snapshot;
    }

    private static JSONArray peers() throws JSONException {
        JSONArray result = new JSONArray();
        Statistics statistics = backend.getStatistics(tunnel);
        Map<String, String> liveEndpoints = livePeerEndpoints();
        SimpleDateFormat handshakeFormat = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT);
        handshakeFormat.setTimeZone(TimeZone.getTimeZone("UTC"));
        for (Peer peer : activeConfig.getPeers()) {
            JSONObject item = new JSONObject();
            Key publicKey = peer.getPublicKey();
            Statistics.PeerStats peerStatistics = statistics.peer(publicKey);
            item.put("public_key", publicKey.toBase64());
            JSONArray allowed = new JSONArray();
            for (Object prefix : peer.getAllowedIps()) allowed.put(prefix.toString());
            item.put("allowed_ips", allowed);
            item.put("persistent_keepalive_seconds", peer.getPersistentKeepalive().orElse(0));
            String endpoint = liveEndpoints.get(publicKey.toBase64());
            item.put("endpoint", endpoint == null ? "" : endpoint);
            item.put("received_bytes", peerStatistics == null ? 0 : peerStatistics.rxBytes);
            item.put("sent_bytes", peerStatistics == null ? 0 : peerStatistics.txBytes);
            if (peerStatistics != null && peerStatistics.latestHandshakeEpochMillis > 0) {
                item.put("last_handshake", handshakeFormat.format(new Date(peerStatistics.latestHandshakeEpochMillis)));
            }
            result.put(item);
        }
        return result;
    }

    private static Map<String, String> livePeerEndpoints() {
        try {
            Field tunnelHandleField = GoBackend.class.getDeclaredField("currentTunnelHandle");
            tunnelHandleField.setAccessible(true);
            int tunnelHandle = tunnelHandleField.getInt(backend);
            if (tunnelHandle < 0) return Collections.emptyMap();

            Method getConfig = GoBackend.class.getDeclaredMethod("wgGetConfig", int.class);
            getConfig.setAccessible(true);
            String config = (String) getConfig.invoke(null, tunnelHandle);
            return parseLivePeerEndpoints(config);
        } catch (ReflectiveOperationException | RuntimeException e) {
            Logger.logDebug(LOG_TAG, "Could not read live WireGuard peer endpoints");
            return Collections.emptyMap();
        }
    }

    static Map<String, String> parseLivePeerEndpoints(String config) {
        Map<String, String> endpoints = new HashMap<>();
        if (config == null || config.isEmpty()) return endpoints;

        String publicKey = null;
        for (String line : config.split("\\n")) {
            if (line.startsWith("public_key=")) {
                try {
                    publicKey = Key.fromHex(line.substring("public_key=".length())).toBase64();
                } catch (KeyFormatException e) {
                    publicKey = null;
                }
            } else if (publicKey != null && line.startsWith("endpoint=")) {
                String endpoint = line.substring("endpoint=".length()).trim();
                if (!endpoint.isEmpty() && !endpoint.equals("0.0.0.0:0") && !endpoint.equals("[::]:0")) {
                    endpoints.put(publicKey, endpoint);
                }
            }
        }
        return endpoints;
    }

    private static final class ManagedTunnel implements Tunnel {
        private final String name;
        ManagedTunnel(String name) { this.name = name; }
        @Override public String getName() { return name; }
        @Override public void onStateChange(State state) {
            if (state == State.DOWN) {
                CLEANUP.schedule(() -> {
                    synchronized (LOCK) {
                        if (tunnel == this && backend != null
                                && backend.getState(this) != State.UP) {
                            clearActive();
                            contextStopForegroundService();
                        }
                    }
                }, 2, TimeUnit.SECONDS);
            }
        }
    }

    private static final class PendingStart {
        final String networkId;
        final String sessionId;
        final String networkName;
        final String interfaceName;
        final Config config;
        final PreviousTunnel previousTunnel;
        final String engine;
        final String token = UUID.randomUUID().toString();
        final CountDownLatch completed = new CountDownLatch(1);
        final long expiresAtElapsedMs = SystemClock.elapsedRealtime()
                + TimeUnit.SECONDS.toMillis(CONSENT_TIMEOUT_SECONDS);
        volatile boolean expired;
        RequestException error;
        PendingStart(String id, String ownerId, String name, String iface, Config parsed,
                     PreviousTunnel previous, String selectedEngine) {
            networkId = id; sessionId = ownerId; networkName = name; interfaceName = iface;
            config = parsed; previousTunnel = previous; engine = selectedEngine;
        }
    }

    private static final class PreviousTunnel {
        final String networkId;
        final String sessionId;
        final String networkName;
        final String interfaceName;
        final Config config;
        final String engine;

        PreviousTunnel(String id, String ownerId, String name, String iface, Config previousConfig, String previousEngine) {
            networkId = id; sessionId = ownerId; networkName = name;
            interfaceName = iface; config = previousConfig; engine = previousEngine;
        }
    }

    static final class RequestException extends Exception {
        final String code;
        RequestException(String code, String message) { super(message); this.code = code; }
    }
}
