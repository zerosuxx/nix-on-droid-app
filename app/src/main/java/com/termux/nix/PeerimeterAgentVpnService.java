package com.termux.nix;

import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import com.termux.shared.logger.Logger;

import java.io.FileDescriptor;
import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Supplies Android's protected TUN interface to the agent-owned userspace engine. */
public final class PeerimeterAgentVpnService extends VpnService {
    private static final String LOG_TAG = "PeerimeterAgentVpn";
    private static final String ACTION_START = "com.termux.nix.peerimeter.START_AGENT_TUN";
    private static final long START_TIMEOUT_SECONDS = 15;
    private static final int DEFAULT_MTU = 1420;
    private static final Object STATE_LOCK = new Object();

    private static PeerimeterAgentVpnService activeService;
    private static ParcelFileDescriptor activeTun;
    private static String activeNetworkId;
    private static String activeSessionId;
    private static CompletableFuture<Void> pendingStart;
    private static boolean serviceRunning;

    static void startTunnel(Context context, String networkId, String sessionId, String sessionName,
                            String[] addresses, String[] routes, String[] dnsServers,
                            String[] dnsSearchDomains, int mtu) throws Exception {
        CompletableFuture<Void> started;
        synchronized (STATE_LOCK) {
            if (isActiveLocked(networkId, sessionId)) return;
            if (activeTun != null || pendingStart != null) {
                throw new IOException("another Peerimeter Android VPN tunnel is active or starting");
            }
            started = new CompletableFuture<>();
            pendingStart = started;
        }

        Intent intent = new Intent(context, PeerimeterAgentVpnService.class)
                .setAction(ACTION_START)
                .putExtra("network_id", networkId)
                .putExtra("session_id", sessionId)
                .putExtra("session_name", sessionName)
                .putExtra("addresses", addresses)
                .putExtra("routes", routes)
                .putExtra("dns_servers", dnsServers)
                .putExtra("dns_search_domains", dnsSearchDomains)
                .putExtra("mtu", mtu);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(intent);
            else context.startService(intent);
            started.get(START_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (Exception e) {
            stopTunnel(context, networkId, sessionId);
            throw e;
        } finally {
            synchronized (STATE_LOCK) {
                if (pendingStart == started) pendingStart = null;
            }
        }
    }

    static ParcelFileDescriptor duplicateTun(String networkId, String sessionId) throws IOException {
        synchronized (STATE_LOCK) {
            if (!isActiveLocked(networkId, sessionId)) {
                throw new IOException("Peerimeter Android VPN tunnel is not active");
            }
            return ParcelFileDescriptor.dup(activeTun.getFileDescriptor());
        }
    }

    static boolean protectSocket(String networkId, String sessionId, FileDescriptor socket) throws IOException {
        synchronized (STATE_LOCK) {
            if (!isActiveLocked(networkId, sessionId) || activeService == null) {
                throw new IOException("Peerimeter Android VPN tunnel is not active");
            }
            try (ParcelFileDescriptor duplicate = ParcelFileDescriptor.dup(socket)) {
                return activeService.protect(duplicate.getFd());
            }
        }
    }

    static void stopTunnel(Context context, String networkId, String sessionId) throws IOException {
        PeerimeterAgentVpnService service;
        ParcelFileDescriptor tun;
        CompletableFuture<Void> cancelledStart = null;
        synchronized (STATE_LOCK) {
            if (activeTun == null) {
                service = null;
                tun = null;
                cancelledStart = pendingStart;
                pendingStart = null;
            } else if (!activeNetworkId.equals(networkId) || !activeSessionId.equals(sessionId)) {
                throw new IOException("requested session does not own the active Peerimeter Android VPN tunnel");
            } else {
                service = activeService;
                tun = activeTun;
                activeTun = null;
                activeService = null;
                activeNetworkId = null;
                activeSessionId = null;
            }
        }
        if (tun == null) {
            if (cancelledStart != null) {
                cancelledStart.completeExceptionally(new IOException("Peerimeter Android VPN start was cancelled"));
            }
            context.stopService(new Intent(context, PeerimeterAgentVpnService.class));
            return;
        }
        try {
            tun.close();
        } finally {
            if (service != null) {
                service.stopForeground(true);
                service.stopSelf();
            } else {
                context.stopService(new Intent(context, PeerimeterAgentVpnService.class));
            }
        }
    }

    static boolean isActive(String networkId, String sessionId) {
        synchronized (STATE_LOCK) {
            return isActiveLocked(networkId, sessionId);
        }
    }

    static boolean isRunning() {
        synchronized (STATE_LOCK) {
            return serviceRunning;
        }
    }

    @Override public void onCreate() {
        super.onCreate();
        synchronized (STATE_LOCK) {
            serviceRunning = true;
        }
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || !ACTION_START.equals(intent.getAction())) {
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        startForeground(PeerimeterVpnForegroundService.notificationId(),
                PeerimeterVpnForegroundService.buildNotification(this, false));
        establishTunnel(intent, startId);
        return START_NOT_STICKY;
    }

    @Override public void onRevoke() {
        try {
            stopActiveTunnel();
        } finally {
            super.onRevoke();
            stopSelf();
        }
    }

    @Override public void onDestroy() {
        stopActiveTunnel();
        synchronized (STATE_LOCK) {
            serviceRunning = false;
        }
        super.onDestroy();
    }

    @Override public android.os.IBinder onBind(Intent intent) {
        return super.onBind(intent);
    }

    private void establishTunnel(Intent intent, int startId) {
        String networkId = intent.getStringExtra("network_id");
        String sessionId = intent.getStringExtra("session_id");
        String sessionName = intent.getStringExtra("session_name");
        CompletableFuture<Void> startRequest;
        synchronized (STATE_LOCK) {
            startRequest = pendingStart;
        }
        if (startRequest == null) {
            stopForeground(true);
            stopSelf(startId);
            return;
        }
        try {
            Builder builder = new Builder().setSession(sessionName);
            int mtu = intent.getIntExtra("mtu", DEFAULT_MTU);
            if (mtu > 0) builder.setMtu(mtu);
            addPrefixes(builder, intent.getStringArrayExtra("addresses"), true);
            addPrefixes(builder, intent.getStringArrayExtra("routes"), false);
            addDnsServers(builder, intent.getStringArrayExtra("dns_servers"));
            addDnsSearchDomains(builder, intent.getStringArrayExtra("dns_search_domains"));

            ParcelFileDescriptor tun = builder.establish();
            if (tun == null) throw new IOException("Android could not establish the Peerimeter VPN interface");
            synchronized (STATE_LOCK) {
                if (pendingStart != startRequest) {
                    tun.close();
                    stopForeground(true);
                    stopSelf(startId);
                    return;
                }
                activeService = this;
                activeTun = tun;
                activeNetworkId = networkId;
                activeSessionId = sessionId;
                startRequest.complete(null);
            }
            ((android.app.NotificationManager) getSystemService(NOTIFICATION_SERVICE))
                    .notify(PeerimeterVpnForegroundService.notificationId(),
                            PeerimeterVpnForegroundService.buildNotification(this, true));
        } catch (Exception e) {
            Logger.logStackTraceWithMessage(LOG_TAG, "Could not establish the agent-owned WireGuard TUN", e);
            synchronized (STATE_LOCK) {
                if (pendingStart == startRequest) startRequest.completeExceptionally(e);
            }
            stopForeground(true);
            stopSelf(startId);
        }
    }

    private void stopActiveTunnel() {
        ParcelFileDescriptor tun;
        synchronized (STATE_LOCK) {
            if (activeService != this) return;
            tun = activeTun;
            activeTun = null;
            activeService = null;
            activeNetworkId = null;
            activeSessionId = null;
        }
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException e) {
                Logger.logDebug(LOG_TAG, "Failed to close the Peerimeter TUN descriptor");
            }
        }
        stopForeground(true);
    }

    private static void addPrefixes(Builder builder, String[] values, boolean address) {
        Set<String> prefixes = new LinkedHashSet<>();
        if (values != null) {
            for (String value : values) {
                if (value != null && !value.isEmpty()) prefixes.add(value);
            }
        }
        for (String prefix : prefixes) {
            int separator = prefix.lastIndexOf('/');
            if (separator <= 0 || separator == prefix.length() - 1) {
                throw new IllegalArgumentException("invalid VPN prefix");
            }
            String ip = prefix.substring(0, separator);
            int bits = Integer.parseInt(prefix.substring(separator + 1));
            if (address) builder.addAddress(ip, bits);
            else builder.addRoute(ip, bits);
        }
    }

    private static void addDnsServers(Builder builder, String[] servers) {
        if (servers == null) return;
        for (String server : servers) {
            if (server != null && !server.isEmpty()) builder.addDnsServer(server);
        }
    }

    private static void addDnsSearchDomains(Builder builder, String[] domains) {
        if (domains == null) return;
        for (String domain : domains) {
            if (domain != null && !domain.isEmpty()) builder.addSearchDomain(domain);
        }
    }

    private static boolean isActiveLocked(String networkId, String sessionId) {
        return activeTun != null && activeService != null && networkId.equals(activeNetworkId)
                && sessionId.equals(activeSessionId);
    }
}
