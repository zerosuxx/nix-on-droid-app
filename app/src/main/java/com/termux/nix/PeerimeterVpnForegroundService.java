package com.termux.nix;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

/** Keeps the process and active userspace tunnel alive with a visible notification. */
public final class PeerimeterVpnForegroundService extends Service {
    private static final String CHANNEL_ID = "peerimeter-vpn";
    private static final int NOTIFICATION_ID = 7315;
    static final String EXTRA_CONNECTED = "connected";

    @Override
    public void onCreate() {
        super.onCreate();
        ensureNotificationChannel(this);
        updateNotification(false, true);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        updateNotification(intent != null && intent.getBooleanExtra(EXTRA_CONNECTED, false), false);
        return START_NOT_STICKY;
    }
    @Override public IBinder onBind(Intent intent) { return null; }

    private void updateNotification(boolean connected, boolean promote) {
        Notification notification = buildNotification(this, connected);
        if (promote) startForeground(NOTIFICATION_ID, notification);
        else ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).notify(NOTIFICATION_ID, notification);
    }

    static int notificationId() { return NOTIFICATION_ID; }

    static Notification buildNotification(android.content.Context context, boolean connected) {
        ensureNotificationChannel(context);
        Intent openApp = new Intent(context, com.termux.app.TermuxActivity.class);
        PendingIntent contentIntent = PendingIntent.getActivity(context, 0, openApp,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(context, CHANNEL_ID) : new Notification.Builder(context);
        return builder.setSmallIcon(com.termux.R.drawable.ic_info_black_24dp)
                .setContentTitle("Peerimeter VPN")
                .setContentText(connected ? "WireGuard tunnel is active" : "Connecting WireGuard tunnel")
                .setCategory(Notification.CATEGORY_SERVICE)
                .setOngoing(true)
                .setContentIntent(contentIntent)
                .build();
    }

    private static void ensureNotificationChannel(android.content.Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID,
                    "Peerimeter VPN", NotificationManager.IMPORTANCE_LOW);
            context.getSystemService(NotificationManager.class).createNotificationChannel(channel);
        }
    }
}
