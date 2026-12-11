// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

/**
 * The foreground service that keeps this process — and with it every iOS process, which is
 * its child — important to Android while the system runs. Without it Android reclaims the
 * app minutes after the user leaves it, taking the whole guest down; with it the process
 * ranks as a foreground one. It holds no wake lock: the CPU sleeps when iOS does nothing.
 */
public final class BootService extends Service {
    private static final String CHANNEL = "boot";
    private static final int NOTIFICATION = 42;

    static void start(Context c) {
        c.startForegroundService(new Intent(c, BootService.class));
    }

    static void stop(Context c) {
        c.stopService(new Intent(c, BootService.class));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel(CHANNEL,
                    getString(R.string.vm_notification_title), NotificationManager.IMPORTANCE_MIN));
        }
        Notification n = new Notification.Builder(this, Build.VERSION.SDK_INT >= 26 ? CHANNEL : "")
                .setContentTitle(getString(R.string.vm_notification_title))
                .setSmallIcon(android.R.drawable.stat_notify_more)
                .setOngoing(true)
                .build();
        startForeground(NOTIFICATION, n);
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
