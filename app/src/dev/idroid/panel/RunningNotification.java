// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.drawable.Icon;
import android.os.Build;

/**
 * Persistent status notification shown while iDroid is running, with a Stop action so the user
 * can cleanly shut down ikernel and gpu-host without using Android's Force Stop.
 */
final class RunningNotification {
    private static final String CHANNEL = "running";
    private static final int NOTIFICATION = 2;

    private RunningNotification() { }

    static void show(Context c) {
        Context app = c.getApplicationContext();
        if (Build.VERSION.SDK_INT >= 33
                && app.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            return;
        }
        NotificationManager nm = app.getSystemService(NotificationManager.class);
        if (nm == null) return;
        nm.createNotificationChannel(new NotificationChannel(
                CHANNEL, app.getString(R.string.running_notification_channel),
                NotificationManager.IMPORTANCE_LOW));

        PendingIntent open = PendingIntent.getActivity(
                app, 0,
                new Intent(app, MainActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getBroadcast(
                app, 1,
                new Intent(app, StopReceiver.class).setAction(StopReceiver.ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE);

        PendingIntent screenshot = PendingIntent.getBroadcast(
                app, 3,
                new Intent(app, StopReceiver.class).setAction(StopReceiver.ACTION_SCREENSHOT),
                PendingIntent.FLAG_IMMUTABLE);

        Device device = Device.current(app);
        boolean duo = device.duo();
        boolean folded = duo && Device.duoFolded(app);
        CharSequence body = duo
                ? app.getString(folded ? R.string.running_duo_folded : R.string.running_duo_unfolded)
                : app.getString(R.string.running_notification_text);
        Notification.Builder nb = new Notification.Builder(app, CHANNEL)
                .setSmallIcon(R.drawable.ic_launcher_monochrome)
                .setContentTitle("iDroid")
                .setContentText(body)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setContentIntent(open);
        if (duo) {
            PendingIntent toggleFold = PendingIntent.getBroadcast(
                    app, 4,
                    new Intent(app, StopReceiver.class).setAction(StopReceiver.ACTION_TOGGLE_FOLD),
                    PendingIntent.FLAG_IMMUTABLE);
            nb.addAction(new Notification.Action.Builder(
                    Icon.createWithResource(app, R.drawable.ic_launcher_monochrome),
                    app.getString(folded ? R.string.running_notification_unfold : R.string.running_notification_fold),
                    toggleFold).build());
        } else {
            nb.addAction(new Notification.Action.Builder(
                    Icon.createWithResource(app, R.drawable.ic_launcher_monochrome),
                    app.getString(R.string.running_notification_screenshot),
                    screenshot).build());
        }
        if (device.ios()) {
            PendingIntent respring = PendingIntent.getBroadcast(
                    app, 2,
                    new Intent(app, StopReceiver.class).setAction(StopReceiver.ACTION_RESPRING),
                    PendingIntent.FLAG_IMMUTABLE);
            nb.addAction(new Notification.Action.Builder(
                    Icon.createWithResource(app, R.drawable.ic_launcher_monochrome),
                    app.getString(R.string.running_notification_respring),
                    respring).build());
        }
        Notification n = nb
                .addAction(new Notification.Action.Builder(
                        Icon.createWithResource(app, R.drawable.ic_launcher_monochrome),
                        app.getString(R.string.running_notification_stop),
                        stop).build())
                .build();
        nm.notify(NOTIFICATION, n);
    }

    static void cancel(Context c) {
        NotificationManager nm = c.getApplicationContext().getSystemService(NotificationManager.class);
        if (nm != null) nm.cancel(NOTIFICATION);
    }
}
