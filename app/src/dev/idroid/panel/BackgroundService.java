// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.IBinder;
import android.util.Log;

/**
 * Keeps the app's process, and with it iOS, running while the app is not on the screen: a
 * foreground service with a quiet notification. Without it the system ended the process
 * soon after the user went elsewhere (seen on the Galaxy S24 Ultra), so iOS's timers and
 * notifications stopped, and the next visit booted iOS again. Started once a boot has the
 * system running, while the app is in the foreground (a background start is refused), and
 * stopped when the system ends: a failed boot, its end, a shut down or a device switch.
 */
public final class BackgroundService extends Service {
    static final String STOP_ON_REMOVE = "stopPhoneOnTaskRemoval";
    private static final String CHANNEL = "running";
    private static final int NOTIFICATION = 2;

    private static volatile BackgroundService running;

    static void start(Context c) {
        try {
            c.startForegroundService(new Intent(c, BackgroundService.class));
        } catch (RuntimeException e) {  // ForegroundServiceStartNotAllowedException, and the like
            Log.w("iDroid", "cannot keep iOS running in the background", e);
        }
    }

    /** The system has ended: the notification goes, and the process is no longer held. */
    static void stop() {
        BackgroundService s = running;
        if (s != null) s.stopSelf();
    }

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(AppLanguage.wrap(base));
    }

    /** Updates the foreground notification text and actions (e.g. after toggling iPhone Duo fold). */
    static boolean refresh(Context c) {
        BackgroundService s = running;
        if (s == null) return false;
        NotificationManager nm = s.getSystemService(NotificationManager.class);
        if (nm == null) return false;
        nm.notify(NOTIFICATION, s.buildNotification());
        return true;
    }

    private Notification buildNotification() {
        Device device = Device.current(this);
        CharSequence title = device.words(getString(R.string.running_title));
        boolean duo = device.duo();
        boolean folded = duo && Device.duoFolded(this);
        CharSequence text = duo
                ? getString(folded ? R.string.running_duo_folded : R.string.running_duo_unfolded)
                : getString(R.string.running_text);
        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getBroadcast(this, 1,
                new Intent(this, StopReceiver.class).setAction(StopReceiver.ACTION_STOP),
                PendingIntent.FLAG_IMMUTABLE);
        PendingIntent screenshot = PendingIntent.getBroadcast(this, 3,
                new Intent(this, StopReceiver.class).setAction(StopReceiver.ACTION_SCREENSHOT),
                PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder nb = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_launcher_monochrome)
                .setContentTitle(title)
                .setContentText(text)
                .setContentIntent(open)
                .setOngoing(true)
                .setOnlyAlertOnce(true);
        if (duo) {
            PendingIntent toggleFold = PendingIntent.getBroadcast(this, 4,
                    new Intent(this, StopReceiver.class).setAction(StopReceiver.ACTION_TOGGLE_FOLD),
                    PendingIntent.FLAG_IMMUTABLE);
            nb.addAction(new Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_launcher_monochrome),
                    getString(folded ? R.string.running_notification_unfold : R.string.running_notification_fold),
                    toggleFold).build());
        } else {
            nb.addAction(new Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_launcher_monochrome),
                    getString(R.string.running_notification_screenshot),
                    screenshot).build());
        }
        if (device.ios()) {
            PendingIntent respring = PendingIntent.getBroadcast(this, 2,
                    new Intent(this, StopReceiver.class).setAction(StopReceiver.ACTION_RESPRING),
                    PendingIntent.FLAG_IMMUTABLE);
            nb.addAction(new Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_launcher_monochrome),
                    getString(R.string.running_notification_respring),
                    respring).build());
        }
        return nb
                .addAction(new Notification.Action.Builder(
                        Icon.createWithResource(this, R.drawable.ic_launcher_monochrome),
                        getString(R.string.running_notification_stop),
                        stop).build())
                .build();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        running = this;
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, getString(R.string.running_channel),
                NotificationManager.IMPORTANCE_LOW));  // (MIN makes the system add a louder notice)
        startForeground(NOTIFICATION, buildNotification());
        // Not restarted by the system: a new process has no system running until a boot.
        return START_NOT_STICKY;
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        // Settings has its own task. Removing it must never end the guest.
        if (rootIntent == null || !new android.content.ComponentName(this, MainActivity.class)
                .equals(rootIntent.getComponent()) || Device.current(this) != Device.PHONE
                || !getSharedPreferences("panel", MODE_PRIVATE).getBoolean(STOP_ON_REMOVE, false)) return;
        int removed = Kernel.generation();
        Context app = getApplicationContext();
        new Thread(() -> {
            synchronized (Kernel.class) {
                if (running != this || Kernel.generation() != removed
                        || Device.current(app) != Device.PHONE || DownloadService.running() || Installer.busy()
                        || !app.getSharedPreferences("panel", MODE_PRIVATE).getBoolean(STOP_ON_REMOVE, false)) return;
                // The callback can arrive after the user already reopened the panel.
                try {
                    android.app.ActivityManager am = app.getSystemService(android.app.ActivityManager.class);
                    for (android.app.ActivityManager.AppTask task : am.getAppTasks()) {
                        Intent base = task.getTaskInfo().baseIntent;
                        if (base == null || rootIntent.getComponent().equals(base.getComponent())) return;
                    }
                } catch (RuntimeException e) {
                    return;  // Cannot verify that the panel is gone.
                }
                // A reattached guest has no BootStats. Verify its live panel under the boot lock.
                if (Kernel.stats == null && !Kernel.panelAnswers(app)) return;
                if (new InstallJobs(Device.PHONE.home(app)).guestBusy()) return;
                Kernel.restart(app);  // stops and waits for disconnect, the next launch boots
            }
        }, "removed-panel").start();
    }

    @Override
    public void onDestroy() {
        if (running == this) running = null;
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
