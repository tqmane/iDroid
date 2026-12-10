package dev.idroid.panel;

import android.annotation.TargetApi;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.media.session.MediaSession;
import android.media.session.PlaybackState;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

/**
 * Keeps the app's process (and its ikernel / gpu-host child processes) in the foreground
 * service bucket while iOS runs, so Android's cached-app freezer, socket destroyer, phantom
 * process reaper and OEM background cleaners (ColorOS/OxygenOS Athena, Hans, OGuard) do not
 * freeze or SIGKILL iOS when the user switches apps, uses a floating window, or turns the
 * screen off. Also hosts AudioLink so iOS audio continues in the background, mirrors live
 * Android DNS changes into the guest root, and provides notification actions to switch
 * GPU/CPU rendering or power iOS off cleanly.
 */
public final class VmService extends Service {
    private static final String TAG = "iDroid";
    static final String START = DeviceConfig.APP_PACKAGE + ".vm.START";
    static final String STOP = DeviceConfig.APP_PACKAGE + ".vm.STOP";
    static final String REFRESH = DeviceConfig.APP_PACKAGE + ".vm.REFRESH";
    static final String TOGGLE_GPU = DeviceConfig.APP_PACKAGE + ".vm.TOGGLE_GPU";
    private static final String CHANNEL = "vm";
    private static final int NOTIFICATION = 2;
    private static final long BOOT_GRACE_MS = 25_000;
    private static final long WATCHDOG_MS = 4_000;

    private static volatile boolean activityVisible;
    private static volatile boolean active;

    private final Handler main = new Handler(Looper.getMainLooper());
    private PowerManager.WakeLock wake;
    private WifiManager.WifiLock wifi;
    private MediaSession mediaSession;
    private AudioLink sound;
    private ConnectivityManager.NetworkCallback networkCallback;
    private long startedAt;

    static void start(Context c) {
        try {
            c.startForegroundService(new Intent(c, VmService.class).setAction(START));
        } catch (RuntimeException e) {
            Log.w(TAG, "cannot start VmService", e);
        }
    }

    static void refreshNotification(Context c) {
        if (!active) return;
        try {
            c.startService(new Intent(c, VmService.class).setAction(REFRESH));
        } catch (RuntimeException ignored) {
        }
    }

    static void stop(Context c) {
        try {
            c.stopService(new Intent(c, VmService.class));
        } catch (RuntimeException ignored) {
        }
    }

    static void onActivityVisibility(boolean visible) {
        activityVisible = visible;
    }

    static boolean isBackgrounded() {
        return !activityVisible;
    }

    private final Runnable watchdog = new Runnable() {
        @Override
        public void run() {
            if (!active) return;
            if (SystemClock.uptimeMillis() - startedAt >= BOOT_GRACE_MS && !Kernel.isRunning()) {
                Log.i(TAG, "ikernel is no longer running: stopping VmService");
                teardown();
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
                return;
            }
            main.postDelayed(this, WATCHDOG_MS);
        }
    };

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (STOP.equals(action)) {
            Log.i(TAG, "shutting down iOS from notification");
            teardown();
            new Thread(Kernel::shutdown, "vm-shutdown").start();
            MainActivity.closeFromService();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (REFRESH.equals(action)) {
            if (active) {
                NotificationManager nm = getSystemService(NotificationManager.class);
                if (nm != null) nm.notify(NOTIFICATION, notification());
            }
            return START_STICKY;
        }
        if (TOGGLE_GPU.equals(action)) {
            promoteForeground();
            startedAt = SystemClock.uptimeMillis();
            final Context app = getApplicationContext();
            new Thread(() -> {
                File flag = new File(Kernel.home(app), "no-gpu");
                if (flag.exists()) {
                    flag.delete();
                    Log.i(TAG, "switched render mode to GPU from notification");
                } else {
                    try (FileOutputStream out = new FileOutputStream(flag)) {
                        out.write('\n');
                    } catch (IOException ignored) {
                    }
                    Log.i(TAG, "switched render mode to CPU from notification");
                }
                Kernel.State state = Kernel.restart(app);
                MainActivity.onGuestRestarting(state);
                refreshNotification(app);
            }, "vm-toggle-gpu").start();
            return START_STICKY;
        }
        promoteForeground();
        startedAt = SystemClock.uptimeMillis();
        if (!active) {
            active = true;
            acquireLocks();
            setupMediaSession();
            startNetworkMonitor();
            sound = new AudioLink();
            sound.start();
            main.removeCallbacks(watchdog);
            main.postDelayed(watchdog, WATCHDOG_MS);
        }
        return START_STICKY;
    }

    private void startNetworkMonitor() {
        if (networkCallback != null) return;
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) return;
        final Context app = getApplicationContext();
        final File root = new File(Kernel.home(app), "root");
        GuestFiles.syncDns(app, root);
        ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                GuestFiles.syncDns(app, root);
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
                GuestFiles.syncDns(app, root);
            }

            @Override
            public void onLost(Network network) {
                GuestFiles.syncDns(app, root);
            }
        };
        try {
            cm.registerDefaultNetworkCallback(cb);
            networkCallback = cb;
        } catch (RuntimeException e) {
            Log.w(TAG, "cannot register network callback", e);
        }
    }

    private void stopNetworkMonitor() {
        if (networkCallback == null) return;
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm != null) {
            try {
                cm.unregisterNetworkCallback(networkCallback);
            } catch (RuntimeException ignored) {
            }
        }
        networkCallback = null;
    }

    @SuppressWarnings("deprecation")
    private void acquireLocks() {
        PowerManager pm = getSystemService(PowerManager.class);
        if (pm != null && wake == null) {
            wake = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "iDroid:vm");
            wake.setReferenceCounted(false);
            wake.acquire();
        }
        WifiManager wm = getApplicationContext().getSystemService(WifiManager.class);
        if (wm != null && wifi == null) {
            int mode = Build.VERSION.SDK_INT >= 29
                    ? WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                    : WifiManager.WIFI_MODE_FULL_HIGH_PERF;
            wifi = wm.createWifiLock(mode, "iDroid:vm");
            wifi.setReferenceCounted(false);
            wifi.acquire();
        }
    }

    private void setupMediaSession() {
        if (mediaSession != null) return;
        try {
            mediaSession = new MediaSession(this, "iDroid");
            PlaybackState state = new PlaybackState.Builder()
                    .setActions(PlaybackState.ACTION_PLAY | PlaybackState.ACTION_PAUSE)
                    .setState(PlaybackState.STATE_PLAYING, PlaybackState.PLAYBACK_POSITION_UNKNOWN, 1.0f)
                    .build();
            mediaSession.setPlaybackState(state);
            mediaSession.setActive(true);
        } catch (RuntimeException e) {
            Log.w(TAG, "cannot activate MediaSession", e);
        }
    }

    private void promoteForeground() {
        Notification n = notification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground34(n);
        } else if (Build.VERSION.SDK_INT >= 29) {
            startForeground29(n);
        } else {
            startForeground(NOTIFICATION, n);
        }
    }

    @TargetApi(34)
    private void startForeground34(Notification n) {
        startForeground(NOTIFICATION, n,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
                        | ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
    }

    @TargetApi(29)
    private void startForeground29(Notification n) {
        startForeground(NOTIFICATION, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK);
    }

    private Notification notification() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        NotificationChannel ch = new NotificationChannel(CHANNEL,
                getString(R.string.vm_notification_channel), NotificationManager.IMPORTANCE_LOW);
        ch.setShowBadge(false);
        nm.createNotificationChannel(ch);

        PendingIntent open = PendingIntent.getActivity(this, 10,
                new Intent(this, MainActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                                | Intent.FLAG_ACTIVITY_REORDER_TO_FRONT
                                | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent stop = PendingIntent.getService(this, 11,
                new Intent(this, VmService.class).setAction(STOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Notification.Builder b = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_launcher_monochrome)
                .setContentTitle(getString(R.string.vm_notification_title))
                .setContentText(getString(R.string.vm_notification_text))
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setContentIntent(open);
        if (Gpu.hasHostBinary(this)) {
            PendingIntent toggle = PendingIntent.getService(this, 12,
                    new Intent(this, VmService.class).setAction(TOGGLE_GPU),
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            int labelRes = Gpu.isDisabledByFile(this)
                    ? R.string.vm_notification_use_gpu
                    : R.string.vm_notification_use_cpu;
            b.addAction(new Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_launcher_monochrome),
                    getString(labelRes), toggle).build());
        }
        b.addAction(new Notification.Action.Builder(
                Icon.createWithResource(this, R.drawable.ic_launcher_monochrome),
                getString(R.string.vm_notification_stop), stop).build());
        if (Build.VERSION.SDK_INT >= 31) setImmediate(b);
        return b.build();
    }

    @TargetApi(31)
    private static void setImmediate(Notification.Builder b) {
        b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
    }

    private void teardown() {
        active = false;
        main.removeCallbacks(watchdog);
        stopNetworkMonitor();
        if (sound != null) {
            sound.stop();
            sound = null;
        }
        if (mediaSession != null) {
            try {
                mediaSession.setActive(false);
                mediaSession.release();
            } catch (RuntimeException ignored) {
            }
            mediaSession = null;
        }
        if (wake != null) {
            if (wake.isHeld()) wake.release();
            wake = null;
        }
        if (wifi != null) {
            if (wifi.isHeld()) wifi.release();
            wifi = null;
        }
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        if (active && Kernel.isRunning()) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.notify(NOTIFICATION, notification());
        }
    }

    @Override
    public void onDestroy() {
        teardown();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
