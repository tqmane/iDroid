// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.hardware.display.DisplayManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.KeyEvent;
import android.view.OrientationEventListener;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.window.BackEvent;
import android.window.OnBackAnimationCallback;
import android.window.OnBackInvokedDispatcher;

import java.io.File;
import java.lang.ref.WeakReference;

/**
 * The iPhone/iPad that runs on this device: boots it (Kernel), keeps it alive in the foreground
 * service bucket (VmService), and shows its screen across portrait and landscape orientations.
 */
public final class MainActivity extends Activity {
    /** Wait before re-hiding unexpectedly visible bars so transient swipe peeks are not fought. */
    private static final long IMMERSIVE_REHIDE_DELAY_MS = 2000;

    private static volatile WeakReference<MainActivity> activeInstance;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private PanelLink link;
    private CameraLink camera;
    private VolumeLink volume;          // iOS's volume, for the phone's media volume
    private android.media.AudioManager audio;
    private int maxVolume;
    private float guestVolume = -1;  // iOS's, the last said
    private float sentVolume = -1;   // what the phone last told iOS
    private volatile long guestAt;   // when iOS's last came
    private PanelView panel;
    private HomeReady homeReady;
    private final Runnable reapplyImmersive = () -> {
        if (!hasWindowFocus() || isFinishing() || isInMultiWindowMode()) return;
        if (Build.VERSION.SDK_INT >= 30 && !shouldRehideSystemBarsApi30()) return;
        applyImmersiveMode();
    };
    private DisplayManager displayManager;
    private OrientationEventListener orientationListener;
    private SensorManager sensorManager;
    private Sensor gravitySensor;
    private SensorEventListener gravityListener;
    private volatile boolean started;
    private volatile boolean firstBootSession;
    private volatile Kernel.State bootState;

    private final DisplayManager.DisplayListener displayListener = new DisplayManager.DisplayListener() {
        @Override
        public void onDisplayAdded(int displayId) { }

        @Override
        public void onDisplayRemoved(int displayId) { }

        @Override
        public void onDisplayChanged(int displayId) {
            if (panel != null) panel.syncRotation();
        }
    };

    private final Runnable statusPoller = new Runnable() {
        @Override
        public void run() {
            if (!started || panel == null) return;
            if (bootState == Kernel.State.RUNNING && !panel.showsIos()) {
                updateBootProgress();
                mainHandler.postDelayed(this, 1200);
            } else if (bootState == null) {
                mainHandler.postDelayed(this, 600);
            }
        }
    };

    static void closeFromService() {
        WeakReference<MainActivity> ref = activeInstance;
        MainActivity a = ref == null ? null : ref.get();
        if (a != null) {
            a.runOnUiThread(() -> {
                if (!a.isFinishing()) a.finishAndRemoveTask();
            });
        }
    }

    static void onGuestRestarting(Kernel.State state) {
        WeakReference<MainActivity> ref = activeInstance;
        MainActivity a = ref == null ? null : ref.get();
        if (a != null) {
            a.runOnUiThread(() -> {
                if (a.isFinishing() || !a.started) return;
                a.bootState = state;
                a.panel.resetForRestart();
                a.homeReady.stop();
                a.homeReady.start();
                a.mainHandler.removeCallbacks(a.statusPoller);
                a.mainHandler.post(a.statusPoller);
            });
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (Setup.needed(this)) {
            startActivity(new Intent(this, SetupActivity.class));
            finish();
            return;
        }
        activeInstance = new WeakReference<>(this);
        displayManager = getSystemService(DisplayManager.class);
        BatteryLink.start(this);  // the device's battery, for the iOS running here
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (Build.VERSION.SDK_INT >= 28) configureDisplayCutout();
        if (Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);

        audio = getSystemService(android.media.AudioManager.class);
        maxVolume = Math.max(1, audio.getStreamMaxVolume(android.media.AudioManager.STREAM_MUSIC));
        panel = new PanelView(this);
        link = new PanelLink(panel);
        panel.setLink(link);
        homeReady = new HomeReady(this, panel);
        orientationListener = new OrientationEventListener(this) {
            @Override
            public void onOrientationChanged(int orientation) {
                if (panel != null && orientation != ORIENTATION_UNKNOWN) {
                    panel.onPhysicalOrientationChanged(orientation);
                }
            }
        };
        sensorManager = (SensorManager) getSystemService(SENSOR_SERVICE);
        if (sensorManager != null) {
            gravitySensor = sensorManager.getDefaultSensor(Sensor.TYPE_GRAVITY);
            if (gravitySensor == null) gravitySensor = sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
        }
        gravityListener = new SensorEventListener() {
            @Override
            public void onSensorChanged(SensorEvent event) {
                if (panel != null && event.values.length >= 3) {
                    panel.onGravityVector(event.values[0], event.values[1], event.values[2]);
                }
            }

            @Override
            public void onAccuracyChanged(Sensor sensor, int accuracy) { }
        };
        setContentView(panel);
        if (Build.VERSION.SDK_INT >= 30) installImmersiveInsetsListener();
        applyImmersiveMode();
        if (Build.VERSION.SDK_INT >= 34) followBackGestures();
        else if (Build.VERSION.SDK_INT >= 33) takeBack();
        ensureBackgroundProtections();
        if (savedInstanceState == null) Installer.handle(this, getIntent());
        UpdateCheck.onLaunch(this);
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (panel != null) panel.syncRotation();
    }

    private void ensureBackgroundProtections() {
        if (new File(Kernel.home(this), "setup-by-script").exists()) return;
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                && Setup.takeNotificationPrompt(this)) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 2);
        }
        if (!Setup.batteryUnrestricted(this) && Setup.takeBatteryPrompt(this)) {
            try {
                startActivity(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:" + getPackageName())));
            } catch (RuntimeException ignored) {
            }
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        Installer.handle(this, intent);
    }

    private void backWithoutGesture() {
        if (!panel.showsIos()) moveTaskToBack(true);
    }

    @android.annotation.TargetApi(34)
    private void followBackGestures() {
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                new OnBackAnimationCallback() {
                    private boolean following;

                    @Override
                    public void onBackStarted(BackEvent e) {
                        following = e.getSwipeEdge() != BackEvent.EDGE_RIGHT && panel.backStart(e.getTouchX(), e.getTouchY());
                    }

                    @Override
                    public void onBackProgressed(BackEvent e) {
                        if (following) panel.backMove(e.getTouchX(), e.getTouchY());
                    }

                    @Override
                    public void onBackCancelled() {
                        if (following) panel.backEnd(false);
                        following = false;
                    }

                    @Override
                    public void onBackInvoked() {
                        boolean wasFollowing = following;
                        following = false;
                        if (wasFollowing) panel.backEnd(true);
                        else backWithoutGesture();
                    }
                });
    }

    @android.annotation.TargetApi(33)
    private void takeBack() {
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                this::backWithoutGesture);
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent e) {
        if (e.getKeyCode() == KeyEvent.KEYCODE_BACK) {
            if (e.getAction() == KeyEvent.ACTION_UP && !e.isCanceled()) backWithoutGesture();
            return true;
        }
        int usage;
        switch (e.getKeyCode()) {
            case KeyEvent.KEYCODE_VOLUME_UP: usage = PanelLink.USAGE_VOLUME_UP; break;
            case KeyEvent.KEYCODE_VOLUME_DOWN: usage = PanelLink.USAGE_VOLUME_DOWN; break;
            default: return super.dispatchKeyEvent(e);
        }
        if (e.getRepeatCount() == 0 && (e.getAction() == KeyEvent.ACTION_DOWN || e.getAction() == KeyEvent.ACTION_UP))
            link.key(usage, e.getAction() == KeyEvent.ACTION_DOWN);
        return true;
    }

    /** Draws into the display cutout so the iOS status bar renders edge-to-edge. */
    @android.annotation.TargetApi(28)
    private void configureDisplayCutout() {
        WindowManager.LayoutParams attrs = getWindow().getAttributes();
        attrs.layoutInDisplayCutoutMode = Build.VERSION.SDK_INT >= 30
                ? WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
                : WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
        getWindow().setAttributes(attrs);
    }

    /** Re-hides system bars if they stay visible unexpectedly, without fighting transient peeks or IME. */
    @android.annotation.TargetApi(30)
    private void installImmersiveInsetsListener() {
        View decor = getWindow().getDecorView();
        decor.setOnApplyWindowInsetsListener((v, insets) -> {
            if (hasWindowFocus() && !isInMultiWindowMode()
                    && (insets.isVisible(WindowInsets.Type.statusBars())
                        || insets.isVisible(WindowInsets.Type.navigationBars()))
                    && !insets.isVisible(WindowInsets.Type.ime())) {
                v.removeCallbacks(reapplyImmersive);
                v.postDelayed(reapplyImmersive, IMMERSIVE_REHIDE_DELAY_MS);
            } else {
                v.removeCallbacks(reapplyImmersive);
            }
            return v.onApplyWindowInsets(insets);
        });
    }

    @android.annotation.TargetApi(30)
    private boolean shouldRehideSystemBarsApi30() {
        View decor = getWindow().peekDecorView();
        WindowInsets insets = decor != null ? decor.getRootWindowInsets() : null;
        if (insets == null) return true;
        if (insets.isVisible(WindowInsets.Type.ime())) return false;
        return insets.isVisible(WindowInsets.Type.statusBars())
                || insets.isVisible(WindowInsets.Type.navigationBars());
    }

    /** Sticky immersive fullscreen: edge swipes reveal transient bars instead of exiting immediately. */
    private void applyImmersiveMode() {
        if (isFinishing()) return;
        View decor = getWindow().peekDecorView();
        if (decor != null) decor.removeCallbacks(reapplyImmersive);
        if (Build.VERSION.SDK_INT >= 30) applyImmersiveApi30();
        else applyImmersiveLegacy();
    }

    @android.annotation.TargetApi(30)
    private void applyImmersiveApi30() {
        WindowInsetsController c = getWindow().getInsetsController();
        if (c == null) return;
        c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
        c.hide(WindowInsets.Type.systemBars());
    }

    @SuppressWarnings("deprecation")
    private void applyImmersiveLegacy() {
        getWindow().getDecorView().setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                | View.SYSTEM_UI_FLAG_FULLSCREEN
                | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN);
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            applyImmersiveMode();
        } else {
            View decor = getWindow().peekDecorView();
            if (decor != null) decor.removeCallbacks(reapplyImmersive);
        }
    }

    private void updateBootProgress() {
        new Thread(() -> {
            if (!started || panel == null) return;
            Kernel.BootStage stage = Kernel.bootStage();
            boolean gpu = Kernel.isGpuHostAlive();
            long elapsed = Kernel.bootElapsedSeconds();
            int titleRes;
            switch (stage) {
                case HOME_SCREEN:
                    titleRes = R.string.status_boot_homescreen;
                    break;
                case SPRINGBOARD:
                    titleRes = R.string.status_boot_springboard;
                    break;
                case GRAPHICS:
                    titleRes = R.string.status_boot_graphics;
                    break;
                default:
                    titleRes = firstBootSession ? R.string.status_first_boot : R.string.status_boot_starting;
                    break;
            }
            String mode = getString(gpu ? R.string.status_mode_gpu : R.string.status_mode_cpu);
            String detail = firstBootSession && elapsed < 10
                    ? getString(R.string.status_first_boot_detail)
                    : getString(R.string.status_boot_detail, mode, elapsed);
            if (started && bootState == Kernel.State.RUNNING && !panel.showsIos()) {
                panel.setStatus(getString(titleRes), detail);
            }
        }, "boot-status").start();
    }

    @Override
    protected void onStart() {
        super.onStart();
        started = true;
        bootState = null;
        if (displayManager != null) displayManager.registerDisplayListener(displayListener, mainHandler);
        if (panel != null) panel.syncRotation();
        final android.content.Context app = getApplicationContext();
        VmService.onActivityVisibility(true);
        if (Kernel.hasFirmware(app)) VmService.start(app);
        new Thread(() -> {
            boolean first = Setup.firstBoot(app);
            firstBootSession = first;
            if (first) {
                panel.setStatus(app.getString(R.string.status_first_boot), app.getString(R.string.status_first_boot_detail));
            } else {
                panel.setStatus(app.getString(R.string.status_boot_starting), "");
            }
            Kernel.State state = Kernel.boot(app);
            bootState = state;
            homeReady.start();
            if (state != Kernel.State.RUNNING) {
                VmService.stop(app);
                if (state == Kernel.State.FAILED)
                    panel.setStatus(app.getString(R.string.status_failed), app.getString(R.string.status_failed_detail));
            } else {
                VmService.refreshNotification(app);
                mainHandler.post(statusPoller);
            }
        }, "boot").start();
        link.start();
        try { camera = new CameraLink(this); }
        catch (java.io.IOException e) { android.util.Log.w("iDroidCamera", "Cannot serve camera", e); }
        volume = new VolumeLink(new java.io.File(getFilesDir(), "volume.sock").getPath(), this::onGuestVolume);
        volume.start();
        audio.registerAudioDeviceCallback(deviceCallback, volumeHandler);
        volumeHandler.postDelayed(volumePoll, 1000);
    }

    private final android.os.Handler volumeHandler = new android.os.Handler(android.os.Looper.getMainLooper());
    /** The phone's own volume, to iOS: only a change, and not while iOS's is landing. */
    private final Runnable volumePoll = new Runnable() {
        @Override
        public void run() {
            float v = audio.getStreamVolume(android.media.AudioManager.STREAM_MUSIC) / (float) maxVolume;
            boolean landing = android.os.SystemClock.uptimeMillis() - guestAt < 1500;
            if (!landing && (sentVolume < 0 || Math.abs(v - sentVolume) > 0.5f / maxVolume)) {
                sentVolume = v;
                VolumeLink l = volume;
                if (l != null) l.set(v);
            }
            volumeHandler.postDelayed(this, 1000);
        }
    };

    /** An output came or went: its step can be Android's own, so iOS's is applied again. */
    private final android.media.AudioDeviceCallback deviceCallback = new android.media.AudioDeviceCallback() {
        @Override public void onAudioDevicesAdded(android.media.AudioDeviceInfo[] added) { applyGuestVolume(); }
        @Override public void onAudioDevicesRemoved(android.media.AudioDeviceInfo[] removed) { applyGuestVolume(); }
    };

    @Override
    protected void onResume() {
        super.onResume();
        applyImmersiveMode();
        if (orientationListener != null && orientationListener.canDetectOrientation()) {
            orientationListener.enable();
        }
        if (sensorManager != null && gravitySensor != null && gravityListener != null) {
            sensorManager.registerListener(gravityListener, gravitySensor, SensorManager.SENSOR_DELAY_GAME);
        }
        if (panel != null) panel.syncRotation();
    }

    @Override
    protected void onPause() {
        View decor = getWindow().peekDecorView();
        if (decor != null) decor.removeCallbacks(reapplyImmersive);
        if (orientationListener != null) orientationListener.disable();
        if (sensorManager != null && gravityListener != null) sensorManager.unregisterListener(gravityListener);
        super.onPause();
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request == CameraLink.REQUEST && camera != null)
            camera.permissionResult(results.length != 0 && results[0] == android.content.pm.PackageManager.PERMISSION_GRANTED);
    }

    /**
     * iOS's volume: the phone's media volume follows it, so the sound heard is the volume the
     * iOS HUD shows (the keys are iOS's, and its HUD is the one that appears).
     */
    private void onGuestVolume(float v) {
        guestVolume = v;
        guestAt = android.os.SystemClock.uptimeMillis();
        sentVolume = v;  // what the phone has now came from iOS
        applyGuestVolume();
    }

    /** iOS's volume on the media stream; applied again as the output changes (a route, a
     *  device of its own volume), which Android does without telling this app. */
    private void applyGuestVolume() {
        float v = guestVolume;
        if (v < 0) return;
        int step = Math.round(v * maxVolume);
        if (step < 0) step = 0;
        if (step > maxVolume) step = maxVolume;
        if (audio.getStreamVolume(android.media.AudioManager.STREAM_MUSIC) != step)
            audio.setStreamVolume(android.media.AudioManager.STREAM_MUSIC, step, 0);
    }

    @Override
    protected void onStop() {
        started = false;
        if (displayManager != null) displayManager.unregisterDisplayListener(displayListener);
        mainHandler.removeCallbacks(statusPoller);
        VmService.onActivityVisibility(false);
        if (camera != null) { camera.close(); camera = null; }
        volumeHandler.removeCallbacks(volumePoll);
        audio.unregisterAudioDeviceCallback(deviceCallback);
        if (volume != null) volume.stop();
        link.stop();
        homeReady.stop();
        link = new PanelLink(panel);
        panel.setLink(link);
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        WeakReference<MainActivity> ref = activeInstance;
        if (ref != null && ref.get() == this) activeInstance = null;
        super.onDestroy();
    }
}
