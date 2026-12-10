// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.KeyEvent;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.window.BackEvent;
import android.window.OnBackAnimationCallback;
import android.window.OnBackInvokedDispatcher;

import java.io.File;
import java.lang.ref.WeakReference;

/**
 * The iPhone that runs on this device: boots it (Kernel), keeps it alive in the foreground
 * service bucket (VmService), and shows its screen on the whole of this one's. The Android
 * volume keys are the phone's volume keys; there is no side button (iOS is set not to lock:
 * tools/fwprep/data.go).
 */
public final class MainActivity extends Activity {
    private static volatile WeakReference<MainActivity> activeInstance;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private PanelLink link;
    private PanelView panel;
    private HomeReady homeReady;
    private volatile boolean started;
    private volatile boolean firstBootSession;
    private volatile Kernel.State bootState;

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
        if (Setup.needed(this)) {  // a device not set up yet: the guide first
            startActivity(new Intent(this, SetupActivity.class));
            finish();
            return;
        }
        activeInstance = new WeakReference<>(this);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        // The whole screen, under the system bars (hidden, onWindowFocusChanged) and around
        // a camera cutout, as the phone's own panel goes around its.
        WindowManager.LayoutParams attrs = getWindow().getAttributes();
        attrs.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
        getWindow().setAttributes(attrs);
        if (Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);

        panel = new PanelView(this);
        link = new PanelLink(panel);
        panel.setLink(link);
        homeReady = new HomeReady(this, panel);
        setContentView(panel);
        if (Build.VERSION.SDK_INT >= 34) followBackGestures();
        else if (Build.VERSION.SDK_INT >= 33) takeBack();
        ensureBackgroundProtections();
        if (savedInstanceState == null) Installer.handle(this, getIntent());  // IPA files (InstallActivity)
        UpdateCheck.onLaunch(this);  // a newer release on GitHub: offered in a dialog
    }

    /**
     * Ensures notification permission (so OEM cleaners see an active ongoing notification) and
     * battery-optimization exemption (once, unless automated by scripts/demo.sh).
     */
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

    /** A back with no gesture to follow: nothing on iOS; with no iOS on the panel, out of the app. */
    private void backWithoutGesture() {
        if (!panel.showsIos()) moveTaskToBack(true);
    }

    /**
     * Android's back gesture from the left edge is iOS's, as it happens: the system tells how
     * the finger moves from the moment it takes the gesture, and the panel's finger moves with
     * it (PanelView.backStart). One from the right edge (iOS has none there) and a back with
     * no gesture (the button, which gets onBackInvoked alone) are backWithoutGesture: nothing,
     * or with no iOS on the panel, out of the app.
     */
    @android.annotation.TargetApi(34)
    private void followBackGestures() {
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                new OnBackAnimationCallback() {
                    private boolean following;  // a gesture under way, which iOS takes

                    @Override
                    public void onBackStarted(BackEvent e) {
                        // iOS has no back from the right edge: that one ends in backWithoutGesture.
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

    /** Android 13: back is a callback, with nothing of the gesture before its end. */
    @android.annotation.TargetApi(33)
    private void takeBack() {
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                this::backWithoutGesture);
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent e) {
        // Before Android 13 back is a key (from 13 on, onCreate's callback has it), with nothing
        // of the gesture before its end.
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

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (!hasFocus) return;
        WindowInsetsController c = getWindow().getInsetsController();
        if (c != null) {
            c.hide(WindowInsets.Type.systemBars());
            c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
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
        final android.content.Context app = getApplicationContext();
        VmService.onActivityVisibility(true);
        // Start VmService synchronously while MainActivity is in the foreground so Android 12+
        // always allows foreground service promotion and AudioLink stays up across app switches.
        if (Kernel.hasFirmware(app)) VmService.start(app);
        new Thread(() -> {  // (it looks for a running system over the network first)
            boolean first = Setup.firstBoot(app);  // before the boot: it makes what tells
            firstBootSession = first;
            if (first) {
                panel.setStatus(app.getString(R.string.status_first_boot), app.getString(R.string.status_first_boot_detail));
            } else {
                panel.setStatus(app.getString(R.string.status_boot_starting), "");
            }
            Kernel.State state = Kernel.boot(app);
            bootState = state;
            homeReady.start();  // after the boot: a new one has removed what the last said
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
    }

    @Override
    protected void onStop() {
        started = false;
        mainHandler.removeCallbacks(statusPoller);
        VmService.onActivityVisibility(false);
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
