// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.app.Activity;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.Rect;
import android.graphics.RectF;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Log;
import android.view.Choreographer;
import android.view.Display;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.Window;
import android.view.WindowManager;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The device's front: the panel showing what iOS/iPadOS presents, rotated and fitted to this
 * screen across portrait and landscape, while forwarding finger multitouch, Android stylus
 * (hover, pressure, tilt/altitude, azimuth, eraser, barrel button) as Apple Pencil, and host
 * display rotation to iOS's IOKit HID digitizer and motion services.
 */
final class PanelView extends SurfaceView implements SurfaceHolder.Callback, PanelLink.Listener {
    private static final String TAG = "iDroid";
    private volatile int requestedHz;
    private static final float DEFAULT_ASPECT = (float) DeviceConfig.PANEL_WIDTH / DeviceConfig.PANEL_HEIGHT;
    private static final int MAX_FINGERS = 5;
    /** How near the top or bottom edge, in mm of this screen's glass, a finger comes down to be taken for one coming in over it. */
    private static final float RIM_MM = 5f;
    /** Android caps system back-gesture exclusion to 200 dp vertically per edge. */
    private static final float GESTURE_EXCLUSION_HEIGHT_DP = 200f;
    private static final float GESTURE_EXCLUSION_WIDTH_DP = 48f;
    private static final long SPLASH_AFTER_MS = 300, SPLASH_FADE_MS = 500;
    private static final float SPLASH_WIDTH = 0.22f;
    private static final long READY_AT_LATEST_MS = 240_000;
    private static final long QUIET_MS = 300, MOVING_MS = 1500, NO_FRAMES_MS = 3000;

    private final Object lock = new Object();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicBoolean drawScheduled = new AtomicBoolean(false);
    private final Runnable scheduledDraw = () -> {
        drawScheduled.set(false);
        draw();
    };
    private Bitmap frame;              // guarded by lock
    private final Matrix frameMatrix = new Matrix();
    private boolean surfaceReady;      // guarded by lock
    private int quarterTurns;          // guarded by lock: window/display transform (0=portrait, 1=90deg CCW, 2=180deg, 3=90deg CW)
    private int lastWindowRot = -1;    // guarded by lock: last Display.getRotation() seen
    private int rawSensorRot = -1;     // guarded by lock: physical gravity rotation before natural-landscape offset
    private int deviceQuarterTurns = -1; // guarded by lock: physical orientation sent to iOS HID
    private boolean naturalLandscape;  // guarded by lock: true when ROTATION_0 is landscape
    private int lastSentQuarterTurns = -1;
    private boolean haveGravity;         // guarded by lock
    private float gravityX, gravityY, gravityZ;  // guarded by lock, Android sensor units
    private long lastGravitySentAt;      // guarded by lock
    private volatile boolean panelOn = true;
    private boolean connected;
    private boolean ready;             // guarded by lock; iOS said its Home Screen is up
    private long connectedAt;          // guarded by lock
    private long readyAt, framesAtReady, framesSeen, lastFrameAt, firstFrameAt;
    private long linkFrames;           // guarded by lock: the ones the link brought
    private final RectF screen = new RectF();
    private int exclusionWidth, exclusionHeight;  // main thread: last bounds sent to gesture exclusion
    private float exclusionDensity;
    private boolean exclusionActive;   // main thread: whether non-empty exclusion rects are applied
    private final AtomicBoolean exclusionRefreshQueued = new AtomicBoolean();
    private final Runnable exclusionRefresh = () -> {
        exclusionRefreshQueued.set(false);
        if (Build.VERSION.SDK_INT >= 29) updateGestureExclusion(getWidth(), getHeight());
    };
    private final Paint bitmapPaint = new Paint(Paint.FILTER_BITMAP_FLAG);
    private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final int[] pointerOfFinger = new int[MAX_FINGERS];
    private boolean waking;            // main thread: the touch under way is the side button
    private volatile String status = "", statusDetail = "";
    private PanelLink link;

    private final BootAnimation animation = new BootAnimation();
    private long downSince = SystemClock.uptimeMillis();
    private long splashStart;
    private long splashFade;
    private boolean ticking;
    private final Choreographer.FrameCallback tick = nanos -> {
        ticking = false;
        draw();
        keepMoving();
    };

    PanelView(Context context) {
        super(context);
        getHolder().addCallback(this);
        textPaint.setColor(Color.LTGRAY);
        textPaint.setTextAlign(Paint.Align.CENTER);
        java.util.Arrays.fill(pointerOfFinger, -1);
    }

    private void requestDraw() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            drawScheduled.set(false);
            draw();
        } else if (drawScheduled.compareAndSet(false, true)) {
            mainHandler.post(scheduledDraw);
        }
    }

    private void requestDrawAndKeepMoving() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            drawScheduled.set(false);
            draw();
            keepMoving();
        } else {
            mainHandler.post(() -> {
                drawScheduled.set(false);
                draw();
                keepMoving();
            });
        }
    }

    void setStatus(String line, String detail) {
        status = line;
        statusDetail = detail;
        requestDraw();
    }

    void setLink(PanelLink link) {
        int q;
        float gx, gy, gz;
        boolean useGravity;
        synchronized (lock) {
            this.link = link;
            q = deviceQuarterTurns >= 0 ? deviceQuarterTurns : quarterTurns;
            lastSentQuarterTurns = q;
            useGravity = haveGravity;
            gx = gravityX;
            gy = gravityY;
            gz = gravityZ;
        }
        if (link != null) {
            if (useGravity) link.orientation(q, gx, gy, gz);
            else link.orientation(q);
        }
        onConnection(link, false);
    }

    void resetForRestart() {
        synchronized (lock) {
            long now = SystemClock.uptimeMillis();
            ready = false;
            readyAt = 0;
            firstFrameAt = 0;
            splashFade = 0;
            downSince = now;
            splashStart = now;
            frame = null;
            linkFrames = 0;
        }
        placeLayer();
        requestDrawAndKeepMoving();
    }

    /** Recomputes orientation from the window's Display and updates layout + guest HID sensors. */
    void syncRotation() {
        int w = getWidth(), h = getHeight();
        if (w > 0 && h > 0) {
            layoutScreen(w, h);
            requestDraw();
        } else {
            updateQuarterTurns(0, 0);
        }
    }

    private boolean isAutoRotateEnabled() {
        try {
            return Settings.System.getInt(getContext().getContentResolver(),
                    Settings.System.ACCELEROMETER_ROTATION, 1) != 0;
        } catch (RuntimeException e) {
            return true;
        }
    }

    /** Android's gravity vector in device coordinates, forwarded so iOS sees a physical stream. */
    void onGravityVector(float x, float y, float z) {
        PanelLink targetLink = null;
        int sendQ = 0;
        synchronized (lock) {
            boolean first = !haveGravity;
            float dx = Math.abs(x - gravityX), dy = Math.abs(y - gravityY), dz = Math.abs(z - gravityZ);
            haveGravity = true;
            gravityX = x;
            gravityY = y;
            gravityZ = z;
            long now = SystemClock.uptimeMillis();
            boolean changed = Math.max(dx, Math.max(dy, dz)) > 0.08f;
            if (!first && (!changed || now - lastGravitySentAt < 90) && now - lastGravitySentAt < 500) return;
            lastGravitySentAt = now;
            sendQ = deviceQuarterTurns >= 0 ? deviceQuarterTurns : quarterTurns;
            targetLink = link;
        }
        if (targetLink != null) targetLink.orientation(sendQ, x, y, z);
    }

    /**
     * Updates physical device orientation from Android's gravity sensor (0..359 deg clockwise).
     * The gravity sensor always tracks the physical device so iOS can rotate inside a fixed
     * window (Rotation Control); Display.getRotation() still drives the surface transform.
     */
    void onPhysicalOrientationChanged(int degrees) {
        if (degrees < 0 || degrees >= 360) return;
        PanelLink targetLink = null;
        int sendQ = 0;
        int loggedRot = 0;
        synchronized (lock) {
            if (rawSensorRot >= 0) {
                int center = ((4 - rawSensorRot) & 3) * 90;
                int diff = Math.abs(degrees - center);
                if (diff > 180) diff = 360 - diff;
                if (diff <= 50) return;
            }
            int rot;
            if (degrees >= 315 || degrees < 45) rot = Surface.ROTATION_0;
            else if (degrees < 135) rot = Surface.ROTATION_270;
            else if (degrees < 225) rot = Surface.ROTATION_180;
            else rot = Surface.ROTATION_90;
            rawSensorRot = rot;
            loggedRot = rot;
            int q = naturalLandscape ? ((rot + 1) & 3) : rot;
            deviceQuarterTurns = q;
            if (q != lastSentQuarterTurns && link != null) {
                lastSentQuarterTurns = q;
                sendQ = q;
                targetLink = link;
            }
        }
        if (targetLink != null) {
            Log.i(TAG, "orientation(sensor): deg=" + degrees + " rawRot=" + loggedRot + " sendQ=" + sendQ);
            targetLink.orientation(sendQ);
        }
    }

    private int updateQuarterTurns(int width, int height) {
        Display d = getDisplay();
        int rot = d != null ? d.getRotation() : Surface.ROTATION_0;
        int q = rot & 3;
        boolean natLand = false;
        boolean haveSize = width > 0 && height > 0;
        if (haveSize) {
            natLand = (q == Surface.ROTATION_0 || q == Surface.ROTATION_180)
                    ? (width > height)
                    : (height > width);
            if (natLand) q = (q + 1) & 3;
        }
        boolean autoRotate = isAutoRotateEnabled();
        PanelLink targetLink = null;
        int sendQ = q;
        boolean winChanged;
        synchronized (lock) {
            if (haveSize) {
                naturalLandscape = natLand;
            } else if (naturalLandscape) {
                q = (q + 1) & 3;
            }
            winChanged = (lastWindowRot != rot);
            lastWindowRot = rot;
            if (winChanged || autoRotate) {
                // Keep physical sensor rotation aligned with Display.getRotation() when auto-rotate
                // is active or the host window explicitly rotated.
                rawSensorRot = rot;
            }
            quarterTurns = q;
            if (!autoRotate && rawSensorRot >= 0) {
                deviceQuarterTurns = naturalLandscape ? ((rawSensorRot + 1) & 3) : rawSensorRot;
            } else {
                deviceQuarterTurns = q;
            }
            sendQ = deviceQuarterTurns;
            if ((sendQ != lastSentQuarterTurns || winChanged) && link != null) {
                lastSentQuarterTurns = sendQ;
                targetLink = link;
            }
        }
        if (targetLink != null) {
            Log.i(TAG, "orientation(window): size=" + width + "x" + height + " displayRot=" + rot
                    + " quarterTurns=" + q + " sendQ=" + sendQ + " natLand=" + natLand);
            targetLink.orientation(sendQ);
        }
        return q;
    }

    // ---- drawing ----

    @Override
    protected void onLayout(boolean changed, int left, int top, int right, int bottom) {
        super.onLayout(changed, left, top, right, bottom);
        if (Build.VERSION.SDK_INT >= 29) updateGestureExclusion(right - left, bottom - top);
    }

    /** Refreshes side back-gesture exclusion on the main thread whenever guest visibility changes. */
    private void refreshGestureExclusion() {
        if (Build.VERSION.SDK_INT < 29) return;
        if (Looper.myLooper() == Looper.getMainLooper()) {
            updateGestureExclusion(getWidth(), getHeight());
        } else if (exclusionRefreshQueued.compareAndSet(false, true)) {
            post(exclusionRefresh);
        }
    }

    /**
     * Excludes the middle 200 dp of the left and right edges (Android's per-edge cap) from
     * system Back gestures while iOS is showing, and clears exclusions while iOS is unavailable
     * so Android Back still exits the task during boot, sleep, or disconnect.
     */
    @android.annotation.TargetApi(29)
    private void updateGestureExclusion(int width, int height) {
        if (!showsIos()) {
            if (exclusionActive || exclusionWidth != 0) {
                exclusionActive = false;
                exclusionWidth = exclusionHeight = 0;
                setSystemGestureExclusionRects(Collections.emptyList());
            }
            return;
        }
        if (width <= 0 || height <= 0) return;
        float density = getResources().getDisplayMetrics().density;
        if (exclusionActive && width == exclusionWidth && height == exclusionHeight
                && density == exclusionDensity) return;
        int exclW = Math.min(width / 2, (int) Math.ceil(GESTURE_EXCLUSION_WIDTH_DP * density));
        int exclH = Math.min(height, (int) (GESTURE_EXCLUSION_HEIGHT_DP * density));
        if (exclW <= 0 || exclH <= 0) return;
        exclusionActive = true;
        exclusionWidth = width;
        exclusionHeight = height;
        exclusionDensity = density;
        int exclTop = (height - exclH) / 2;
        setSystemGestureExclusionRects(Arrays.asList(
                new Rect(0, exclTop, exclW, exclTop + exclH),
                new Rect(width - exclW, exclTop, width, exclTop + exclH)));
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        synchronized (lock) {
            surfaceReady = true;
            downSince = SystemClock.uptimeMillis();
        }
        updateQuarterTurns(getWidth(), getHeight());
        DisplayLink.surface(this, holder.getSurface());
        placeLayer();
        if (requestedHz > 0) DisplayLink.frameRate(this, requestedHz);
        draw();
        keepMoving();
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        layoutScreen(width, height);
        draw();
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        DisplayLink.surface(this, null);
        if (ticking) {
            Choreographer.getInstance().removeFrameCallback(tick);
            ticking = false;
        }
        synchronized (lock) {
            surfaceReady = false;
        }
    }

    /** The panel's rectangle: as large as fits in the current portrait or landscape orientation. */
    private void layoutScreen(int width, int height) {
        if (width <= 0 || height <= 0) return;
        int q = updateQuarterTurns(width, height);
        float aspect = DEFAULT_ASPECT;
        synchronized (lock) {
            if (frame != null) aspect = (float) frame.getWidth() / frame.getHeight();
        }
        if ((q & 1) != 0) aspect = 1f / aspect;
        float w = Math.min(width, height * aspect), h = w / aspect;
        float left = (width - w) / 2f, top = (height - h) / 2f;
        synchronized (lock) {
            screen.set(left, top, left + w, top + h);
        }
        placeLayer();
    }

    private void placeLayer() {
        int l, t, w, h, q;
        float alpha;
        synchronized (lock) {
            l = Math.round(screen.left);
            t = Math.round(screen.top);
            w = Math.round(screen.width());
            h = Math.round(screen.height());
            q = quarterTurns;
            alpha = shown(SystemClock.uptimeMillis());
        }
        DisplayLink.alpha(this, alpha);
        DisplayLink.panel(this, l, t, w, h, q, panelOn);
        refreshGestureExclusion();
    }

    private void drawFrameBitmap(Canvas c) {
        int fw = frame.getWidth(), fh = frame.getHeight();
        if (fw <= 0 || fh <= 0) return;
        if (quarterTurns == 0) {
            c.drawBitmap(frame, null, screen, bitmapPaint);
            return;
        }
        frameMatrix.reset();
        frameMatrix.postTranslate(-fw / 2f, -fh / 2f);
        if (quarterTurns == 1) {
            frameMatrix.postRotate(-90f);
            frameMatrix.postScale(screen.width() / fh, screen.height() / fw);
        } else if (quarterTurns == 2) {
            frameMatrix.postRotate(180f);
            frameMatrix.postScale(screen.width() / fw, screen.height() / fh);
        } else {
            frameMatrix.postRotate(90f);
            frameMatrix.postScale(screen.width() / fh, screen.height() / fw);
        }
        frameMatrix.postTranslate(screen.centerX(), screen.centerY());
        c.drawBitmap(frame, frameMatrix, bitmapPaint);
    }

    private void draw() {
        float alpha;
        synchronized (lock) {
            if (!surfaceReady) return;
            Canvas c = getHolder().lockHardwareCanvas();
            if (c == null) return;
            try {
                c.drawColor(Color.BLACK);
                c.save();
                c.clipRect(screen);
                long now = SystemClock.uptimeMillis();
                float shown = iosShown(now);
                if (frame != null && panelOn && shown > 0) drawFrameBitmap(c);
                if (splashStart != 0) drawSplash(c, splashTime(now), frame != null ? 1 - shown : 1);
                c.restore();
            } finally {
                getHolder().unlockCanvasAndPost(c);
            }
            alpha = shown(SystemClock.uptimeMillis());
        }
        DisplayLink.alpha(this, alpha);
    }

    private void keepMoving() {
        boolean moving;
        synchronized (lock) {
            long now = SystemClock.uptimeMillis();
            boolean up = up(now);
            moving = surfaceReady && (splashStart == 0 ? !up
                    : splashFade != 0 || up || now - splashStart < (long) (BootAnimation.INTRO * 1000));
        }
        if (moving && !ticking) {
            ticking = true;
            Choreographer.getInstance().postFrameCallback(tick);
        }
    }

    private float splashTime(long now) {
        return Math.min(BootAnimation.INTRO, (now - splashStart) / 1000f);
    }

    private float iosShown(long now) {
        if (!up(now)) {
            splashFade = 0;
            if (splashStart == 0 && now - downSince >= SPLASH_AFTER_MS) splashStart = now;
        } else if (splashStart != 0) {
            if (splashFade == 0 && homeShown(now) && now - splashStart >= (long) (BootAnimation.INTRO * 1000))
                splashFade = now;
            if (splashFade != 0 && now - splashFade >= SPLASH_FADE_MS) splashStart = splashFade = 0;
        }
        return shown(now);
    }

    private boolean homeShown(long now) {
        if (!ready) return true;
        long frames = DisplayLink.frames() + linkFrames;
        if (frames != framesSeen) {
            framesSeen = frames;
            lastFrameAt = now;
            if (firstFrameAt == 0 && frames != framesAtReady) firstFrameAt = now;
        }
        if (firstFrameAt == 0) return now - readyAt >= NO_FRAMES_MS;
        return now - lastFrameAt >= QUIET_MS || now - firstFrameAt >= MOVING_MS;
    }

    private boolean up(long now) {
        if (!connected) return false;
        if (ready) return true;
        return now - connectedAt >= READY_AT_LATEST_MS && (frame != null || DisplayLink.frames() + linkFrames > 0);
    }

    private float shown(long now) {
        if (splashStart == 0) return up(now) ? 1 : 0;
        return splashFade == 0 ? 0 : Math.min(1, (float) (now - splashFade) / SPLASH_FADE_MS);
    }

    private void drawSplash(Canvas c, float t, float opacity) {
        int saved = opacity < 1 ? c.saveLayerAlpha(screen, (int) (255 * opacity)) : c.save();
        c.drawColor(Color.BLACK);
        float minSide = Math.min(screen.width(), screen.height());
        float unit = minSide * SPLASH_WIDTH / BootAnimation.WIDTH;
        float cy = screen.centerY() - (BootAnimation.TOP + BootAnimation.BOTTOM) / 2 * unit;
        animation.draw(c, screen.centerX(), cy, unit, t);
        float told = Math.max(0, Math.min(1, (t - BootAnimation.INTRO + 0.6f) / 0.6f));
        if (told > 0) {
            float y = cy + BootAnimation.BOTTOM * unit + minSide * 0.14f;
            textPaint.setAlpha((int) (200 * told));
            textPaint.setTextSize(minSide * 0.045f);
            c.drawText(status, screen.centerX(), y, textPaint);
            textPaint.setTextSize(minSide * 0.03f);
            c.drawText(statusDetail, screen.centerX(), y + minSide * 0.07f, textPaint);
        }
        c.restoreToCount(saved);
    }

    // ---- the link (its reader thread) ----

    @Override
    public void onFrame(int width, int height, ByteBuffer pixels) {
        boolean resized = false;
        synchronized (lock) {
            if (frame == null || frame.getWidth() != width || frame.getHeight() != height) {
                frame = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888);
                resized = true;
            }
            frame.copyPixelsFromBuffer(pixels);
            ++linkFrames;
        }
        if (resized) {
            mainHandler.post(() -> {
                layoutScreen(getWidth(), getHeight());
                drawScheduled.set(false);
                draw();
            });
        } else {
            requestDraw();
        }
    }

    @Override
    public void onPower(boolean on) {
        panelOn = on;
        placeLayer();
        requestDraw();
        refreshGestureExclusion();
    }

    @Override
    public void onRefreshRate(int hz) {
        requestedHz = hz;
        DisplayLink.frameRate(this, hz);
        mainHandler.post(() -> {
            Display display = getDisplay();
            if (display == null || !(getContext() instanceof Activity)) return;
            Display.Mode now = display.getMode(), best = null;
            for (Display.Mode m : display.getSupportedModes()) {
                if (m.getPhysicalWidth() != now.getPhysicalWidth() || m.getPhysicalHeight() != now.getPhysicalHeight())
                    continue;
                boolean enough = m.getRefreshRate() > hz - 1, bestEnough = best != null && best.getRefreshRate() > hz - 1;
                if (best == null || (enough && !bestEnough)
                        || (enough == bestEnough && (enough ? m.getRefreshRate() < best.getRefreshRate()
                                                            : m.getRefreshRate() > best.getRefreshRate())))
                    best = m;
            }
            if (best == null) return;
            Window window = ((Activity) getContext()).getWindow();
            WindowManager.LayoutParams attrs = window.getAttributes();
            if (attrs.preferredDisplayModeId == best.getModeId()) return;
            attrs.preferredDisplayModeId = best.getModeId();
            window.setAttributes(attrs);
        });
    }

    @Override
    public void onConnection(PanelLink source, boolean isConnected) {
        if (isConnected && source != null) {
            int q;
            synchronized (lock) {
                if (source == this.link) {
                    q = deviceQuarterTurns >= 0 ? deviceQuarterTurns : quarterTurns;
                    lastSentQuarterTurns = q;
                } else {
                    q = -1;
                }
            }
            if (q >= 0) { Log.i(TAG, "orientation(connect): sendQ=" + q); source.orientation(q); }
        }
        synchronized (lock) {
            if (link != source) return;
            long now = SystemClock.uptimeMillis();
            boolean wasUp = up(now);
            connected = isConnected;
            connectedAt = now;
            if (wasUp) downSince = now;
        }
        mainHandler.post(() -> {
            if (!isConnected) java.util.Arrays.fill(pointerOfFinger, -1);
            if (isConnected) {
                syncRotation();
                mainHandler.postDelayed(() -> { draw(); keepMoving(); }, READY_AT_LATEST_MS);
            }
            drawScheduled.set(false);
            draw();
            keepMoving();
            refreshGestureExclusion();
        });
    }

    void onReady(boolean isReady) {
        synchronized (lock) {
            long now = SystemClock.uptimeMillis();
            boolean wasUp = up(now);
            if (isReady && !ready) {
                readyAt = now;
                framesAtReady = framesSeen = DisplayLink.frames() + linkFrames;
                firstFrameAt = 0;
            }
            ready = isReady;
            if (wasUp && !up(now)) downSince = now;
        }
        requestDrawAndKeepMoving();
        refreshGestureExclusion();
    }

    // ---- coordinate mapping & touches / Apple Pencil stylus ----

    private static float clamp01(float v) {
        return v < 0f ? 0f : (v > 1f ? 1f : v);
    }

    /** Maps view-normalized [0..1]x[0..1] into the fixed portrait iOS digitizer [0..1]x[0..1]. */
    private void mapViewNormToPortrait(float nx, float ny, float[] out) {
        int q;
        synchronized (lock) {
            q = quarterTurns;
        }
        float cx = clamp01(nx), cy = clamp01(ny);
        switch (q & 3) {
            case 1:
                out[0] = 1f - cy;
                out[1] = cx;
                break;
            case 2:
                out[0] = 1f - cx;
                out[1] = 1f - cy;
                break;
            case 3:
                out[0] = cy;
                out[1] = 1f - cx;
                break;
            default:
                out[0] = cx;
                out[1] = cy;
                break;
        }
    }

    private void mapPixelToPortrait(float px, float py, float[] out) {
        float nx, ny;
        int q;
        synchronized (lock) {
            float sw = screen.width(), sh = screen.height();
            nx = sw > 0f ? (px - screen.left) / sw : 0.5f;
            ny = sh > 0f ? (py - screen.top) / sh : 0.5f;
            q = quarterTurns;
        }
        float cx = clamp01(nx), cy = clamp01(ny);
        switch (q & 3) {
            case 1:
                out[0] = 1f - cy;
                out[1] = cx;
                break;
            case 2:
                out[0] = 1f - cx;
                out[1] = 1f - cy;
                break;
            case 3:
                out[0] = cy;
                out[1] = 1f - cx;
                break;
            default:
                out[0] = cx;
                out[1] = cy;
                break;
        }
    }

    private int fingerOf(int pointerId, boolean assign) {
        for (int f = 0; f < MAX_FINGERS; ++f)
            if (pointerOfFinger[f] == pointerId) return f;
        if (assign)
            for (int f = 0; f < MAX_FINGERS; ++f)
                if (pointerOfFinger[f] < 0) {
                    pointerOfFinger[f] = pointerId;
                    return f;
                }
        return -1;
    }

    private static long timeOf(MotionEvent e) {
        return android.os.Build.VERSION.SDK_INT >= 34 ? e.getEventTimeNanos() : e.getEventTime() * 1000000L;
    }

    private static long timeOf(MotionEvent e, int h) {
        return android.os.Build.VERSION.SDK_INT >= 34 ? e.getHistoricalEventTimeNanos(h) : e.getHistoricalEventTime(h) * 1000000L;
    }

    private final float[] tmpXY = new float[2];

    /**
     * Of a finger's first sample: the top or bottom edge where it came down this close to it.
     * iOS goes Home, opens Control Center and so on only for a finger that comes in over the
     * edge, as an iPhone's glass reports one: at its rim (ikernel takes 2 mm of the panel for
     * that). Android's screens report a finger's first contact further in: an S25 Ultra 50 to
     * 65 px of 3120 above the bottom, 3 mm, and iOS took the swipe Home that began there for
     * one on the content. How far in depends on the glass, not on iOS's panel, so the band is
     * in mm of this screen. 5 mm of it are within the safe areas iOS keeps clear of controls
     * (the Home indicator's, the status bar's) on any phone's screen.
     */
    private float atRim(float py) {
        android.util.DisplayMetrics m = getResources().getDisplayMetrics();
        float dpi = m.ydpi >= 100 && m.ydpi <= 1000 ? m.ydpi : m.densityDpi;  // some report no ydpi
        float band = RIM_MM / 25.4f * dpi;
        synchronized (lock) {
            if (py >= screen.bottom - band) return screen.bottom;
            if (py <= screen.top + band) return screen.top;
            return py;
        }
    }

    private void send(long nanos, int finger, int phase, float px, float py) {
        mapPixelToPortrait(px, py, tmpXY);
        link.touch(nanos, finger, phase, tmpXY[0], tmpXY[1]);
    }

    private void sendViewNorm(long nanos, int finger, int phase, float nx, float ny) {
        mapViewNormToPortrait(nx, ny, tmpXY);
        link.touch(nanos, finger, phase, tmpXY[0], tmpXY[1]);
    }

    private static boolean isStylus(MotionEvent e, int pointerIndex) {
        int tt = e.getToolType(pointerIndex);
        return tt == MotionEvent.TOOL_TYPE_STYLUS || tt == MotionEvent.TOOL_TYPE_ERASER;
    }

    private void sendStylusSample(long nanos, int phase, boolean inRange, boolean touching,
                                  MotionEvent e, int i, int historyIndex) {
        float px = historyIndex < 0 ? e.getX(i) : e.getHistoricalX(i, historyIndex);
        float py = historyIndex < 0 ? e.getY(i) : e.getHistoricalY(i, historyIndex);
        float pressure = historyIndex < 0 ? e.getPressure(i) : e.getHistoricalPressure(i, historyIndex);
        float tiltRad = historyIndex < 0
                ? e.getAxisValue(MotionEvent.AXIS_TILT, i)
                : e.getHistoricalAxisValue(MotionEvent.AXIS_TILT, i, historyIndex);
        float orientRad = historyIndex < 0
                ? e.getAxisValue(MotionEvent.AXIS_ORIENTATION, i)
                : e.getHistoricalAxisValue(MotionEvent.AXIS_ORIENTATION, i, historyIndex);

        int q;
        synchronized (lock) {
            q = quarterTurns;
        }
        mapPixelToPortrait(px, py, tmpXY);

        float clampedPressure = clamp01(pressure);
        float altitudeDeg = Math.max(0f, Math.min(90f, 90f - (float) Math.toDegrees(tiltRad)));
        // Android AXIS_ORIENTATION: 0 rad = up (-Y), +PI/2 = right (+X);
        // iOS IOHID polar azimuth: 0 deg = right (+X), 90 deg = down (+Y), 270 deg = up (-Y).
        float azimuthDeg = (((float) Math.toDegrees(orientRad) + 270f - q * 90f) % 360f + 360f) % 360f;

        int flags = 0;
        if (inRange) flags |= PanelLink.STYLUS_FLAG_IN_RANGE;
        if (touching) flags |= PanelLink.STYLUS_FLAG_TOUCH;
        if (e.getToolType(i) == MotionEvent.TOOL_TYPE_ERASER) flags |= PanelLink.STYLUS_FLAG_ERASER;
        int buttons = e.getButtonState();
        if ((buttons & (MotionEvent.BUTTON_STYLUS_PRIMARY | MotionEvent.BUTTON_STYLUS_SECONDARY)) != 0) {
            flags |= PanelLink.STYLUS_FLAG_BARREL;
        }
        link.stylus(nanos, phase, flags, tmpXY[0], tmpXY[1], clampedPressure, altitudeDeg, azimuthDeg);
    }

    // ---- Android's back ----

    private static final int SYNTHETIC = -2;
    private static final float BACK_COMMIT_X = 0.6f;
    private static final int BACK_END_STEPS = 4;
    private static final long BACK_END_STEP_MS = 12;
    private int backFinger = -1;
    private boolean backEnding;
    private float backX, backY;

    boolean backStart(float touchX, float touchY) {
        if (!showsIos()) return false;
        if (backFinger >= 0) return true;
        int f = fingerOf(SYNTHETIC, true);
        if (f < 0) return true;
        backFinger = f;
        backEnding = false;
        backX = 0f;
        backY = panelY(touchY);
        sendViewNorm(0, f, PanelLink.DOWN, 0f, backY);
        backMove(touchX, touchY);
        return true;
    }

    void backMove(float touchX, float touchY) {
        if (!backHeld() || backEnding) return;
        float x;
        synchronized (lock) {
            x = screen.width() > 0f ? (touchX - screen.left) / screen.width() : 0f;
        }
        backX = clamp01(x);
        backY = panelY(touchY);
        sendViewNorm(0, backFinger, PanelLink.MOVE, backX, backY);
    }

    void backEnd(boolean commit) {
        if (!backHeld() || backEnding) return;
        backEnding = true;
        final int f = backFinger;
        final float from = backX, to = commit ? Math.max(backX, BACK_COMMIT_X) : 0f;
        for (int s = 1; s <= BACK_END_STEPS; ++s) {
            final int step = s;
            mainHandler.postDelayed(() -> {
                if (backFinger != f || !backHeld()) return;
                backX = from + (to - from) * step / BACK_END_STEPS;
                sendViewNorm(0, f, PanelLink.MOVE, backX, backY);
                if (step == BACK_END_STEPS) {
                    sendViewNorm(0, f, PanelLink.UP, backX, backY);
                    pointerOfFinger[f] = -1;
                    backFinger = -1;
                }
            }, s * BACK_END_STEP_MS);
        }
    }

    boolean showsIos() {
        if (link == null || !panelOn || waking) return false;
        synchronized (lock) {
            return connected && splashStart == 0;
        }
    }

    private boolean backHeld() {
        if (backFinger >= 0 && pointerOfFinger[backFinger] != SYNTHETIC) backFinger = -1;
        return backFinger >= 0;
    }

    private float panelY(float py) {
        synchronized (lock) {
            return screen.height() > 0f ? clamp01((py - screen.top) / screen.height()) : 0.5f;
        }
    }

    @Override
    public boolean onHoverEvent(MotionEvent e) {
        if (link == null || !showsIos()) return super.onHoverEvent(e);
        if (e.getPointerCount() <= 0 || !isStylus(e, 0)) return super.onHoverEvent(e);
        switch (e.getActionMasked()) {
            case MotionEvent.ACTION_HOVER_ENTER:
                sendStylusSample(timeOf(e), PanelLink.STYLUS_HOVER_ENTER, true, false, e, 0, -1);
                return true;
            case MotionEvent.ACTION_HOVER_MOVE:
                for (int h = 0; h < e.getHistorySize(); ++h) {
                    sendStylusSample(timeOf(e, h), PanelLink.STYLUS_HOVER_MOVE, true, false, e, 0, h);
                }
                sendStylusSample(timeOf(e), PanelLink.STYLUS_HOVER_MOVE, true, false, e, 0, -1);
                return true;
            case MotionEvent.ACTION_HOVER_EXIT:
                sendStylusSample(timeOf(e), PanelLink.STYLUS_HOVER_EXIT, false, false, e, 0, -1);
                return true;
            default:
                return super.onHoverEvent(e);
        }
    }

    @Override
    public boolean onTouchEvent(MotionEvent e) {
        if (link == null) return false;
        int action = e.getActionMasked();
        synchronized (lock) {
            if (splashStart != 0) {
                if (up(SystemClock.uptimeMillis()) && splashFade == 0 && action == MotionEvent.ACTION_DOWN) {
                    splashFade = SystemClock.uptimeMillis();
                    mainHandler.post(this::keepMoving);
                }
                return true;
            }
        }
        if (action == MotionEvent.ACTION_DOWN && !panelOn) {
            waking = true;
            refreshGestureExclusion();
            link.key(PanelLink.USAGE_POWER, true);
        }
        if (waking) {
            if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                waking = false;
                refreshGestureExclusion();
                link.key(PanelLink.USAGE_POWER, false);
            }
            return true;
        }
        switch (action) {
            case MotionEvent.ACTION_DOWN:
            case MotionEvent.ACTION_POINTER_DOWN: {
                int i = e.getActionIndex();
                if (isStylus(e, i)) {
                    sendStylusSample(timeOf(e), PanelLink.STYLUS_DOWN, true, true, e, i, -1);
                } else {
                    int f = fingerOf(e.getPointerId(i), true);
                    if (f >= 0) send(timeOf(e), f, PanelLink.DOWN, e.getX(i), atRim(e.getY(i)));
                }
                break;
            }
            case MotionEvent.ACTION_MOVE:
                for (int h = 0; h <= e.getHistorySize(); ++h) {
                    boolean last = h == e.getHistorySize();
                    long at = last ? timeOf(e) : timeOf(e, h);
                    for (int i = 0; i < e.getPointerCount(); ++i) {
                        if (isStylus(e, i)) {
                            sendStylusSample(at, PanelLink.STYLUS_MOVE, true, true, e, i, last ? -1 : h);
                            continue;
                        }
                        int f = fingerOf(e.getPointerId(i), false);
                        if (f < 0) continue;
                        if (last) send(at, f, PanelLink.MOVE, e.getX(i), e.getY(i));
                        else send(at, f, PanelLink.MOVE, e.getHistoricalX(i, h), e.getHistoricalY(i, h));
                    }
                }
                break;
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_POINTER_UP: {
                int i = e.getActionIndex();
                if (isStylus(e, i)) {
                    sendStylusSample(timeOf(e), PanelLink.STYLUS_UP, false, false, e, i, -1);
                } else {
                    int f = fingerOf(e.getPointerId(i), false);
                    if (f >= 0) {
                        send(timeOf(e), f, PanelLink.UP, e.getX(i), e.getY(i));
                        pointerOfFinger[f] = -1;
                    }
                }
                break;
            }
            case MotionEvent.ACTION_CANCEL:
                for (int i = 0; i < e.getPointerCount(); ++i) {
                    if (isStylus(e, i)) {
                        sendStylusSample(timeOf(e), PanelLink.STYLUS_CANCEL, false, false, e, i, -1);
                        continue;
                    }
                    int f = fingerOf(e.getPointerId(i), false);
                    if (f >= 0) {
                        send(timeOf(e), f, PanelLink.CANCEL, e.getX(i), e.getY(i));
                        pointerOfFinger[f] = -1;
                    }
                }
                break;
            default:
                break;
        }
        return true;
    }
}
