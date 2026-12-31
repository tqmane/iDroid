// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Stateful translator for Android external touchpad multi-finger gestures
 * (TouchpadInputMapper / GestureConverter fake-finger streams with SOURCE_MOUSE).
 *
 * Verified against Android 14-17 MotionEvent constants and iPadOS 27.2.1 (24B156)
 * BackBoardHIDTouchEventProcessor / UIKitCore disassembly:
 * - CLASSIFICATION_TWO_FINGER_SWIPE (3): emits phased IOHIDEventTypeScroll (type 6)
 *   deltas (1.0 unit = 10 iOS pt in UIScrollEvent). Defers PHASE_BEGAN until the first
 *   non-zero move so Android 17's 0 ms post-fling ACTION_DOWN + ACTION_CANCEL marker
 *   emits zero HID events and never interrupts iPadOS momentum coasting. Also preserves
 *   any unclassified 1-frame touchpad ACTION_DOWN origin before TouchpadInputMapper
 *   promotes the stream to TWO_FINGER_SWIPE.
 * - CLASSIFICATION_PINCH (5): reports both incremental ScaleZ deltas (for macOS
 *   IOHIDEventTypeScale) and cumulative span ratios (for iOS/iPadOS 2-finger direct
 *   digitizer pinch synthesis around the live cursor, bypassing UIKitCore's Mapbox-only
 *   UITransformEvent gate so GoodNotes, Safari, Photos, and all UIPinchGestureRecognizer
 *   views zoom smoothly).
 */
final class TouchpadGestures {
    // Mirror android.view.MotionEvent action & classification constants (pure JVM testable).
    static final int ACTION_DOWN = 0;
    static final int ACTION_UP = 1;
    static final int ACTION_MOVE = 2;
    static final int ACTION_CANCEL = 3;
    static final int ACTION_POINTER_DOWN = 5;
    static final int ACTION_POINTER_UP = 6;

    static final int CLASSIFICATION_NONE = 0;
    static final int CLASSIFICATION_AMBIGUOUS_GESTURE = 1;
    static final int CLASSIFICATION_DEEP_PRESS = 2;
    static final int CLASSIFICATION_TWO_FINGER_SWIPE = 3;
    static final int CLASSIFICATION_MULTI_FINGER_SWIPE = 4;
    static final int CLASSIFICATION_PINCH = 5;

    static final int PHASE_NONE = 0;
    static final int PHASE_BEGAN = 1;
    static final int PHASE_CHANGED = 2;
    static final int PHASE_ENDED = 4;
    static final int PHASE_CANCELLED = 8;

    private static final float SCROLL_DP_PER_UNIT = 12f;
    // On macOS, 1.0 scroll unit moves a document by 40 pt (4x iPadOS's 10 pt)
    // before scroll acceleration, so use 4x gentler dp-per-unit scaling.
    static final float MAC_SCROLL_DP_PER_UNIT = 48f;
    private static final float MIN_PINCH_SPAN_PX = 1e-3f;
    private static final float MIN_PINCH_START_MOVE_PX = 1.0f;
    private static final float MIN_SCALE_DELTA = -0.75f;
    private static final float MAX_SCALE_DELTA = 2.0f;
    private static final float MIN_CUMULATIVE_SCALE = 0.10f;
    private static final float MAX_CUMULATIVE_SCALE = 10.0f;

    // Normalized screen-space half-span at scale=1.0 for iOS/iPadOS 2-finger pinch synthesis.
    // Kept compact (0.022 zoom-in / 0.042 zoom-out) so both synthetic contacts land inside
    // Stage Manager windows (such as GoodNotes) around the hovered pointer position while
    // staying strictly inside the 2 mm edge-swipe rim [0.025, 0.975].
    static final float PINCH_BASE_RADIUS_IN = 0.055f;
    static final float PINCH_BASE_RADIUS_OUT = 0.082f;
    private static final float PINCH_SAFE_EDGE = 0.025f;
    private static final float INV_SQRT2 = 0.70710678f;

    interface Sink {
        void onScroll(long nanos, int phase, float dy, float dx);
        void onPinch(long nanos, int phase, float scaleDelta, float cumulativeScale);
        default void onSecondaryTap(long nanos) {}
    }

    private static final int RAW_IDLE = 0;
    private static final int RAW_PENDING = 1;
    private static final int RAW_SCROLL = 2;
    private static final int RAW_PINCH = 3;
    private static final long RAW_TAP_MAX_NS = 280_000_000L;
    static final long SINGLE_TAP_MAX_NS = 300_000_000L;
    static final float SINGLE_TAP_SLOP_DP = 12f;

    private boolean swipeTracking;
    private boolean swipeBegan;
    private float swipeLastX, swipeLastY;

    private boolean pinchTracking;
    private boolean pinchBegan;
    private float pinchInitialSpan;
    private float pinchLastSpan;
    private float pinchCumulativeScale = 1.0f;

    private boolean ambiguousDown;
    private float ambiguousX, ambiguousY;

    private boolean pendingOrigin;
    private float pendingX, pendingY;

    private boolean pendingTap;
    private long pendingTapDownNanos;
    private float pendingTapX, pendingTapY;

    private int rawMode = RAW_IDLE;
    private long rawDownNanos;
    private float rawInitCx, rawInitCy;
    private float rawInitX0, rawInitY0, rawInitX1, rawInitY1;
    private float rawInitSpan;

    static boolean isMultiFingerGesture(int classification, int pointerCount) {
        return classification == CLASSIFICATION_TWO_FINGER_SWIPE
                || classification == CLASSIFICATION_PINCH
                || classification == CLASSIFICATION_MULTI_FINGER_SWIPE
                || classification == CLASSIFICATION_AMBIGUOUS_GESTURE
                || pointerCount >= 2;
    }

    /**
     * Multi-finger touchpad gestures (2-finger swipe, pinch, ambiguous) must not hijack
     * an active button-held drag (e.g. click-and-drag with a second finger on a touchpad).
     */
    static boolean allowsMultiFingerGesture(int heldButtons, int eventButtons) {
        return heldButtons == 0 && eventButtons == 0;
    }

    static boolean shouldSynthesizePrimaryButton(int action, int classification, int pointerCount, int buttons) {
        return shouldSynthesizePrimaryButton(action, classification, pointerCount, buttons, false);
    }

    static boolean shouldSynthesizePrimaryButton(
            int action, int classification, int pointerCount, int buttons, boolean isTouchpadDevice) {
        // External physical touchpads report real clicks via BUTTON_PRIMARY; synthesizing a left
        // button on unclassified buttonState==0 ACTION_DOWN/MOVE turns a 2-finger scroll's initial
        // contact frame into a phantom click that aborts continuous scrolling.
        if (isTouchpadDevice) return false;
        if (buttons != 0 || pointerCount != 1) return false;
        if (classification != CLASSIFICATION_NONE && classification != CLASSIFICATION_DEEP_PRESS) {
            return false;
        }
        return action == ACTION_DOWN || action == ACTION_MOVE;
    }

    /**
     * Computes isotropic normalized screen coordinates (u0, v0, u1, v1) in [0.025..0.975] for a
     * synthetic 2-finger pinch centered at cursor (cx, cy) on a panel of size (panelW x panelH).
     */
    static void computePinchFingerPair(
            float cx, float cy, float panelW, float panelH,
            float cumulativeScale, boolean zoomOutStart, float[] out4) {
        float aspect = (panelW > 0f && panelH > 0f) ? (panelW / panelH) : 1.3333334f;
        float baseR = zoomOutStart ? PINCH_BASE_RADIUS_OUT : PINCH_BASE_RADIUS_IN;
        float scale = clamp(cumulativeScale, MIN_CUMULATIVE_SCALE, MAX_CUMULATIVE_SCALE);
        float r = clamp(baseR * scale, 0.004f, 0.42f);

        float xScale = aspect >= 1f ? (1f / aspect) : 1f;
        float yScale = aspect < 1f ? aspect : 1f;
        float baseDx = baseR * INV_SQRT2 * xScale;
        float baseDy = baseR * INV_SQRT2 * yScale;
        float safeCx = clamp(cx, PINCH_SAFE_EDGE + baseDx, 1f - PINCH_SAFE_EDGE - baseDx);
        float safeCy = clamp(cy, PINCH_SAFE_EDGE + baseDy, 1f - PINCH_SAFE_EDGE - baseDy);

        float dx = r * INV_SQRT2 * xScale;
        float dy = r * INV_SQRT2 * yScale;
        out4[0] = clamp(safeCx - dx, PINCH_SAFE_EDGE, 1f - PINCH_SAFE_EDGE);
        out4[1] = clamp(safeCy - dy, PINCH_SAFE_EDGE, 1f - PINCH_SAFE_EDGE);
        out4[2] = clamp(safeCx + dx, PINCH_SAFE_EDGE, 1f - PINCH_SAFE_EDGE);
        out4[3] = clamp(safeCy + dy, PINCH_SAFE_EDGE, 1f - PINCH_SAFE_EDGE);
    }

    private static float clamp(float v, float lo, float hi) {
        return v < lo ? lo : (v > hi ? hi : v);
    }

    boolean isSwipeActive() {
        return swipeTracking;
    }

    boolean isPinchActive() {
        return pinchTracking;
    }

    boolean isRawTwoFingerActive() {
        return rawMode != RAW_IDLE;
    }

    void reset() {
        swipeTracking = false;
        swipeBegan = false;
        pinchTracking = false;
        pinchBegan = false;
        pinchInitialSpan = 0f;
        pinchLastSpan = 0f;
        pinchCumulativeScale = 1.0f;
        ambiguousDown = false;
        pendingOrigin = false;
        pendingTap = false;
        rawMode = RAW_IDLE;
    }

    void onPendingSwipeOrigin(float x, float y) {
        pendingOrigin = true;
        pendingX = x;
        pendingY = y;
    }

    void clearPendingSwipeOrigin() {
        pendingOrigin = false;
        pendingTap = false;
    }

    void onPendingTapDown(long nanos, float x, float y) {
        onPendingSwipeOrigin(x, y);
        pendingTap = true;
        pendingTapDownNanos = nanos;
        pendingTapX = x;
        pendingTapY = y;
    }

    boolean isPendingTap() {
        return pendingTap;
    }

    void onPendingTapMove(float x, float y, float density) {
        if (!pendingTap) return;
        float slop = SINGLE_TAP_SLOP_DP * Math.max(1f, density);
        float dx = x - pendingTapX;
        float dy = y - pendingTapY;
        if (dx * dx + dy * dy > slop * slop) {
            pendingTap = false;
        }
    }

    boolean consumePendingTapUp(long nanos, float x, float y, float density) {
        boolean wasPending = pendingTap;
        pendingOrigin = false;
        pendingTap = false;
        if (!wasPending || nanos < pendingTapDownNanos || nanos - pendingTapDownNanos > SINGLE_TAP_MAX_NS) {
            return false;
        }
        float slop = SINGLE_TAP_SLOP_DP * Math.max(1f, density);
        float dx = x - pendingTapX;
        float dy = y - pendingTapY;
        return dx * dx + dy * dy <= slop * slop;
    }

    void cancelActive(long nanos, Sink sink) {
        if (swipeBegan && sink != null) {
            sink.onScroll(nanos, PHASE_CANCELLED, 0f, 0f);
        }
        if (pinchBegan && sink != null) {
            sink.onPinch(nanos, PHASE_CANCELLED, 0f, pinchCumulativeScale);
        }
        reset();
    }

    void onAmbiguous(int action, float x, float y, long nanos, Sink sink) {
        if (action == ACTION_DOWN) {
            cancelActive(nanos, sink);
            ambiguousDown = true;
            ambiguousX = x;
            ambiguousY = y;
        } else if (action == ACTION_MOVE && ambiguousDown) {
            ambiguousX = x;
            ambiguousY = y;
        } else if (action == ACTION_UP || action == ACTION_CANCEL) {
            ambiguousDown = false;
            pendingOrigin = false;
            pendingTap = false;
        }
    }

    void onSwipeDown(long nanos, float x, float y, Sink sink) {
        if (pinchTracking) {
            if (pinchBegan && sink != null) sink.onPinch(nanos, PHASE_CANCELLED, 0f, pinchCumulativeScale);
            pinchTracking = false;
            pinchBegan = false;
            pinchInitialSpan = 0f;
            pinchLastSpan = 0f;
            pinchCumulativeScale = 1.0f;
        }
        if (swipeBegan && sink != null) {
            sink.onScroll(nanos, PHASE_ENDED, 0f, 0f);
        }
        swipeTracking = true;
        swipeBegan = false;
        swipeLastX = x;
        swipeLastY = y;
        ambiguousDown = false;
        pendingOrigin = false;
        pendingTap = false;
    }

    void onSwipeMove(long nanos, float x, float y, float density, boolean naturalScroll, Sink sink) {
        onSwipeMove(nanos, x, y, density, naturalScroll, false, sink);
    }

    void onSwipeMove(long nanos, float x, float y, float density, boolean naturalScroll, boolean mac, Sink sink) {
        if (pinchTracking) {
            if (pinchBegan && sink != null) sink.onPinch(nanos, PHASE_CANCELLED, 0f, pinchCumulativeScale);
            pinchTracking = false;
            pinchBegan = false;
            pinchInitialSpan = 0f;
            pinchLastSpan = 0f;
            pinchCumulativeScale = 1.0f;
        }
        if (!swipeTracking) {
            swipeTracking = true;
            swipeBegan = false;
            if (ambiguousDown) {
                swipeLastX = ambiguousX;
                swipeLastY = ambiguousY;
            } else if (pendingOrigin) {
                swipeLastX = pendingX;
                swipeLastY = pendingY;
            } else {
                swipeLastX = x;
                swipeLastY = y;
            }
            ambiguousDown = false;
            pendingOrigin = false;
            pendingTap = false;
        }
        float sdx = x - swipeLastX;
        float sdy = y - swipeLastY;
        swipeLastX = x;
        swipeLastY = y;
        if (sdx == 0f && sdy == 0f) return;
        float step = Math.max(1f, density) * (mac ? MAC_SCROLL_DP_PER_UNIT : SCROLL_DP_PER_UNIT);
        float sign = naturalScroll ? 1f : -1f;
        float dy = (sdy / step) * sign;
        float dx = (sdx / step) * sign;
        int phase = swipeBegan ? PHASE_CHANGED : PHASE_BEGAN;
        swipeBegan = true;
        if (sink != null) sink.onScroll(nanos, phase, dy, dx);
    }

    void onSwipeEnd(long nanos, boolean canceled, Sink sink) {
        if (swipeBegan && sink != null) {
            sink.onScroll(nanos, canceled ? PHASE_CANCELLED : PHASE_ENDED, 0f, 0f);
        }
        swipeTracking = false;
        swipeBegan = false;
        ambiguousDown = false;
        pendingOrigin = false;
        pendingTap = false;
    }

    void onPinchDown(long nanos, Sink sink) {
        if (swipeTracking) {
            if (swipeBegan && sink != null) sink.onScroll(nanos, PHASE_CANCELLED, 0f, 0f);
            swipeTracking = false;
            swipeBegan = false;
        }
        if (pinchBegan && sink != null) {
            sink.onPinch(nanos, PHASE_ENDED, 0f, pinchCumulativeScale);
        }
        pinchTracking = true;
        pinchBegan = false;
        pinchInitialSpan = 0f;
        pinchLastSpan = 0f;
        pinchCumulativeScale = 1.0f;
        ambiguousDown = false;
        pendingOrigin = false;
        pendingTap = false;
    }

    void onPinchPointerDown(long nanos, float x0, float y0, float x1, float y1, Sink sink) {
        if (swipeTracking) {
            if (swipeBegan && sink != null) sink.onScroll(nanos, PHASE_CANCELLED, 0f, 0f);
            swipeTracking = false;
            swipeBegan = false;
        }
        pinchTracking = true;
        ambiguousDown = false;
        pendingOrigin = false;
        pendingTap = false;
        float span = (float) Math.hypot(x1 - x0, y1 - y0);
        if (span <= MIN_PINCH_SPAN_PX) return;
        pinchInitialSpan = span;
        pinchLastSpan = span;
        pinchCumulativeScale = 1.0f;
    }

    void onPinchMove(long nanos, float x0, float y0, float x1, float y1, Sink sink) {
        pinchTracking = true;
        ambiguousDown = false;
        pendingOrigin = false;
        pendingTap = false;
        float span = (float) Math.hypot(x1 - x0, y1 - y0);
        if (span <= MIN_PINCH_SPAN_PX) return;
        if (pinchInitialSpan <= MIN_PINCH_SPAN_PX) {
            pinchInitialSpan = span;
            pinchLastSpan = span;
            pinchCumulativeScale = 1.0f;
            return;
        }
        if (!pinchBegan) {
            if (Math.abs(span - pinchInitialSpan) < MIN_PINCH_START_MOVE_PX) return;
            float cumulative = clamp(span / pinchInitialSpan, MIN_CUMULATIVE_SCALE, MAX_CUMULATIVE_SCALE);
            float delta = clamp((span - pinchInitialSpan) / pinchInitialSpan, MIN_SCALE_DELTA, MAX_SCALE_DELTA);
            pinchBegan = true;
            pinchLastSpan = span;
            pinchCumulativeScale = cumulative;
            if (sink != null) {
                sink.onPinch(nanos, PHASE_BEGAN, 0f, cumulative);
                sink.onPinch(nanos + 4_000_000L, PHASE_CHANGED, delta, cumulative);
            }
            return;
        }
        if (pinchLastSpan <= MIN_PINCH_SPAN_PX) {
            pinchLastSpan = span;
            return;
        }
        float delta = (span - pinchLastSpan) / pinchLastSpan;
        pinchLastSpan = span;
        if (Float.isNaN(delta) || Float.isInfinite(delta) || delta == 0f) return;
        delta = clamp(delta, MIN_SCALE_DELTA, MAX_SCALE_DELTA);
        pinchCumulativeScale = clamp(span / pinchInitialSpan, MIN_CUMULATIVE_SCALE, MAX_CUMULATIVE_SCALE);
        if (sink != null) sink.onPinch(nanos, PHASE_CHANGED, delta, pinchCumulativeScale);
    }

    void onPinchPointerUp(long nanos, Sink sink) {
        if (pinchBegan && sink != null) {
            sink.onPinch(nanos, PHASE_ENDED, 0f, pinchCumulativeScale);
        }
        pinchBegan = false;
        pinchInitialSpan = 0f;
        pinchLastSpan = 0f;
        pinchCumulativeScale = 1.0f;
    }

    void onPinchEnd(long nanos, boolean canceled, Sink sink) {
        if (pinchBegan && sink != null) {
            sink.onPinch(nanos, canceled ? PHASE_CANCELLED : PHASE_ENDED, 0f, pinchCumulativeScale);
        }
        pinchTracking = false;
        pinchBegan = false;
        pinchInitialSpan = 0f;
        pinchLastSpan = 0f;
        pinchCumulativeScale = 1.0f;
        ambiguousDown = false;
        pendingOrigin = false;
        pendingTap = false;
    }

    /**
     * Fallback for OEM external touchpads (e.g. ColorOS / OnePlus keyboard covers) that deliver
     * 2-finger streams with CLASSIFICATION_NONE or CLASSIFICATION_AMBIGUOUS_GESTURE instead of
     * Android's TWO_FINGER_SWIPE / PINCH classifications.
     */
    void onRawTwoFingerDown(long nanos, float x0, float y0, float x1, float y1, Sink sink) {
        if (rawMode == RAW_SCROLL) {
            onSwipeEnd(nanos, true, sink);
        } else if (rawMode == RAW_PINCH) {
            onPinchEnd(nanos, true, sink);
        }
        rawMode = RAW_PENDING;
        rawDownNanos = nanos;
        rawInitX0 = x0;
        rawInitY0 = y0;
        rawInitX1 = x1;
        rawInitY1 = y1;
        rawInitCx = 0.5f * (x0 + x1);
        rawInitCy = 0.5f * (y0 + y1);
        rawInitSpan = (float) Math.hypot(x1 - x0, y1 - y0);
        ambiguousDown = false;
        pendingOrigin = false;
        pendingTap = false;
    }

    void onRawTwoFingerMove(long nanos, float x0, float y0, float x1, float y1,
                            float density, boolean naturalScroll, Sink sink) {
        onRawTwoFingerMove(nanos, x0, y0, x1, y1, density, naturalScroll, false, sink);
    }

    void onRawTwoFingerMove(long nanos, float x0, float y0, float x1, float y1,
                            float density, boolean naturalScroll, boolean mac, Sink sink) {
        if (rawMode == RAW_IDLE) {
            onRawTwoFingerDown(nanos, x0, y0, x1, y1, sink);
            return;
        }
        float cx = 0.5f * (x0 + x1);
        float cy = 0.5f * (y0 + y1);
        if (rawMode == RAW_PENDING) {
            float span = (float) Math.hypot(x1 - x0, y1 - y0);
            float moveDist = (float) Math.hypot(cx - rawInitCx, cy - rawInitCy);
            float spanDelta = Math.abs(span - rawInitSpan);
            float slop = Math.max(4f, Math.max(1f, density) * 4f);
            if (spanDelta >= slop && spanDelta > moveDist * 1.15f && rawInitSpan > MIN_PINCH_SPAN_PX) {
                rawMode = RAW_PINCH;
                onPinchDown(nanos, sink);
                onPinchPointerDown(nanos, rawInitX0, rawInitY0, rawInitX1, rawInitY1, sink);
                onPinchMove(nanos, x0, y0, x1, y1, sink);
            } else if (moveDist >= slop) {
                rawMode = RAW_SCROLL;
                onSwipeDown(nanos, rawInitCx, rawInitCy, sink);
                onSwipeMove(nanos, cx, cy, density, naturalScroll, mac, sink);
            }
            return;
        }
        if (rawMode == RAW_SCROLL) {
            onSwipeMove(nanos, cx, cy, density, naturalScroll, mac, sink);
        } else if (rawMode == RAW_PINCH) {
            onPinchMove(nanos, x0, y0, x1, y1, sink);
        }
    }

    void onRawTwoFingerEnd(long nanos, boolean canceled, Sink sink) {
        int mode = rawMode;
        rawMode = RAW_IDLE;
        if (mode == RAW_SCROLL) {
            onSwipeEnd(nanos, canceled, sink);
        } else if (mode == RAW_PINCH) {
            onPinchEnd(nanos, canceled, sink);
        } else if (mode == RAW_PENDING && !canceled && sink != null
                && (nanos - rawDownNanos) <= RAW_TAP_MAX_NS) {
            sink.onSecondaryTap(nanos);
        }
    }
}
