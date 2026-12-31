// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.ArrayList;
import java.util.List;

public final class TouchpadGesturesTest {
    private static final class Recorded {
        final boolean pinch;
        final long nanos;
        final int phase;
        final float a, b;

        Recorded(boolean pinch, long nanos, int phase, float a, float b) {
            this.pinch = pinch;
            this.nanos = nanos;
            this.phase = phase;
            this.a = a;
            this.b = b;
        }
    }

    private static final class RecordingSink implements TouchpadGestures.Sink {
        final List<Recorded> events = new ArrayList<>();

        @Override
        public void onScroll(long nanos, int phase, float dy, float dx) {
            events.add(new Recorded(false, nanos, phase, dy, dx));
        }

        @Override
        public void onPinch(long nanos, int phase, float scaleDelta, float cumulativeScale) {
            events.add(new Recorded(true, nanos, phase, scaleDelta, cumulativeScale));
        }
    }

    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static void checkNear(float actual, float expected, float eps, String msg) {
        if (Float.isNaN(actual) || Math.abs(actual - expected) > eps) {
            throw new AssertionError(msg + ": expected " + expected + " got " + actual);
        }
    }

    public static void main(String[] args) {
        // 1. Button synthesis guard: multi-finger classifications AND touchpad devices never synthesize clicks.
        check(TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_DOWN, TouchpadGestures.CLASSIFICATION_NONE, 1, 0, false),
                "single-pointer NONE synthesizes primary click for virtual mice");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_DOWN, TouchpadGestures.CLASSIFICATION_NONE, 1, 0, true),
                "external touchpad device never synthesizes primary button on unclassified ACTION_DOWN");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_MOVE, TouchpadGestures.CLASSIFICATION_NONE, 1, 0, true),
                "external touchpad device never synthesizes primary button on unclassified ACTION_MOVE");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_DOWN, TouchpadGestures.CLASSIFICATION_TWO_FINGER_SWIPE, 1, 0),
                "TWO_FINGER_SWIPE must not synthesize primary button");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_DOWN, TouchpadGestures.CLASSIFICATION_PINCH, 1, 0),
                "PINCH (5) must not synthesize primary button");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_DOWN, TouchpadGestures.CLASSIFICATION_MULTI_FINGER_SWIPE, 1, 0),
                "MULTI_FINGER_SWIPE (4) must not synthesize primary button");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_MOVE, TouchpadGestures.CLASSIFICATION_AMBIGUOUS_GESTURE, 1, 0),
                "AMBIGUOUS_GESTURE (1) must not synthesize primary button");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_MOVE, TouchpadGestures.CLASSIFICATION_NONE, 2, 0),
                "2+ pointers must not synthesize primary button");

        // 2. Continuous two-finger swipe trace + unclassified ACTION_DOWN(NONE) promoted to swipe.
        TouchpadGestures g = new TouchpadGestures();
        RecordingSink sink = new RecordingSink();
        final float density = 2.225f;
        final float step = density * 12f;

        // Stroke 1: standard TWO_FINGER_SWIPE DOWN -> MOVE -> MOVE -> UP.
        g.onSwipeDown(1_000_000L, 3158.4443f, 290.70898f, sink);
        check(g.isSwipeActive(), "swipe tracking active after DOWN");
        check(sink.events.isEmpty(), "PHASE_BEGAN deferred until first non-zero move");

        g.onSwipeMove(9_000_000L, 3170.4443f, 390.70898f, density, true, sink);
        check(sink.events.size() == 1, "first move emits PHASE_BEGAN");
        check(!sink.events.get(0).pinch && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN,
                "scroll PHASE_BEGAN");
        checkNear(sink.events.get(0).a, 100f / step, 1e-4f, "natural vertical scroll dy > 0");
        checkNear(sink.events.get(0).b, 12f / step, 1e-4f, "natural horizontal scroll dx > 0");

        g.onSwipeMove(17_000_000L, 3157.0498f, 555.75586f, density, true, sink);
        check(sink.events.size() == 2 && sink.events.get(1).phase == TouchpadGestures.PHASE_CHANGED,
                "second move emits PHASE_CHANGED");

        g.onSwipeEnd(25_000_000L, false, sink);
        check(!g.isSwipeActive(), "swipe inactive after UP");
        check(sink.events.size() == 3 && sink.events.get(2).phase == TouchpadGestures.PHASE_ENDED,
                "UP emits PHASE_ENDED");

        // Android 17 synthetic 0 ms post-fling marker: ACTION_DOWN + ACTION_CANCEL with no move.
        g.onSwipeDown(255_000_000L, 3158.4443f, 290.70898f, sink);
        g.onSwipeEnd(255_000_000L, true, sink);
        check(sink.events.size() == 3, "0 ms post-fling DOWN+CANCEL emits zero HID scroll events");

        // Stroke 2 (continuous scroll): 1-frame unclassified ACTION_DOWN(NONE) promoted directly to MOVE(SWIPE).
        g.onPendingSwipeOrigin(1800f, 1200f);
        g.onSwipeMove(270_000_000L, 1800f, 1280.1f, density, true, sink);
        check(sink.events.size() == 4 && sink.events.get(3).phase == TouchpadGestures.PHASE_BEGAN,
                "pending origin promoted to swipe emits PHASE_BEGAN on first move");
        checkNear(sink.events.get(3).a, 80.1f / step, 1e-4f, "initial delta from pending ACTION_DOWN preserved");
        g.onSwipeEnd(278_000_000L, false, sink);
        check(sink.events.size() == 5 && sink.events.get(4).phase == TouchpadGestures.PHASE_ENDED,
                "continuous stroke 2 ends cleanly");

        // Non-natural scrolling flips signs.
        sink.events.clear();
        g.onSwipeDown(300_000_000L, 100f, 100f, sink);
        g.onSwipeMove(308_000_000L, 124f, 148f, 2.0f, false, sink);
        checkNear(sink.events.get(0).a, -48f / 24f, 1e-5f, "non-natural dy flipped");
        checkNear(sink.events.get(0).b, -24f / 24f, 1e-5f, "non-natural dx flipped");
        g.onSwipeEnd(316_000_000L, true, sink);
        check(sink.events.get(1).phase == TouchpadGestures.PHASE_CANCELLED, "mid-swipe CANCEL emits PHASE_CANCELLED");

        // 3. Two-finger pinch trace from OnePlus Pad 3 pogo_touchpad (GoodNotes zoom).
        sink.events.clear();
        g.onPinchDown(500_000_000L, sink);
        check(g.isPinchActive() && sink.events.isEmpty(), "PINCH ACTION_DOWN consumed without events");

        // Fake-finger initial span = 400 px: PHASE_BEGAN deferred until first non-zero move so zoom
        // direction (zoom-in vs zoom-out) is known and 0-delta taps emit nothing.
        g.onPinchPointerDown(500_200_000L, 2129.8652f, 2078.5742f, 2129.8652f, 1678.5742f, sink);
        check(sink.events.isEmpty(), "PINCH ACTION_POINTER_DOWN defers PHASE_BEGAN until move");

        // Expand span 400 -> 500 (cumulative 1.25, delta +0.25) -> 754.4883 (cumulative 1.88622, delta +0.5089766).
        g.onPinchMove(508_000_000L, 2129.8652f, 2128.5742f, 2129.8652f, 1628.5742f, sink);
        check(sink.events.size() == 2, "first non-zero pinch move emits PHASE_BEGAN + PHASE_CHANGED");
        check(sink.events.get(0).pinch && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN,
                "first pinch event is PHASE_BEGAN");
        checkNear(sink.events.get(0).b, 1.25f, 1e-4f, "PHASE_BEGAN carries direction-revealing cumulativeScale");
        check(sink.events.get(1).phase == TouchpadGestures.PHASE_CHANGED, "second event is PHASE_CHANGED");
        check(sink.events.get(1).nanos > sink.events.get(0).nanos,
                "initial PHASE_CHANGED timestamp offset after PHASE_BEGAN");
        checkNear(sink.events.get(1).a, 0.25f, 1e-4f, "400 -> 500 incremental delta +0.25");
        checkNear(sink.events.get(1).b, 1.25f, 1e-4f, "400 -> 500 cumulative scale 1.25");

        g.onPinchMove(516_000_000L, 2129.8652f, 2255.8184f, 2129.8652f, 1501.3301f, sink);
        check(sink.events.size() == 3 && sink.events.get(2).phase == TouchpadGestures.PHASE_CHANGED,
                "second pinch move PHASE_CHANGED");
        checkNear(sink.events.get(2).a, (754.4883f - 500f) / 500f, 1e-4f, "500 -> 754.49 incremental delta");
        checkNear(sink.events.get(2).b, 754.4883f / 400f, 1e-4f, "400 -> 754.49 cumulative scale");

        g.onPinchPointerUp(524_000_000L, sink);
        check(sink.events.size() == 4 && sink.events.get(3).phase == TouchpadGestures.PHASE_ENDED,
                "ACTION_POINTER_UP emits PHASE_ENDED");
        check(g.isPinchActive(), "pinch stays active to swallow trailing single-pointer ACTION_UP");

        g.onPinchEnd(525_000_000L, false, sink);
        check(!g.isPinchActive(), "pinch inactive after trailing ACTION_UP");
        check(sink.events.size() == 4, "trailing ACTION_UP does not emit duplicate PHASE_ENDED");

        // 4. GoodNotes Stage Manager window geometry check: cursor at (0.7863, 0.6257) inside
        // window x=[0.15..0.83] keeps BOTH synthetic pinch fingers inside the GoodNotes window
        // and clear of the 2 mm bezel edge rim [0.025..0.975].
        float[] pair = new float[4];
        TouchpadGestures.computePinchFingerPair(0.7863f, 0.6257f, 3005f, 2253f, 1.0f, true, pair);
        check(pair[0] > 0.15f && pair[2] < 0.83f, "zoom-out initial fingers stay inside GoodNotes Stage Manager window");
        check(pair[0] >= 0.025f && pair[1] >= 0.025f && pair[2] <= 0.975f && pair[3] <= 0.975f,
                "synthetic pinch fingers stay clear of bezel edge-swipe rim");
        float span1 = (float) Math.hypot((pair[2] - pair[0]) * 1366f, (pair[3] - pair[1]) * 1024f);
        check(span1 >= 150f, "zoom-out initial separation large enough for UIPinchGestureRecognizer");
        TouchpadGestures.computePinchFingerPair(0.7863f, 0.6257f, 3005f, 2253f, 0.5f, true, pair);
        float spanHalf = (float) Math.hypot((pair[2] - pair[0]) * 1366f, (pair[3] - pair[1]) * 1024f);
        checkNear(spanHalf / span1, 0.5f, 1e-3f, "isotropic pt span scales 1:1 with cumulativeScale");

        // 5. Ambiguous gesture promoted to two-finger swipe preserves initial anchor.
        sink.events.clear();
        g.onAmbiguous(TouchpadGestures.ACTION_DOWN, 500f, 600f, 600_000_000L, sink);
        g.onSwipeMove(608_000_000L, 500f, 636f, 3.0f, true, sink);
        check(sink.events.size() == 1 && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN,
                "ambiguous -> swipe emits PHASE_BEGAN from anchor");
        checkNear(sink.events.get(0).a, 1.0f, 1e-5f, "36 px / (3.0 * 12) = 1.0 scroll unit");
        g.cancelActive(616_000_000L, sink);
        check(sink.events.size() == 2 && sink.events.get(1).phase == TouchpadGestures.PHASE_CANCELLED,
                "cancelActive closes open swipe with PHASE_CANCELLED");

        // 6. OEM raw 2-finger fallback (CLASSIFICATION_NONE): scroll, pinch, and 2-finger tap.
        final int[] secondaryTaps = {0};
        TouchpadGestures.Sink rawSink = new TouchpadGestures.Sink() {
            @Override
            public void onScroll(long nanos, int phase, float dy, float dx) {
                sink.onScroll(nanos, phase, dy, dx);
            }
            @Override
            public void onPinch(long nanos, int phase, float scaleDelta, float cumulativeScale) {
                sink.onPinch(nanos, phase, scaleDelta, cumulativeScale);
            }
            @Override
            public void onSecondaryTap(long nanos) {
                secondaryTaps[0]++;
            }
        };

        // 6a. Raw 2-finger parallel drag -> scroll.
        sink.events.clear();
        g.onRawTwoFingerDown(700_000_000L, 400f, 400f, 500f, 400f, rawSink);
        check(g.isRawTwoFingerActive() && sink.events.isEmpty(), "raw 2-finger down stays pending");
        g.onRawTwoFingerMove(708_000_000L, 400f, 460f, 500f, 460f, 2.0f, true, rawSink);
        check(sink.events.size() == 1 && !sink.events.get(0).pinch
                && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN,
                "raw 2-finger parallel drag switches to scroll PHASE_BEGAN");
        g.onRawTwoFingerEnd(716_000_000L, false, rawSink);
        check(!g.isRawTwoFingerActive() && sink.events.size() == 2
                && sink.events.get(1).phase == TouchpadGestures.PHASE_ENDED,
                "raw 2-finger scroll ends cleanly");
        check(secondaryTaps[0] == 0, "scroll must not trigger secondary tap");

        // 6b. Raw 2-finger spread -> pinch.
        sink.events.clear();
        g.onRawTwoFingerDown(800_000_000L, 400f, 400f, 600f, 400f, rawSink);
        g.onRawTwoFingerMove(808_000_000L, 350f, 400f, 650f, 400f, 2.0f, true, rawSink);
        check(sink.events.size() == 2 && sink.events.get(0).pinch
                && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN
                && sink.events.get(1).phase == TouchpadGestures.PHASE_CHANGED,
                "raw 2-finger spread switches to pinch");
        checkNear(sink.events.get(1).b, 1.5f, 1e-4f, "raw 2-finger pinch cumulative scale 300/200 = 1.5");
        g.onRawTwoFingerEnd(816_000_000L, false, rawSink);
        check(!g.isRawTwoFingerActive() && sink.events.size() == 3
                && sink.events.get(2).phase == TouchpadGestures.PHASE_ENDED,
                "raw 2-finger pinch ends cleanly");

        // 6c. Quick raw 2-finger tap -> secondary click.
        sink.events.clear();
        g.onRawTwoFingerDown(900_000_000L, 400f, 400f, 500f, 400f, rawSink);
        g.onRawTwoFingerEnd(980_000_000L, false, rawSink);
        check(secondaryTaps[0] == 1 && sink.events.isEmpty(), "quick raw 2-finger tap emits secondary click");

        // 7. Single-tap left click state machine on external touchpads.
        g.onPendingTapDown(1_000_000_000L, 500f, 500f);
        check(g.isPendingTap(), "pending tap active after DOWN");
        g.onPendingTapMove(510f, 508f, 2.0f);  // within 12dp * 2 = 24px slop
        check(g.isPendingTap(), "small jitter keeps pending tap");
        check(g.consumePendingTapUp(1_120_000_000L, 510f, 508f, 2.0f),
                "quick tap within slop triggers single click");
        check(!g.isPendingTap(), "pending tap cleared after consume");

        // Too slow (> 300 ms) cancels single tap.
        g.onPendingTapDown(2_000_000_000L, 500f, 500f);
        check(!g.consumePendingTapUp(2_350_000_000L, 500f, 500f, 2.0f),
                "long hold does not trigger single tap");

        // Exceeding slop cancels single tap.
        g.onPendingTapDown(3_000_000_000L, 500f, 500f);
        g.onPendingTapMove(540f, 500f, 2.0f);
        check(!g.isPendingTap(), "movement past slop cancels pending tap");
        check(!g.consumePendingTapUp(3_100_000_000L, 540f, 500f, 2.0f),
                "drag does not trigger single tap on UP");

        // Promoting to 2-finger swipe, pinch, ambiguous, or raw 2-finger clears pending tap.
        g.onPendingTapDown(4_000_000_000L, 500f, 500f);
        g.onSwipeDown(4_010_000_000L, 500f, 500f, sink);
        check(!g.isPendingTap() && !g.consumePendingTapUp(4_050_000_000L, 500f, 500f, 2.0f),
                "TWO_FINGER_SWIPE clears pending tap");

        g.onPendingTapDown(5_000_000_000L, 500f, 500f);
        g.onPinchDown(5_010_000_000L, sink);
        check(!g.isPendingTap(), "PINCH clears pending tap");

        g.onPendingTapDown(6_000_000_000L, 500f, 500f);
        g.onAmbiguous(TouchpadGestures.ACTION_CANCEL, 500f, 500f, 6_010_000_000L, sink);
        check(!g.isPendingTap(), "AMBIGUOUS cancel clears pending tap");

        g.onPendingTapDown(7_000_000_000L, 500f, 500f);
        g.onRawTwoFingerDown(7_010_000_000L, 480f, 500f, 520f, 500f, rawSink);
        check(!g.isPendingTap(), "raw 2-finger gesture clears pending tap");

        // 8. Button-held drags must never be hijacked by multi-finger gestures.
        check(TouchpadGestures.allowsMultiFingerGesture(0, 0), "no buttons held allows multi-finger gestures");
        check(!TouchpadGestures.allowsMultiFingerGesture(1, 0), "held primary button blocks multi-finger hijack");
        check(!TouchpadGestures.allowsMultiFingerGesture(0, 1), "event primary button blocks multi-finger hijack");
        check(!TouchpadGestures.allowsMultiFingerGesture(1, 1), "both held and event button block multi-finger hijack");

        // 9. macOS two-finger scroll uses 4x gentler scaling (MAC_SCROLL_DP_PER_UNIT = 48 dp).
        sink.events.clear();
        g.onSwipeDown(8_000_000_000L, 100f, 100f, sink);
        g.onSwipeMove(8_008_000_000L, 196f, 244f, 2.0f, true, true, sink);
        check(sink.events.size() == 1 && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN,
                "macOS swipe emits PHASE_BEGAN");
        checkNear(sink.events.get(0).a, 144f / (2.0f * TouchpadGestures.MAC_SCROLL_DP_PER_UNIT), 1e-5f,
                "macOS dy scaled by 48 dp per unit");
        checkNear(sink.events.get(0).b, 96f / (2.0f * TouchpadGestures.MAC_SCROLL_DP_PER_UNIT), 1e-5f,
                "macOS dx scaled by 48 dp per unit");
        g.onSwipeEnd(8_016_000_000L, false, sink);

        sink.events.clear();
        g.onRawTwoFingerDown(9_000_000_000L, 400f, 400f, 500f, 400f, rawSink);
        g.onRawTwoFingerMove(9_008_000_000L, 400f, 496f, 500f, 496f, 2.0f, true, true, rawSink);
        check(sink.events.size() == 1 && !sink.events.get(0).pinch
                && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN,
                "macOS raw 2-finger drag emits scroll PHASE_BEGAN");
        checkNear(sink.events.get(0).a, 96f / (2.0f * TouchpadGestures.MAC_SCROLL_DP_PER_UNIT), 1e-5f,
                "macOS raw 2-finger dy scaled by 48 dp per unit");
        g.onRawTwoFingerEnd(9_016_000_000L, false, rawSink);

        System.out.println("TouchpadGesturesTest: ok");
    }
}
