// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/**
 * What an Android stylus (an S Pen, a USI pen, any pen Android reports as TOOL_TYPE_STYLUS)
 * means to the system iDroid runs: the whole translation, in plain Java for the host's tests.
 * PanelView feeds it the pen's samples and carries out what it decides.
 *
 * <ul>
 * <li>{@link Target#PENCIL} (an iPad or iPhone Duo): the pen is an Apple Pencil. Its button is no barrel,
 *     as a Pencil 2 has none: a click of it is the Pencil's double-tap; held while writing it is
 *     nothing.
 * <li>{@link Target#MOUSE} (an iPhone or a Mac, which take no Pencil): the pen is a mouse.
 *     Hovering moves the pointer, the tip is a touch (the Mac's left button), and a click of
 *     the button, or a stroke begun with it held, is a right click.
 * <li>{@link Target#NONE}: the pen is whatever the system makes of a touch; its button nothing.
 * </ul>
 */
final class PenState {
    enum Target { PENCIL, MOUSE, NONE }

    /** A sample of a mouse's pen tip (tip): its own down, move, up or cancel, or another contact's. */
    enum Tip { DOWN, MOVE, UP, CANCEL, OTHER_DOWN, OTHER_UP }

    /** What a click of the pen's button does (click). */
    enum Click { PENCIL_TAP, RIGHT_CLICK, NOTHING }

    /** A press of the pen's button no longer than this, the tip not touching, is a click. */
    static final long CLICK_MS = 600;
    /** Minimum interval between emitted Apple Pencil double-taps across input paths. */
    static final long TAP_DEBOUNCE_MS = 150;
    /** A mouse's buttons, as PanelLink.pointer takes them. */
    static final int LEFT = 1, RIGHT = 2;

    final Target target;
    /** When the button went down (ms), or -1 while it is up; whether the tip touched since. */
    private long buttonDownAt = -1;
    private boolean buttonTouched;
    /** When the last Apple Pencil double-tap was emitted (ms), or -1 before any. */
    private long lastTapAt = -1;
    /** The pointer id of a right-click stroke (strokeBegins), or -1. */
    private int rightId = -1;
    /** External stylus attachment tracking for Apple Pencil connection reporting. */
    private boolean externalStylusSeen;
    private boolean fallbackStylusActive;
    private boolean stylusConnected;
    private int stylusBattery = -1;

    PenState(Target target) {
        this.target = target;
    }

    boolean pencil() {
        return target == Target.PENCIL;
    }

    boolean mouse() {
        return target == Target.MOUSE;
    }

    /**
     * A sample of the pen's button (`down`) at `timeMs`, the tip `touching` or not; true when it
     * completes a click: down and up within CLICK_MS, the tip not touching meanwhile.
     */
    boolean button(long timeMs, boolean down, boolean touching) {
        if (target == Target.NONE) return false;
        if (down && buttonDownAt < 0) {
            buttonDownAt = timeMs;
            buttonTouched = touching;
        } else if (down) {
            buttonTouched |= touching;
        } else if (buttonDownAt >= 0) {
            boolean click = !buttonTouched && !touching && timeMs - buttonDownAt <= CLICK_MS;
            buttonDownAt = -1;
            return click;
        }
        return false;
    }

    /** What a click of the button (button) does here. */
    Click click() {
        switch (target) {
            case PENCIL: return Click.PENCIL_TAP;
            case MOUSE: return Click.RIGHT_CLICK;
            default: return Click.NOTHING;
        }
    }

    /**
     * The tip of pointer `id` went down, the button held or not; true when the stroke is a
     * right click (a mouse's only, one at a time), held until strokeEnds.
     */
    boolean strokeBegins(int id, boolean buttonHeld) {
        if (target != Target.MOUSE || !buttonHeld || rightId >= 0) return false;
        rightId = id;
        return true;
    }

    /** Whether pointer `id`'s stroke is a right click. */
    boolean rightStroke(int id) {
        return rightId >= 0 && id == rightId;
    }

    /** The mouse buttons pointer `id`'s stroke holds while its tip is down. */
    int strokeButtons(int id) {
        return rightStroke(id) ? RIGHT : LEFT;
    }

    /** Pointer `id`'s tip lifted (or was cancelled); true when it ends a right click. */
    boolean strokeEnds(int id) {
        if (!rightStroke(id)) return false;
        rightId = -1;
        return true;
    }

    /**
     * The mouse buttons a pen holds after a sample of its tip, pointer `id`: a stroke's
     * (strokeButtons) from its DOWN to its UP or CANCEL, none after. Another contact going down
     * or up meanwhile (a finger, a palm) leaves the stroke pressed as it was.
     */
    int tip(Tip tip, int id, boolean buttonHeld) {
        switch (tip) {
            case DOWN:
                strokeBegins(id, buttonHeld);
                return strokeButtons(id);
            case MOVE:
            case OTHER_DOWN:
            case OTHER_UP:
                return strokeButtons(id);
            default:
                strokeEnds(id);
                return 0;
        }
    }

    /**
     * Guards Apple Pencil double-tap emission against duplicate triggers across broadcast,
     * KeyEvent, and MotionEvent paths within TAP_DEBOUNCE_MS.
     */
    boolean allowTap(long timeMs) {
        if (target != Target.PENCIL) return false;
        if (lastTapAt >= 0 && timeMs >= lastTapAt && timeMs - lastTapAt < TAP_DEBOUNCE_MS) return false;
        lastTapAt = timeMs;
        return true;
    }

    /** Returns true when an OPLUS PENCIL_SINGLE_CLICK extra represents a completed click (no extra or "up"). */
    static boolean isOplusSingleClickTrigger(String actionExtra) {
        return actionExtra == null || "up".equalsIgnoreCase(actionExtra);
    }

    /**
     * Returns true for an external stylus accessory (such as a Bluetooth stylus advertising
     * external HID mouse/keyboard/stylus interfaces), excluding built-in digitizers and OEM
     * virtual input devices.
     */
    static boolean isExternalStylusDevice(boolean virtual, boolean enabled, boolean external,
            boolean stylusSource, String name) {
        if (virtual || !enabled || !external) return false;
        if (MouseState.isVirtualInputDeviceName(name)) return false;
        return stylusSource || MouseState.isStylusName(name);
    }

    /**
     * Updates external stylus attachment state and battery percentage (1..100, or -1 if unknown).
     * Once any external stylus is seen, connection state strictly tracks external attachment;
     * otherwise a prior stylus MotionEvent fallback keeps non-external USI/EMR pens connected.
     * Returns true when the reported connection state or battery changed.
     */
    synchronized boolean updateExternalStylus(boolean attached, int batteryPercent) {
        if (target != Target.PENCIL) return false;
        if (attached) externalStylusSeen = true;
        boolean nextConnected = attached || (!externalStylusSeen && fallbackStylusActive);
        int nextBattery = (nextConnected && batteryPercent >= 1 && batteryPercent <= 100) ? batteryPercent : -1;
        if (nextConnected == stylusConnected && nextBattery == stylusBattery) return false;
        stylusConnected = nextConnected;
        stylusBattery = nextBattery;
        return true;
    }

    /**
     * Records a stylus MotionEvent for non-external USI/EMR pens so they report as connected
     * when no external stylus HID device has been seen. Returns true when state transitioned.
     */
    synchronized boolean noteStylusEvent() {
        if (target != Target.PENCIL || externalStylusSeen || fallbackStylusActive) return false;
        fallbackStylusActive = true;
        stylusConnected = true;
        stylusBattery = -1;
        return true;
    }

    synchronized boolean isStylusConnected() {
        return stylusConnected;
    }

    synchronized int stylusBattery() {
        return stylusBattery;
    }

    /** Discards an in-progress button press without producing a click. */
    void cancelButton() {
        buttonDownAt = -1;
        buttonTouched = false;
    }

    /** Ends an orphaned right-click tip stroke without discarding an active button press. */
    boolean cancelStroke() {
        boolean held = rightId >= 0;
        rightId = -1;
        return held;
    }

    /** Everything let go (the touches cancelled); true when a right click was held. */
    boolean reset() {
        boolean held = cancelStroke();
        cancelButton();
        return held;
    }
}
