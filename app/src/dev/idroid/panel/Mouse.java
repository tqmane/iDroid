// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.os.Build;
import android.view.InputDevice;
import android.view.MotionEvent;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Android input devices shared by boot and the running panel. */
final class Mouse {
    static List<MouseState.Device> devices() {
        int[] ids = InputDevice.getDeviceIds();
        Arrays.sort(ids);
        List<MouseState.Device> result = new ArrayList<>();
        for (int id : ids) {
            InputDevice d = InputDevice.getDevice(id);
            if (!isRegisteredMouse(d)) continue;
            int source = d.supportsSource(InputDevice.SOURCE_MOUSE_RELATIVE)
                    ? InputDevice.SOURCE_MOUSE_RELATIVE : InputDevice.SOURCE_MOUSE;
            result.add(new MouseState.Device(id, d.getVendorId(), d.getProductId(), d.getDescriptor(), d.getName(),
                    d.getKeyboardType(), d.getMotionRange(MotionEvent.AXIS_VSCROLL, source) != null,
                    d.getMotionRange(MotionEvent.AXIS_HSCROLL, source) != null));
        }
        return result;
    }

    private static boolean isRegisteredMouse(InputDevice d) {
        return d != null && !d.supportsSource(InputDevice.SOURCE_TOUCHPAD)
                && !MouseState.isStylusName(d.getName())
                && !MouseState.isVirtualInputDeviceName(d.getName())
                && MouseState.isMouseDevice(d.isVirtual(),
                        Build.VERSION.SDK_INT < 27 || d.isEnabled(),
                        Build.VERSION.SDK_INT < 29 || d.isExternal(),
                        d.getSources());
    }

    static boolean motion(MotionEvent e) {
        if (e.getDeviceId() < 0 || e.isFromSource(InputDevice.SOURCE_TOUCHPAD)) return false;
        if (Build.VERSION.SDK_INT >= 29 && e.getClassification() != 0) return false;
        InputDevice d = e.getDevice();
        if (d != null && !isRegisteredMouse(d)) return false;
        return MouseState.mouseEventSource(e.getSource())
                && (e.getPointerCount() <= 0 || MouseState.mouseTool(e.getToolType(0)));
    }

    /** Do not sum a batch. Each hardware sample has its own time and axes, including
     * relative axes that some hosts provide along with an absolute cursor position. */
    static void samples(MouseState state, int slot, MotionEvent e, boolean captured) {
        boolean relative = captured || e.isFromSource(InputDevice.SOURCE_MOUSE_RELATIVE);
        int action = e.getActionMasked(), button = e.getActionButton(), buttons = e.getButtonState();
        for (int h = 0; h < e.getHistorySize(); h++) {
            state.sample(PanelView.timeOf(e, h), slot, action, button, buttons, relative,
                    e.getHistoricalX(h), e.getHistoricalY(h), e.getHistoricalAxisValue(MotionEvent.AXIS_RELATIVE_X, h),
                    e.getHistoricalAxisValue(MotionEvent.AXIS_RELATIVE_Y, h),
                    e.getHistoricalAxisValue(MotionEvent.AXIS_HSCROLL, h), e.getHistoricalAxisValue(MotionEvent.AXIS_VSCROLL, h));
        }
        state.sample(PanelView.timeOf(e), slot, action, button, buttons, relative,
                e.getX(), e.getY(), e.getAxisValue(MotionEvent.AXIS_RELATIVE_X), e.getAxisValue(MotionEvent.AXIS_RELATIVE_Y),
                e.getAxisValue(MotionEvent.AXIS_HSCROLL), e.getAxisValue(MotionEvent.AXIS_VSCROLL));
    }
}
