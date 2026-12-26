// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.view.InputDevice;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;

import java.util.HashSet;
import java.util.Set;

/**
 * Translates Android hardware keyboard KeyEvents into USB HID Keyboard (page 0x07) events for
 * iOS / iPadOS. Maps Meta/Super/Search to iOS Command (LGUI/RGUI) and Language Switch /
 * Zenkaku-Hankaku to iOS's native Ctrl+Space input-source toggle while tracking pressed keys so
 * focus loss releases every held key cleanly.
 */
final class IosKeyboard {
    private static final int KEYCODE_LANGUAGE_SWITCH = 204;
    private static final int KEYCODE_ZENKAKU_HANKAKU = 211;

    private final Set<Integer> pressedUsages = new HashSet<>();
    private PanelLink link;

    void setLink(PanelLink link) {
        if (this.link != link) {
            releaseAll();
            this.link = link;
        }
    }

    /** True when the KeyEvent comes from a physical/external keyboard (not virtual volume/nav keys). */
    static boolean isHardwareKeyboardEvent(KeyEvent e) {
        if (e == null) return false;
        int src = e.getSource();
        if ((src & InputDevice.SOURCE_KEYBOARD) == 0) return false;
        int code = e.getKeyCode();
        switch (code) {
            case KeyEvent.KEYCODE_VOLUME_UP:
            case KeyEvent.KEYCODE_VOLUME_DOWN:
            case KeyEvent.KEYCODE_VOLUME_MUTE:
            case KeyEvent.KEYCODE_POWER:
            case KeyEvent.KEYCODE_HEADSETHOOK:
            case KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE:
            case KeyEvent.KEYCODE_MEDIA_PLAY:
            case KeyEvent.KEYCODE_MEDIA_PAUSE:
            case KeyEvent.KEYCODE_MEDIA_NEXT:
            case KeyEvent.KEYCODE_MEDIA_PREVIOUS:
            case KeyEvent.KEYCODE_HOME:
            case KeyEvent.KEYCODE_APP_SWITCH:
            case KeyEvent.KEYCODE_BACK:
                return false;
            default:
                return true;
        }
    }

    /** True for physical SysRq/PrintScreen (scanCode=99 / KEYCODE_SYSRQ=120), intercepted only in macOS mode. */
    static boolean isMacScreenshotInterceptKey(KeyEvent e) {
        if (!isHardwareKeyboardEvent(e)) return false;
        if ((e.getFlags() & KeyEvent.FLAG_SOFT_KEYBOARD) != 0
                || e.getDeviceId() == KeyCharacterMap.VIRTUAL_KEYBOARD) {
            return false;
        }
        return MacKeyMap.isMacScreenshotShortcutKey(e.getKeyCode(), e.getScanCode());
    }

    /**
     * True for physical keyboard Escape / AC Back (KEYCODE_BACK with scanCode 1 or 158),
     * intercepted only while macOS has focus so Android nav/gesture Back and mouse Back stay intact.
     */
    static boolean isMacBackEscapeInterceptKey(KeyEvent e) {
        if (e == null) return false;
        if ((e.getSource() & InputDevice.SOURCE_KEYBOARD) == 0) return false;
        if (e.isFromSource(InputDevice.SOURCE_MOUSE)
                || e.isFromSource(InputDevice.SOURCE_MOUSE_RELATIVE)
                || e.isFromSource(InputDevice.SOURCE_TOUCHPAD)) {
            return false;
        }
        if ((e.getFlags() & KeyEvent.FLAG_SOFT_KEYBOARD) != 0
                || e.getDeviceId() == KeyCharacterMap.VIRTUAL_KEYBOARD) {
            return false;
        }
        return e.getKeyCode() == KeyEvent.KEYCODE_BACK
                && MacKeyMap.isMacBackEscapeScanCode(e.getScanCode());
    }

    /** True for special keys / OS shortcuts that KeyInterceptService should capture while focused. */
    static boolean isSpecialInterceptKey(KeyEvent e) {
        if (!isHardwareKeyboardEvent(e)) return false;
        int code = e.getKeyCode();
        if (code == KeyEvent.KEYCODE_META_LEFT || code == KeyEvent.KEYCODE_META_RIGHT
                || code == KeyEvent.KEYCODE_SEARCH || code == KeyEvent.KEYCODE_ASSIST
                || code == KEYCODE_LANGUAGE_SWITCH || code == KEYCODE_ZENKAKU_HANKAKU
                || code == KeyEvent.KEYCODE_EISU || code == KeyEvent.KEYCODE_KANA
                || code == KeyEvent.KEYCODE_HENKAN || code == KeyEvent.KEYCODE_MUHENKAN
                || code == KeyEvent.KEYCODE_KATAKANA_HIRAGANA
                || code == KeyEvent.KEYCODE_CAPS_LOCK || code == KeyEvent.KEYCODE_ESCAPE) {
            return true;
        }
        int meta = e.getMetaState();
        if ((meta & KeyEvent.META_META_ON) != 0) return true;
        if ((meta & KeyEvent.META_ALT_ON) != 0 && code == KeyEvent.KEYCODE_TAB) return true;
        if ((meta & KeyEvent.META_ALT_ON) != 0 && code == KeyEvent.KEYCODE_SPACE) return true;
        if ((meta & KeyEvent.META_CTRL_ON) != 0 && code == KeyEvent.KEYCODE_SPACE) return true;
        return false;
    }

    boolean handleKeyEvent(KeyEvent e) {
        if (link == null || !isHardwareKeyboardEvent(e)) return false;
        int action = e.getAction();
        if (action != KeyEvent.ACTION_DOWN && action != KeyEvent.ACTION_UP) return false;
        boolean down = action == KeyEvent.ACTION_DOWN;
        int code = e.getKeyCode();

        // Language switch / Zenkaku-Hankaku: trigger iOS's native Ctrl+Space input-method switch.
        if (code == KEYCODE_LANGUAGE_SWITCH || code == KEYCODE_ZENKAKU_HANKAKU) {
            if (down && e.getRepeatCount() == 0) {
                boolean ctrlAlreadyHeld = pressedUsages.contains(MacKeyMap.HID_LCTRL)
                        || pressedUsages.contains(MacKeyMap.HID_RCTRL);
                if (!ctrlAlreadyHeld) link.hidKey(0x07, MacKeyMap.HID_LCTRL, true);
                link.hidKey(0x07, MacKeyMap.HID_SPACE, true);
                link.hidKey(0x07, MacKeyMap.HID_SPACE, false);
                if (!ctrlAlreadyHeld) link.hidKey(0x07, MacKeyMap.HID_LCTRL, false);
            }
            return true;
        }

        int usage = mapToHid(code, e.getScanCode());
        if (usage == 0) return false;

        if (down) {
            if (e.getRepeatCount() > 0 && MacKeyMap.isModifier(usage)) return true;
            if (e.getRepeatCount() == 0) {
                pressedUsages.add(usage);
                link.hidKey(0x07, usage, true);
            }
        } else {
            pressedUsages.remove(usage);
            link.hidKey(0x07, usage, false);
        }
        return true;
    }

    private static int mapToHid(int code, int scanCode) {
        if (code == KeyEvent.KEYCODE_SEARCH || code == KeyEvent.KEYCODE_ASSIST) {
            return MacKeyMap.HID_LGUI;
        }
        int u = MacKeyMap.androidKeyCodeToHid(code);
        if (u != 0) return u;
        return MacKeyMap.scanCodeToHid(scanCode);
    }

    void releaseAll() {
        if (link == null || pressedUsages.isEmpty()) {
            pressedUsages.clear();
            return;
        }
        for (int usage : pressedUsages) {
            link.hidKey(0x07, usage, false);
        }
        pressedUsages.clear();
    }
}
