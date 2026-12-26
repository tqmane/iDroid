// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.accessibilityservice.AccessibilityService;
import android.content.ComponentName;
import android.content.Context;
import android.provider.Settings;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityEvent;

/**
 * Optional AccessibilityService (mirroring Termux-X11's "Intercept system shortcuts") that
 * captures OS-reserved hardware keyboard shortcuts (Meta/Cmd, Alt+Tab, Language Switch,
 * Zenkaku/Hankaku, Caps Lock, Ctrl+Space, Escape) ONLY while iDroid's panel window has focus.
 * Outside iDroid, {@link #onKeyEvent} immediately returns false so Android behaves normally.
 */
public final class KeyInterceptService extends AccessibilityService {
    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        // Key filtering only; no window content inspection.
    }

    @Override
    public void onInterrupt() {
    }

    @Override
    protected boolean onKeyEvent(KeyEvent event) {
        if (!MainActivity.isFocused()) return false;
        if (IosKeyboard.isMacScreenshotInterceptKey(event)
                || IosKeyboard.isMacBackEscapeInterceptKey(event)) {
            return MainActivity.isMacFocused() && MainActivity.deliverInterceptedKey(event);
        }
        if (!IosKeyboard.isSpecialInterceptKey(event)) return false;
        return MainActivity.deliverInterceptedKey(event);
    }

    static boolean isEnabled(Context c) {
        String enabled = Settings.Secure.getString(
                c.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        if (enabled == null || enabled.isEmpty()) return false;
        ComponentName me = new ComponentName(c, KeyInterceptService.class);
        String flat = me.flattenToString();
        String shortFlat = me.flattenToShortString();
        for (String entry : enabled.split(":")) {
            if (flat.equalsIgnoreCase(entry) || shortFlat.equalsIgnoreCase(entry)) return true;
        }
        return false;
    }
}
