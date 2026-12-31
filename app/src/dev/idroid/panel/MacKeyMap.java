// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.BitSet;
import java.util.HashMap;
import java.util.Map;

/**
 * Pure USB HID Keyboard/Keypad (0x07), Consumer (0x0C), and Apple Vendor Fn (0xFF) mapping
 * for Android KeyCodes, Linux evdev scan codes and typed characters, kept free of Android
 * framework imports so host-side unit tests run directly.
 */
final class MacKeyMap {
    static final int PAGE_KEYBOARD = 0x07;
    static final int PAGE_CONSUMER = 0x0C;
    static final int PAGE_APPLE_VENDOR = 0xFF;
    private static final int KBD = PAGE_KEYBOARD << 16;
    private static final int CONS = PAGE_CONSUMER << 16;
    static final int HID_APPLE_FN = (PAGE_APPLE_VENDOR << 16) | 0x0003;
    static final int HID_CONSUMER_NEXT_LAYOUT = CONS | 0x029D;
    static final int HID_CONSUMER_SEARCH = CONS | 0x0221;
    static final int HID_CONSUMER_VOICE = CONS | 0x01CB;

    static final int HID_5 = 0x22;
    static final int HID_RETURN = 0x28;
    static final int HID_ESCAPE = 0x29;
    static final int HID_BACKSPACE = 0x2A;
    static final int HID_TAB = 0x2B;
    static final int HID_SPACE = 0x2C;
    static final int HID_CAPS_LOCK = 0x39;
    static final int HID_SYSRQ = 0x46;
    static final int HID_SCROLL_LOCK = 0x47;
    static final int HID_PAUSE = 0x48;
    static final int HID_INSERT = 0x49;
    static final int HID_HOME = 0x4A;
    static final int HID_PGUP = 0x4B;
    static final int HID_DELETE = 0x4C;
    static final int HID_END = 0x4D;
    static final int HID_PGDN = 0x4E;
    static final int HID_RIGHT = 0x4F;
    static final int HID_LEFT = 0x50;
    static final int HID_DOWN = 0x51;
    static final int HID_UP = 0x52;
    static final int HID_NUM_LOCK = 0x53;
    static final int HID_KP_DIVIDE = 0x54;
    static final int HID_KP_MULTIPLY = 0x55;
    static final int HID_KP_SUBTRACT = 0x56;
    static final int HID_KP_ADD = 0x57;
    static final int HID_KP_1 = 0x59;
    static final int HID_KP_0 = 0x62;
    static final int HID_KP_DOT = 0x63;
    static final int HID_NON_US_BACKSLASH = 0x64;
    static final int HID_MENU = 0x65;
    static final int HID_KP_EQUALS = 0x67;
    static final int HID_F13 = 0x68;
    static final int HID_KP_COMMA = 0x85;
    static final int HID_JIS_RO = 0x87;
    static final int HID_JIS_KANA_HIRAGANA = 0x88;
    static final int HID_JIS_YEN = 0x89;
    static final int HID_JIS_HENKAN = 0x8A;
    static final int HID_JIS_MUHENKAN = 0x8B;
    static final int HID_LANG1_KANA = 0x90;
    static final int HID_LANG2_EISU = 0x91;
    static final int HID_LCTRL = 0xE0;
    static final int HID_LSHIFT = 0xE1;
    static final int HID_LALT = 0xE2;
    static final int HID_LGUI = 0xE3;
    static final int HID_RCTRL = 0xE4;
    static final int HID_RSHIFT = 0xE5;
    static final int HID_RALT = 0xE6;
    static final int HID_RGUI = 0xE7;

    static final int CMD_MAP_STANDARD = 0;
    static final int CMD_MAP_LEFT_ALT = 1;
    static final int CMD_MAP_SWAP_ALT_CMD = 2;
    static final int CMD_MAP_CAPS_LOCK = 3;
    static final int CMD_MAP_SWAP_CTRL_CMD = 4;

    private MacKeyMap() { }

    static boolean isModifier(int usage) {
        return usage >= HID_LCTRL && usage <= HID_RGUI;
    }

    static boolean isMacScreenshotShortcutKey(int keyCode, int scanCode) {
        return keyCode == 120 || scanCode == 99;  // KEYCODE_SYSRQ / Linux KEY_SYSRQ
    }

    /**
     * True for Linux KEY_ESC (1) or Consumer AC Back / KEY_BACK (158) emitted by tablet keyboards
     * (e.g. OnePlus Pad 3 Keyboard Consumer Control sending HID 0x0C:0x0224 for its Esc key).
     */
    static boolean isMacBackEscapeScanCode(int scanCode) {
        return scanCode == 1 || scanCode == 158;
    }

    // The guest sees one keyboard, even when two Android devices hold the same usage.
    static final class HeldKeys {
        private final Map<Integer, BitSet> devices = new HashMap<>();

        boolean get(int usage) {
            for (BitSet keys : devices.values()) if (keys.get(usage)) return true;
            return false;
        }

        boolean isEmpty() {
            return devices.isEmpty();
        }

        boolean hasModifier() {
            for (BitSet keys : devices.values()) if (keys.nextSetBit(HID_LCTRL) >= 0) return true;
            return false;
        }

        boolean pressedBy(int device, int usage) {
            BitSet keys = devices.get(device);
            return keys != null && keys.get(usage);
        }

        boolean pressOrRepeat(int device, int usage) {
            // A held Caps Lock is one toggle, not a new toggle on each Android repeat.
            if (pressedBy(device, usage)) return !isModifier(usage) && usage != HID_CAPS_LOCK;
            return press(device, usage);
        }

        boolean press(int device, int usage) {
            boolean first = !get(usage);
            devices.computeIfAbsent(device, ignored -> new BitSet()).set(usage);
            return first;
        }

        boolean release(int device, int usage) {
            BitSet keys = devices.get(device);
            if (keys == null || !keys.get(usage)) return false;
            keys.clear(usage);
            if (keys.isEmpty()) devices.remove(device);
            return !get(usage);
        }

        BitSet removeDevice(int device) {
            BitSet released = devices.remove(device);
            if (released == null) return new BitSet();
            for (BitSet remaining : devices.values()) released.andNot(remaining);
            return released;
        }

        // Only the final release of a non-modifier uses a one-shot shortcut.
        static boolean consumesLatch(BitSet released) {
            for (int key = released.nextSetBit(0); key >= 0; key = released.nextSetBit(key + 1))
                if (!isModifier(key)) return true;
            return false;
        }

        void clear(int usage) {
            devices.values().removeIf(keys -> {
                keys.clear(usage);
                return keys.isEmpty();
            });
        }

        /** Moves here all that `from` has of each keyboard that holds either key there. */
        void takeKeyboardsHolding(HeldKeys from, int key, int orKey) {
            from.devices.entrySet().removeIf(held -> {
                BitSet keys = held.getValue();
                if (!keys.get(key) && !keys.get(orKey)) return false;
                keys.stream().forEach(usage -> press(held.getKey(), usage));
                return true;
            });
        }

        /** Forgets every hold, telling each with its keyboard. */
        void drain(java.util.function.BiConsumer<Integer, Integer> each) {
            Map<Integer, BitSet> held = new HashMap<>(devices);
            devices.clear();
            held.forEach((device, keys) -> keys.stream().forEach(key -> each.accept(device, key)));
        }

        BitSet clear() {
            BitSet released = new BitSet();
            for (BitSet keys : devices.values()) released.or(keys);
            devices.clear();
            return released;
        }
    }

    // Terminal can consume the UTF-16 halves of a supplementary character
    // separately and silently drop them. Validate the entire commit first.
    private static boolean canType(int c) {
        return c == '\r' || c == '\n' || c == '\t' ||
                (Character.isBmpCodePoint(c) && !Character.isSurrogate((char) c) && !Character.isISOControl(c));
    }

    // Unicode Hex Input has US key positions. Layout-specific keys (e.g.
    // Cyrillic) and multi-character IME commits are never a single shortcut.
    static boolean canTypeShortcut(CharSequence text) {
        return text.length() == 1 && text.charAt(0) < 128 && charKey(text.charAt(0)) != 0;
    }

    // Direct key input needs a mapping for every character before sending the first one.
    // Check CR and LF separately here. The send loop folds CRLF into one Return.
    static boolean canTypeKeys(CharSequence text) {
        for (int i = 0; i < text.length(); i++)
            if (charKey(text.charAt(i)) == 0) return false;
        return true;
    }

    static boolean canTypeText(CharSequence text) {
        for (int i = 0; i < text.length(); i++)
            if (!canType(text.charAt(i))) return false;
        return true;
    }

    // Use the same path for all printable BMP characters to keep WebKit
    // selection changes ordered. Positive usages are presses, negative releases.
    static int[] textKeys(int c) {
        if (!canType(c)) return null;
        if (c == '\n' || c == '\r') return new int[]{HID_RETURN, -HID_RETURN};
        if (c == '\t') return new int[]{HID_TAB, -HID_TAB};
        int[] keys = new int[10];
        int i = 0;
        keys[i++] = HID_LALT;
        for (int shift = 12; shift >= 0; shift -= 4) {
            int usage = charKey(Character.forDigit((c >>> shift) & 15, 16));
            keys[i++] = usage;
            keys[i++] = -usage;
        }
        keys[i] = -HID_LALT;
        return keys;
    }

    static int swapAltCmdUsage(int usage) {
        switch (usage) {
            case HID_LALT: return HID_LGUI;
            case HID_LGUI: return HID_LALT;
            case HID_RALT: return HID_RGUI;
            case HID_RGUI: return HID_RALT;
            default: return usage;
        }
    }

    static int usagePage(int fullUsage) {
        return fullUsage >>> 16;
    }

    static int usageCode(int fullUsage) {
        return fullUsage & 0xFFFF;
    }

    static int swapAltCmdFullUsage(int fullUsage) {
        if (usagePage(fullUsage) != PAGE_KEYBOARD) return fullUsage;
        return KBD | swapAltCmdUsage(usageCode(fullUsage));
    }

    static String cmdKeyMapKey(int mode) {
        switch (mode) {
            case CMD_MAP_STANDARD: return "standard";
            case CMD_MAP_SWAP_ALT_CMD: return "swap_alt";
            case CMD_MAP_CAPS_LOCK: return "caps_lock";
            case CMD_MAP_SWAP_CTRL_CMD: return "swap_ctrl";
            case CMD_MAP_LEFT_ALT:
            default: return "left_alt";
        }
    }

    static int parseCmdKeyMap(String key) {
        if (key == null) return CMD_MAP_LEFT_ALT;
        switch (key) {
            case "standard": return CMD_MAP_STANDARD;
            case "swap_alt": return CMD_MAP_SWAP_ALT_CMD;
            case "caps_lock": return CMD_MAP_CAPS_LOCK;
            case "swap_ctrl": return CMD_MAP_SWAP_CTRL_CMD;
            case "left_alt":
            default: return CMD_MAP_LEFT_ALT;
        }
    }

    /** Remaps a packed (page << 16) | usage code according to the configured macOS Command key mode. */
    static int applyCmdKeyMapping(int fullUsage, int mode) {
        if (usagePage(fullUsage) != PAGE_KEYBOARD || mode == CMD_MAP_STANDARD) return fullUsage;
        int code = usageCode(fullUsage);
        switch (mode) {
            case CMD_MAP_LEFT_ALT:
                if (code == HID_LALT) return KBD | HID_LGUI;
                return fullUsage;
            case CMD_MAP_SWAP_ALT_CMD:
                return KBD | swapAltCmdUsage(code);
            case CMD_MAP_CAPS_LOCK:
                if (code == HID_CAPS_LOCK) return KBD | HID_LGUI;
                return fullUsage;
            case CMD_MAP_SWAP_CTRL_CMD:
                if (code == HID_LCTRL) return KBD | HID_LGUI;
                if (code == HID_LGUI) return KBD | HID_LCTRL;
                if (code == HID_RCTRL) return KBD | HID_RGUI;
                if (code == HID_RGUI) return KBD | HID_RCTRL;
                return fullUsage;
            default:
                return fullUsage;
        }
    }

    // Linux evdev scan codes -> full (page << 16) | usage table, matching Keyboard.java so
    // macOS receives physical key positions without Android double-applying a layout.
    private static final int[] SCANS = new int[0x266];
    private static final int[] FULL_KEYCODES = new int[338]; // through KEYCODE_F24 (337)

    private static void mapScanAndCode(int scan, int code, int fullUsage) {
        if (scan >= 0 && scan < SCANS.length) SCANS[scan] = fullUsage;
        if (code >= 0 && code < FULL_KEYCODES.length) FULL_KEYCODES[code] = fullUsage;
    }

    private static void mapRow(int scan, String letters) {
        for (int i = 0; i < letters.length(); ++i) {
            int letter = letters.charAt(i) - 'a';
            mapScanAndCode(scan + i, 29 + letter, KBD | (0x04 + letter));
        }
    }

    static {
        mapScanAndCode(1, 111, KBD | HID_ESCAPE);
        for (int i = 0; i < 9; ++i) mapScanAndCode(2 + i, 8 + i, KBD | (0x1E + i));
        mapScanAndCode(11, 7, KBD | 0x27);
        mapScanAndCode(12, 69, KBD | 0x2D);
        mapScanAndCode(13, 70, KBD | 0x2E);
        mapScanAndCode(14, 67, KBD | HID_BACKSPACE);
        mapScanAndCode(15, 61, KBD | HID_TAB);
        mapRow(16, "qwertyuiop");
        mapScanAndCode(26, 71, KBD | 0x2F);
        mapScanAndCode(27, 72, KBD | 0x30);
        mapScanAndCode(28, 66, KBD | HID_RETURN);
        mapScanAndCode(29, 113, KBD | HID_LCTRL);
        mapRow(30, "asdfghjkl");
        mapScanAndCode(39, 74, KBD | 0x33);
        mapScanAndCode(40, 75, KBD | 0x34);
        mapScanAndCode(41, 68, KBD | 0x35);
        mapScanAndCode(42, 59, KBD | HID_LSHIFT);
        mapScanAndCode(43, 73, KBD | 0x31);
        mapRow(44, "zxcvbnm");
        mapScanAndCode(51, 55, KBD | 0x36);
        mapScanAndCode(52, 56, KBD | 0x37);
        mapScanAndCode(53, 76, KBD | 0x38);
        mapScanAndCode(54, 60, KBD | HID_RSHIFT);
        mapScanAndCode(55, 155, KBD | HID_KP_MULTIPLY);
        mapScanAndCode(56, 57, KBD | HID_LALT);
        mapScanAndCode(57, 62, KBD | HID_SPACE);
        mapScanAndCode(58, 115, KBD | HID_CAPS_LOCK);
        for (int i = 0; i < 10; ++i) mapScanAndCode(59 + i, 131 + i, KBD | (0x3A + i));
        mapScanAndCode(69, 143, KBD | HID_NUM_LOCK);
        mapScanAndCode(70, 116, KBD | HID_SCROLL_LOCK);
        for (int i = 0; i < 3; ++i) {
            mapScanAndCode(71 + i, 151 + i, KBD | (0x5F + i)); // KP 7..9
            mapScanAndCode(75 + i, 148 + i, KBD | (0x5C + i)); // KP 4..6
            mapScanAndCode(79 + i, 145 + i, KBD | (0x59 + i)); // KP 1..3
        }
        mapScanAndCode(74, 156, KBD | HID_KP_SUBTRACT);
        mapScanAndCode(78, 157, KBD | HID_KP_ADD);
        mapScanAndCode(82, 144, KBD | HID_KP_0);
        mapScanAndCode(83, 158, KBD | HID_KP_DOT);
        mapScanAndCode(85, 211, KBD | 0x94); // ZENKAKU_HANKAKU
        SCANS[86] = KBD | HID_NON_US_BACKSLASH;
        mapScanAndCode(87, 141, KBD | 0x44); // F11
        mapScanAndCode(88, 142, KBD | 0x45); // F12
        mapScanAndCode(89, 217, KBD | HID_JIS_RO);
        SCANS[90] = KBD | 0x92; // Katakana
        SCANS[91] = KBD | 0x93; // Hiragana
        mapScanAndCode(92, 214, KBD | HID_JIS_HENKAN);
        mapScanAndCode(93, 215, KBD | HID_JIS_KANA_HIRAGANA);
        mapScanAndCode(94, 213, KBD | HID_JIS_MUHENKAN);
        SCANS[95] = KBD | 0x8C; // JIS keypad comma
        mapScanAndCode(96, 160, KBD | 0x58); // KP Enter
        mapScanAndCode(97, 114, KBD | HID_RCTRL);
        mapScanAndCode(98, 154, KBD | HID_KP_DIVIDE);
        mapScanAndCode(99, 120, KBD | HID_SYSRQ);
        mapScanAndCode(100, 58, KBD | HID_RALT);
        mapScanAndCode(102, 122, KBD | HID_HOME);
        mapScanAndCode(103, 19, KBD | HID_UP);
        mapScanAndCode(104, 92, KBD | HID_PGUP);
        mapScanAndCode(105, 21, KBD | HID_LEFT);
        mapScanAndCode(106, 22, KBD | HID_RIGHT);
        mapScanAndCode(107, 123, KBD | HID_END);
        mapScanAndCode(108, 20, KBD | HID_DOWN);
        mapScanAndCode(109, 93, KBD | HID_PGDN);
        mapScanAndCode(110, 124, KBD | HID_INSERT);
        mapScanAndCode(111, 112, KBD | HID_DELETE);
        mapScanAndCode(113, 164, CONS | 0xE2); // VOLUME_MUTE
        mapScanAndCode(114, 25, CONS | 0xEA);  // VOLUME_DOWN
        mapScanAndCode(115, 24, CONS | 0xE9);  // VOLUME_UP
        mapScanAndCode(117, 161, KBD | HID_KP_EQUALS);
        SCANS[118] = KBD | 0xD7; // KP +/-
        mapScanAndCode(119, 121, KBD | HID_PAUSE);
        mapScanAndCode(121, 159, KBD | HID_KP_COMMA);
        mapScanAndCode(122, 218, KBD | HID_LANG1_KANA); // KANA / Hangeul
        mapScanAndCode(123, 212, KBD | HID_LANG2_EISU); // EISU / Hanja
        mapScanAndCode(124, 216, KBD | HID_JIS_YEN);
        mapScanAndCode(125, 117, KBD | HID_LGUI);
        mapScanAndCode(126, 118, KBD | HID_RGUI);
        mapScanAndCode(127, 82, KBD | HID_MENU);
        SCANS[128] = KBD | 0x78; // Stop
        SCANS[129] = KBD | 0x79; // Again
        SCANS[130] = CONS | 0x209;
        SCANS[131] = KBD | 0x7A; // Undo
        SCANS[132] = KBD | 0x77; // Front
        mapScanAndCode(133, 278, KBD | 0x7C); // COPY
        SCANS[134] = CONS | 0x202;
        mapScanAndCode(135, 279, KBD | 0x7D); // PASTE
        SCANS[136] = KBD | 0x7E; // Find
        mapScanAndCode(137, 277, KBD | 0x7B); // CUT
        mapScanAndCode(138, 259, KBD | 0x75); // HELP
        SCANS[139] = CONS | 0x40;
        mapScanAndCode(140, 210, CONS | 0x192); // CALCULATOR
        SCANS[144] = CONS | 0x194;
        mapScanAndCode(150, 64, CONS | 0x196); // EXPLORER
        mapScanAndCode(152, 276, CONS | 0x19E); // LOCK
        mapScanAndCode(155, 65, CONS | 0x18A); // ENVELOPE
        SCANS[156] = CONS | 0x22A;
        SCANS[158] = KBD | HID_ESCAPE; // KEY_BACK (tablet keyboard Esc key emitting 0x0C:0x0224)
        mapScanAndCode(159, 125, CONS | 0x225); // FORWARD
        mapScanAndCode(161, 129, CONS | 0xB8); // EJECT
        SCANS[162] = SCANS[161];
        mapScanAndCode(163, 87, CONS | 0xB5); // MEDIA_NEXT
        mapScanAndCode(164, 85, CONS | 0xCD); // MEDIA_PLAY_PAUSE
        mapScanAndCode(165, 88, CONS | 0xB6); // MEDIA_PREVIOUS
        mapScanAndCode(166, 86, CONS | 0xB7); // MEDIA_STOP
        mapScanAndCode(167, 130, CONS | 0xB2); // MEDIA_RECORD
        mapScanAndCode(168, 89, CONS | 0xB4); // MEDIA_REWIND
        SCANS[172] = CONS | 0x223;
        mapScanAndCode(173, 285, CONS | 0x227); // REFRESH
        SCANS[174] = CONS | 0x204;
        SCANS[176] = CONS | 0x23D;
        SCANS[177] = CONS | 0x233;
        SCANS[178] = CONS | 0x234;
        mapScanAndCode(179, 162, KBD | 0xB6); // NUMPAD_LEFT_PAREN
        mapScanAndCode(180, 163, KBD | 0xB7); // NUMPAD_RIGHT_PAREN
        SCANS[182] = CONS | 0x279;
        for (int i = 0; i < 12; ++i) mapScanAndCode(183 + i, 326 + i, KBD | (HID_F13 + i));
        mapScanAndCode(200, 126, CONS | 0xB0); // MEDIA_PLAY
        mapScanAndCode(201, 127, CONS | 0xB1); // MEDIA_PAUSE
        mapScanAndCode(204, 284, CONS | 0x2A2); // ALL_APPS
        SCANS[207] = SCANS[200];
        mapScanAndCode(208, 90, CONS | 0xB3); // MEDIA_FAST_FORWARD
        SCANS[209] = CONS | 0xE5;
        SCANS[215] = SCANS[155];
        mapScanAndCode(217, 84, HID_CONSUMER_SEARCH); // SEARCH
        SCANS[222] = KBD | 0x99;
        SCANS[223] = KBD | 0x9B;
        mapScanAndCode(224, 220, CONS | 0x70); // BRIGHTNESS_DOWN
        mapScanAndCode(225, 221, CONS | 0x6F); // BRIGHTNESS_UP
        SCANS[228] = CONS | 0x7C;
        SCANS[229] = CONS | 0x7A;
        SCANS[230] = CONS | 0x79;
        SCANS[231] = CONS | 0x28C;
        SCANS[232] = CONS | 0x289;
        SCANS[233] = CONS | 0x28B;
        SCANS[234] = CONS | 0x207;
        SCANS[235] = CONS | 0x1A7;
        SCANS[354] = CONS | 0x222;
        mapScanAndCode(368, 204, HID_CONSUMER_NEXT_LAYOUT); // LANGUAGE_SWITCH / Globe
        SCANS[370] = CONS | 0x61;
        SCANS[372] = CONS | 0x232;
        SCANS[374] = CONS | 0x1AE;
        mapScanAndCode(397, 208, CONS | 0x18E); // CALENDAR
        SCANS[410] = CONS | 0xB9;
        SCANS[418] = CONS | 0x22D;
        SCANS[419] = CONS | 0x22E;
        SCANS[420] = CONS | 0x22F;
        mapScanAndCode(429, 207, CONS | 0x18D); // CONTACTS
        SCANS[432] = CONS | 0x1AB;
        SCANS[438] = SCANS[127];
        SCANS[439] = CONS | 0xBC;
        mapScanAndCode(464, 119, HID_APPLE_FN); // FUNCTION
        mapScanAndCode(579, 176, CONS | 0x19F); // SETTINGS
        mapScanAndCode(580, 187, CONS | 0x1A2); // APP_SWITCH
        mapScanAndCode(582, 231, CONS | 0xCF);  // VOICE_ASSIST
        mapScanAndCode(583, 219, HID_CONSUMER_VOICE); // ASSIST
        SCANS[584] = HID_CONSUMER_NEXT_LAYOUT; // KEY_KBD_LAYOUT_NEXT (Globe)
        SCANS[585] = CONS | 0xD9;
        SCANS[586] = CONS | 0xD8;
        for (int i = 0; i < 6; ++i) SCANS[0x260 + i] = CONS | (0x2C7 + i);
    }

    /**
     * Resolves a physical keyboard event to a packed (page << 16) | usage code. Prefers the
     * Linux evdev scan code so Android's layout does not double-translate ahead of macOS.
     */
    static int hidUsage(int code, int scanCode) {
        if (scanCode >= 0 && scanCode < SCANS.length && SCANS[scanCode] != 0) {
            return SCANS[scanCode];
        }
        if (code >= 0 && code < FULL_KEYCODES.length && FULL_KEYCODES[code] != 0) {
            return FULL_KEYCODES[code];
        }
        int kbd = androidKeyCodeToHid(code);
        return kbd != 0 ? (KBD | kbd) : 0;
    }

    /** Maps an Android KeyEvent.KEYCODE_* integer to USB HID usage page 0x07, or 0 if unmapped. */
    static int androidKeyCodeToHid(int code) {
        // KEYCODE_A (29) .. KEYCODE_Z (54)
        if (code >= 29 && code <= 54) return 0x04 + (code - 29);
        // KEYCODE_1 (8) .. KEYCODE_9 (16)
        if (code >= 8 && code <= 16) return 0x1E + (code - 8);
        // KEYCODE_F1 (131) .. KEYCODE_F12 (142)
        if (code >= 131 && code <= 142) return 0x3A + (code - 131);
        // KEYCODE_F13 (326) .. KEYCODE_F24 (337)
        if (code >= 326 && code <= 337) return HID_F13 + (code - 326);
        // KEYCODE_NUMPAD_1 (145) .. KEYCODE_NUMPAD_9 (153)
        if (code >= 145 && code <= 153) return HID_KP_1 + (code - 145);

        switch (code) {
            case 7: return 0x27;                 // KEYCODE_0
            case 66:                             // KEYCODE_ENTER
            case 160: return HID_RETURN;         // KEYCODE_NUMPAD_ENTER
            case 111: return HID_ESCAPE;         // KEYCODE_ESCAPE
            case 67: return HID_BACKSPACE;       // KEYCODE_DEL
            case 112: return HID_DELETE;         // KEYCODE_FORWARD_DEL
            case 61: return HID_TAB;             // KEYCODE_TAB
            case 62: return HID_SPACE;           // KEYCODE_SPACE
            case 69: return 0x2D;                // KEYCODE_MINUS
            case 70: return 0x2E;                // KEYCODE_EQUALS
            case 71: return 0x2F;                // KEYCODE_LEFT_BRACKET
            case 72: return 0x30;                // KEYCODE_RIGHT_BRACKET
            case 73: return 0x31;                // KEYCODE_BACKSLASH
            case 74: return 0x33;                // KEYCODE_SEMICOLON
            case 75: return 0x34;                // KEYCODE_APOSTROPHE
            case 68: return 0x35;                // KEYCODE_GRAVE
            case 55: return 0x36;                // KEYCODE_COMMA
            case 56: return 0x37;                // KEYCODE_PERIOD
            case 76: return 0x38;                // KEYCODE_SLASH
            case 115: return HID_CAPS_LOCK;      // KEYCODE_CAPS_LOCK
            case 22: return HID_RIGHT;           // KEYCODE_DPAD_RIGHT
            case 21: return HID_LEFT;            // KEYCODE_DPAD_LEFT
            case 20: return HID_DOWN;            // KEYCODE_DPAD_DOWN
            case 19: return HID_UP;              // KEYCODE_DPAD_UP
            case 122: return HID_HOME;           // KEYCODE_MOVE_HOME
            case 92: return HID_PGUP;            // KEYCODE_PAGE_UP
            case 123: return HID_END;            // KEYCODE_MOVE_END
            case 93: return HID_PGDN;            // KEYCODE_PAGE_DOWN
            case 124: return HID_INSERT;         // KEYCODE_INSERT
            case 120: return HID_SYSRQ;          // KEYCODE_SYSRQ
            case 116: return HID_SCROLL_LOCK;    // KEYCODE_SCROLL_LOCK
            case 121: return HID_PAUSE;          // KEYCODE_BREAK
            case 82: return HID_MENU;            // KEYCODE_MENU
            case 143: return HID_NUM_LOCK;       // KEYCODE_NUM_LOCK
            case 144: return HID_KP_0;           // KEYCODE_NUMPAD_0
            case 154: return HID_KP_DIVIDE;      // KEYCODE_NUMPAD_DIVIDE
            case 155: return HID_KP_MULTIPLY;    // KEYCODE_NUMPAD_MULTIPLY
            case 156: return HID_KP_SUBTRACT;    // KEYCODE_NUMPAD_SUBTRACT
            case 157: return HID_KP_ADD;         // KEYCODE_NUMPAD_ADD
            case 158: return HID_KP_DOT;         // KEYCODE_NUMPAD_DOT
            case 159: return HID_KP_COMMA;       // KEYCODE_NUMPAD_COMMA
            case 161: return HID_KP_EQUALS;      // KEYCODE_NUMPAD_EQUALS
            case 113: return HID_LCTRL;          // KEYCODE_CTRL_LEFT
            case 59: return HID_LSHIFT;          // KEYCODE_SHIFT_LEFT
            case 57: return HID_LALT;            // KEYCODE_ALT_LEFT
            case 117: return HID_LGUI;           // KEYCODE_META_LEFT
            case 114: return HID_RCTRL;          // KEYCODE_CTRL_RIGHT
            case 60: return HID_RSHIFT;          // KEYCODE_SHIFT_RIGHT
            case 58: return HID_RALT;            // KEYCODE_ALT_RIGHT
            case 118: return HID_RGUI;           // KEYCODE_META_RIGHT
            case 217: return HID_JIS_RO;         // KEYCODE_RO
            case 215: return HID_JIS_KANA_HIRAGANA; // KEYCODE_KATAKANA_HIRAGANA
            case 216: return HID_JIS_YEN;        // KEYCODE_YEN
            case 214:
            case 218: return HID_LANG1_KANA;     // KEYCODE_HENKAN / KEYCODE_KANA
            case 213:
            case 212: return HID_LANG2_EISU;     // KEYCODE_MUHENKAN / KEYCODE_EISU
            case 211: return 0x35;               // KEYCODE_ZENKAKU_HANKAKU
            default: return 0;
        }
    }

    /** Fallback from Linux evdev scan code to USB HID usage page 0x07 for ISO/JIS/OEM keys. */
    static int scanCodeToHid(int scanCode) {
        if (scanCode >= 183 && scanCode <= 194) return HID_F13 + (scanCode - 183); // KEY_F13..KEY_F24
        switch (scanCode) {
            case 86: return HID_NON_US_BACKSLASH;    // KEY_102ND
            case 89: return HID_JIS_RO;              // KEY_RO
            case 92: return HID_JIS_HENKAN;          // KEY_HENKAN
            case 93: return HID_JIS_KANA_HIRAGANA;   // KEY_KATAKANAHIRAGANA
            case 94: return HID_JIS_MUHENKAN;        // KEY_MUHENKAN
            case 124: return HID_JIS_YEN;            // KEY_YEN
            case 122: return HID_LANG1_KANA;         // KEY_HANGEUL
            case 123: return HID_LANG2_EISU;         // KEY_HANJA
            case 127: return HID_MENU;               // KEY_COMPOSE
            case 99: return HID_SYSRQ;               // KEY_SYSRQ
            case 58: return HID_CAPS_LOCK;           // KEY_CAPSLOCK
            case 70: return HID_SCROLL_LOCK;         // KEY_SCROLLLOCK
            case 119: return HID_PAUSE;              // KEY_PAUSE
            case 110: return HID_INSERT;             // KEY_INSERT
            default: return 0;
        }
    }

    private static final int SHIFT = 1 << 16;

    // ЙЦУКЕН in alphabetical order, and the QWERTY key each of its letters sits on: the first
    // row on q w e r t y u i o p, the second on a s d f g h j k l ; ', and the third on
    // z x c v b n m , . with х on [ and ъ on ].
    private static final String CYRILLIC = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя";
    private static final int[] CYRILLIC_KEY = {
        0x09, 0x36, 0x07, 0x18, 0x0F, 0x17, 0x35, 0x33, 0x13, 0x05,
        0x14, 0x15, 0x0E, 0x19, 0x1C, 0x0D, 0x0A, 0x0B, 0x06, 0x11,
        0x08, 0x04, 0x2F, 0x1A, 0x1B, 0x0C, 0x12, 0x30, 0x16, 0x10,
        0x34, 0x37, 0x1D,
    };

    /** One text commit may use CRLF for a single line break. */
    static int charKey(CharSequence text, int index) {
        char c = text.charAt(index);
        if (c == '\n' && index > 0 && text.charAt(index - 1) == '\r') return 0;
        return charKey(c);
    }

    /** The usage of the key charKey answers with. */
    static int charUsage(int key) {
        return key & 0xFFFF;
    }

    /** Whether charKey's key is pressed with Shift held. */
    static boolean charShifted(int key) {
        return (key & SHIFT) != 0;
    }

    /**
     * The key a character is typed with over the panel link, or 0 for one that has no key.
     *
     * <p>Android's IME commits the characters of its own keyboard layout, while macOS reads the
     * usages of the keys under the input source it has selected. So a character is answered with
     * the key its own layout sits on: the Latin letters and digits with their own keys, and a
     * Cyrillic one with the key ЙЦУКЕН puts it on over QWERTY. Each side's layout then gives the
     * character it names, whichever of the two the guest happens to use.
     */
    static int charKey(char c) {
        if (c == '\n' || c == '\r') return HID_RETURN;
        if (c == '\t') return HID_TAB;
        if (c == ' ') return HID_SPACE;
        if (c >= 'a' && c <= 'z') return 0x04 + (c - 'a');
        if (c >= 'A' && c <= 'Z') return (0x04 + (c - 'A')) | SHIFT;
        if (c >= '1' && c <= '9') return 0x1E + (c - '1');
        if (c == '0') return 0x27;
        if (c == '№') return 0x20 | SHIFT;
        int i = CYRILLIC.indexOf(Character.toLowerCase(c));
        if (i >= 0) return CYRILLIC_KEY[i] | (Character.toUpperCase(c) == c ? SHIFT : 0);
        switch (c) {
            case '!': return 0x1E | SHIFT;
            case '@': return 0x1F | SHIFT;
            case '#': return 0x20 | SHIFT;
            case '$': return 0x21 | SHIFT;
            case '%': return 0x22 | SHIFT;
            case '^': return 0x23 | SHIFT;
            case '&': return 0x24 | SHIFT;
            case '*': return 0x25 | SHIFT;
            case '(': return 0x26 | SHIFT;
            case ')': return 0x27 | SHIFT;
            case '-': return 0x2D;
            case '_': return 0x2D | SHIFT;
            case '=': return 0x2E;
            case '+': return 0x2E | SHIFT;
            case '[': return 0x2F;
            case '{': return 0x2F | SHIFT;
            case ']': return 0x30;
            case '}': return 0x30 | SHIFT;
            case '\\': return 0x31;
            case '|': return 0x31 | SHIFT;
            case ';': return 0x33;
            case ':': return 0x33 | SHIFT;
            case '\'': return 0x34;
            case '"': return 0x34 | SHIFT;
            case '`': return 0x35;
            case '~': return 0x35 | SHIFT;
            case ',': return 0x36;
            case '<': return 0x36 | SHIFT;
            case '.': return 0x37;
            case '>': return 0x37 | SHIFT;
            case '/': return 0x38;
            case '?': return 0x38 | SHIFT;
            default: return 0;
        }
    }
}
