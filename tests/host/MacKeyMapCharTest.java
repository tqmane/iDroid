// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** Tests for MacKeyMap.charKey: what key a committed character is typed with. */
public final class MacKeyMapCharTest {
    // ЙЦУКЕН in alphabetical order, and the QWERTY key each of its letters sits on.
    private static final String CYRILLIC = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя";
    private static final int[] USAGE = {
        0x09, 0x36, 0x07, 0x18, 0x0F, 0x17, 0x35, 0x33, 0x13, 0x05,   // а б в г д е ё ж з и
        0x14, 0x15, 0x0E, 0x19, 0x1C, 0x0D, 0x0A, 0x0B, 0x06, 0x11,   // й к л м н о п р с т
        0x08, 0x04, 0x2F, 0x1A, 0x1B, 0x0C, 0x12, 0x30, 0x16, 0x10,   // у ф х ц ч ш щ ъ ы ь
        0x34, 0x37, 0x1D,                                             // э ю я
    };

    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static void expect(char c, int usage, boolean shift) {
        int key = MacKeyMap.charKey(c);
        check(key != 0, "no key for '" + c + "'");
        check(MacKeyMap.charUsage(key) == usage,
                "usage of '" + c + "': expected 0x" + Integer.toHexString(usage)
                        + ", got 0x" + Integer.toHexString(MacKeyMap.charUsage(key)));
        check(MacKeyMap.charShifted(key) == shift,
                "shift of '" + c + "': expected " + shift + ", got " + MacKeyMap.charShifted(key));
    }

    private static void expectNone(char c) {
        check(MacKeyMap.charKey(c) == 0, "expected no key for '" + c + "'");
    }

    private static void hex(int scalar, String hex) {
        int[] keys = MacKeyMap.textKeys(scalar);
        check(keys.length == 2 + 2 * hex.length(), "one Option chord per Unicode scalar");
        check(keys[0] == MacKeyMap.HID_LALT && keys[keys.length - 1] == -MacKeyMap.HID_LALT,
                "both halves of a surrogate pair need the same Option press");
        for (int i = 0; i < hex.length(); i++) {
            int key = MacKeyMap.charKey(hex.charAt(i));
            check(keys[1 + i * 2] == key && keys[2 + i * 2] == -key, "wrong digit in " + hex);
        }
    }

    private static void expectKeys(CharSequence text, int... expected) {
        int next = 0;
        for (int i = 0; i < text.length(); i++) {
            int key = MacKeyMap.charKey(text, i);
            if (key == 0) continue;
            check(next < expected.length && key == expected[next], "unexpected key at index " + i);
            next++;
        }
        check(next == expected.length, "missing key at position " + next);
    }

    public static void main(String[] args) {
        // A CRLF within one IME commit is one Return. Preserve blank lines and separate commits.
        int enter = MacKeyMap.HID_RETURN;
        expectKeys(new StringBuilder("a\r\nb"), 0x04, enter, 0x05);
        expectKeys("\r\n\r\n", enter, enter);
        expectKeys("\r\r\n\n", enter, enter, enter);
        expectKeys("\r\r\n", enter, enter);
        expectKeys("\n\r", enter, enter);
        expectKeys("\r", enter);
        expectKeys("\n", enter);

        check(CYRILLIC.length() == USAGE.length, "the two tables must be the same length");

        // Every letter of the Russian layout, lower and upper case.
        for (int i = 0; i < CYRILLIC.length(); i++) {
            char lower = CYRILLIC.charAt(i);
            char upper = Character.toUpperCase(lower);
            expect(lower, USAGE[i], false);
            expect(upper, USAGE[i], true);
        }
        check(Character.toUpperCase('ё') == 'Ё', "Ё must be the upper case of ё");
        expect('№', 0x20, true);

        // The Latin letters and digits keep their own keys.
        for (char c = 'a'; c <= 'z'; c++) expect(c, 0x04 + (c - 'a'), false);
        for (char c = 'A'; c <= 'Z'; c++) expect(c, 0x04 + (c - 'A'), true);
        for (char c = '1'; c <= '9'; c++) expect(c, 0x1E + (c - '1'), false);
        expect('0', 0x27, false);

        // The punctuation, unchanged from before the Russian layout.
        expect('!', 0x1E, true);
        expect('@', 0x1F, true);
        expect('#', 0x20, true);
        expect('$', 0x21, true);
        expect('%', 0x22, true);
        expect('^', 0x23, true);
        expect('&', 0x24, true);
        expect('*', 0x25, true);
        expect('(', 0x26, true);
        expect(')', 0x27, true);
        expect('-', 0x2D, false);
        expect('_', 0x2D, true);
        expect('=', 0x2E, false);
        expect('+', 0x2E, true);
        expect('[', 0x2F, false);
        expect('{', 0x2F, true);
        expect(']', 0x30, false);
        expect('}', 0x30, true);
        expect('\\', 0x31, false);
        expect('|', 0x31, true);
        expect(';', 0x33, false);
        expect(':', 0x33, true);
        expect('\'', 0x34, false);
        expect('"', 0x34, true);
        expect('`', 0x35, false);
        expect('~', 0x35, true);
        expect(',', 0x36, false);
        expect('<', 0x36, true);
        expect('.', 0x37, false);
        expect('>', 0x37, true);
        expect('/', 0x38, false);
        expect('?', 0x38, true);
        expect('\n', MacKeyMap.HID_RETURN, false);
        expect('\r', MacKeyMap.HID_RETURN, false);
        expect('\t', MacKeyMap.HID_TAB, false);
        expect(' ', MacKeyMap.HID_SPACE, false);

        // What no layout has a key for is left alone, not typed as something else.
        expectNone('中');
        expectNone('\uD83D');
        expectNone('\uDE00');
        expectNone('\u0000');

        check(MacKeyMap.canTypeShortcut("a") && MacKeyMap.canTypeShortcut("\t"), "single key shortcut");
        for (String input : new String[]{"", "aя", "я", "中", "ab", new String(new char[257]).replace('\0', 'a')}) {
            check(!MacKeyMap.canTypeShortcut(input), "no layout conversion or unpaced modifier commits");
        }
        check(MacKeyMap.canTypeKeys("aЯ1!\t\r\nb"), "mapped keys including CRLF");
        for (String input : new String[]{"a中b", "ab😀", "ç", "x中\n", "a\u0000b"})
            check(!MacKeyMap.canTypeKeys(input), "reject the whole direct key commit");
        hex('中', "4e2d");
        hex('Я', "042f");
        check(MacKeyMap.canTypeText("中文 A\tB\r\n"), "accept ordinary mixed text");
        for (String input : new String[]{"A😃B", "前𠮷后", "abc𝄞", "\uD800", "a\uDC00", "x\u001by"}) {
            check(!MacKeyMap.canTypeText(input), "reject the entire unsupported commit");
        }
        check(MacKeyMap.textKeys(0x1f603) == null, "never type half a supplementary character");
        check(MacKeyMap.textKeys(0xd83d) == null && MacKeyMap.textKeys(0xde03) == null,
                "ignore broken surrogate pairs");
        hex('!', "0021");
        hex('A', "0041");
        for (char c : new char[]{'\n', '\r', '\t'}) {
            int key = c == '\t' ? MacKeyMap.HID_TAB : MacKeyMap.HID_RETURN;
            check(java.util.Arrays.equals(MacKeyMap.textKeys(c), new int[]{key, -key}),
                    "terminal control keys must not use Unicode Hex Input");
        }
        check(MacKeyMap.textKeys(0x1b) == null && MacKeyMap.textKeys(0x7f) == null,
                "an IME commit cannot inject Escape or Delete");

        // Physical scan-code priority and packed (page << 16) | usage mapping.
        check(MacKeyMap.hidUsage(29, 16) == ((MacKeyMap.PAGE_KEYBOARD << 16) | 0x14),
                "scan code 16 (Q position) takes priority over Android keyCode A");
        check(MacKeyMap.hidUsage(29, 0) == ((MacKeyMap.PAGE_KEYBOARD << 16) | 0x04),
                "falls back to Android keyCode A when scan code is 0");
        check(MacKeyMap.hidUsage(0, 86) == ((MacKeyMap.PAGE_KEYBOARD << 16) | MacKeyMap.HID_NON_US_BACKSLASH),
                "ISO 102nd scan code");
        check(MacKeyMap.hidUsage(4, 1) == ((MacKeyMap.PAGE_KEYBOARD << 16) | MacKeyMap.HID_ESCAPE),
                "physical Escape scan code maps even when Android sends KEYCODE_BACK");
        check(MacKeyMap.hidUsage(4, 158) == ((MacKeyMap.PAGE_KEYBOARD << 16) | MacKeyMap.HID_ESCAPE),
                "tablet keyboard KEY_BACK scan code 158 maps to macOS Escape");
        check(MacKeyMap.isMacBackEscapeScanCode(1) && MacKeyMap.isMacBackEscapeScanCode(158)
                && !MacKeyMap.isMacBackEscapeScanCode(0) && !MacKeyMap.isMacBackEscapeScanCode(0x116),
                "isMacBackEscapeScanCode accepts only physical KEY_ESC (1) and KEY_BACK (158)");
        check(MacKeyMap.hidUsage(204, 368) == MacKeyMap.HID_CONSUMER_NEXT_LAYOUT,
                "Globe / language switch maps to consumer 0x29D");
        check(MacKeyMap.hidUsage(0, 584) == MacKeyMap.HID_CONSUMER_NEXT_LAYOUT,
                "KEY_KBD_LAYOUT_NEXT maps to consumer 0x29D");
        check(MacKeyMap.hidUsage(119, 464) == MacKeyMap.HID_APPLE_FN,
                "Apple Fn maps to vendor page 0xFF usage 0x0003");
        check(MacKeyMap.hidUsage(84, 217) == MacKeyMap.HID_CONSUMER_SEARCH,
                "Search maps to consumer 0x221");
        check(MacKeyMap.hidUsage(219, 583) == MacKeyMap.HID_CONSUMER_VOICE,
                "Assist maps to consumer 0x1CB");
        check(MacKeyMap.hidUsage(217, 89) == ((MacKeyMap.PAGE_KEYBOARD << 16) | MacKeyMap.HID_JIS_RO),
                "JIS RO maps by scan code");
        check(MacKeyMap.hidUsage(326, 183) == ((MacKeyMap.PAGE_KEYBOARD << 16) | MacKeyMap.HID_F13),
                "F13 maps by scan code");
        check(MacKeyMap.hidUsage(337, 194) == ((MacKeyMap.PAGE_KEYBOARD << 16) | (MacKeyMap.HID_F13 + 11)),
                "F24 maps by scan code");
        check(MacKeyMap.hidUsage(144, 82) == ((MacKeyMap.PAGE_KEYBOARD << 16) | MacKeyMap.HID_KP_0),
                "numpad 0 maps by scan code");
        check(MacKeyMap.swapAltCmdFullUsage((MacKeyMap.PAGE_KEYBOARD << 16) | MacKeyMap.HID_LALT)
                == ((MacKeyMap.PAGE_KEYBOARD << 16) | MacKeyMap.HID_LGUI),
                "swapAltCmdFullUsage swaps keyboard Alt/GUI");
        check(MacKeyMap.swapAltCmdFullUsage(MacKeyMap.HID_APPLE_FN) == MacKeyMap.HID_APPLE_FN,
                "swapAltCmdFullUsage leaves non-keyboard pages untouched");
        check(MacKeyMap.usagePage(MacKeyMap.HID_APPLE_FN) == MacKeyMap.PAGE_APPLE_VENDOR
                && MacKeyMap.usageCode(MacKeyMap.HID_APPLE_FN) == 3,
                "usagePage/usageCode split packed usage");

        // Command key remapping modes for keyboards without a physical Meta/Cmd key.
        int kbd = MacKeyMap.PAGE_KEYBOARD << 16;
        check(MacKeyMap.parseCmdKeyMap(null) == MacKeyMap.CMD_MAP_LEFT_ALT,
                "default Command key mapping is Left Alt");
        check(MacKeyMap.parseCmdKeyMap("standard") == MacKeyMap.CMD_MAP_STANDARD, "parse standard");
        check(MacKeyMap.parseCmdKeyMap("swap_alt") == MacKeyMap.CMD_MAP_SWAP_ALT_CMD, "parse swap_alt");
        check(MacKeyMap.parseCmdKeyMap("caps_lock") == MacKeyMap.CMD_MAP_CAPS_LOCK, "parse caps_lock");
        check(MacKeyMap.parseCmdKeyMap("swap_ctrl") == MacKeyMap.CMD_MAP_SWAP_CTRL_CMD, "parse swap_ctrl");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_LALT, MacKeyMap.CMD_MAP_LEFT_ALT)
                == (kbd | MacKeyMap.HID_LGUI), "LEFT_ALT maps Left Alt to Command");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_RALT, MacKeyMap.CMD_MAP_LEFT_ALT)
                == (kbd | MacKeyMap.HID_RALT), "LEFT_ALT preserves Right Alt as Option");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_LGUI, MacKeyMap.CMD_MAP_LEFT_ALT)
                == (kbd | MacKeyMap.HID_LGUI), "LEFT_ALT keeps physical Command");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_LALT, MacKeyMap.CMD_MAP_SWAP_ALT_CMD)
                == (kbd | MacKeyMap.HID_LGUI), "SWAP_ALT_CMD maps Left Alt to Command");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_LGUI, MacKeyMap.CMD_MAP_SWAP_ALT_CMD)
                == (kbd | MacKeyMap.HID_LALT), "SWAP_ALT_CMD maps Left GUI to Option");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_RALT, MacKeyMap.CMD_MAP_SWAP_ALT_CMD)
                == (kbd | MacKeyMap.HID_RGUI), "SWAP_ALT_CMD maps Right Alt to Command");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_CAPS_LOCK, MacKeyMap.CMD_MAP_CAPS_LOCK)
                == (kbd | MacKeyMap.HID_LGUI), "CAPS_LOCK maps Caps Lock to Command");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_LALT, MacKeyMap.CMD_MAP_CAPS_LOCK)
                == (kbd | MacKeyMap.HID_LALT), "CAPS_LOCK keeps Left Alt as Option");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_LCTRL, MacKeyMap.CMD_MAP_SWAP_CTRL_CMD)
                == (kbd | MacKeyMap.HID_LGUI), "SWAP_CTRL_CMD maps Left Ctrl to Command");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_LGUI, MacKeyMap.CMD_MAP_SWAP_CTRL_CMD)
                == (kbd | MacKeyMap.HID_LCTRL), "SWAP_CTRL_CMD maps Left GUI to Ctrl");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_RCTRL, MacKeyMap.CMD_MAP_SWAP_CTRL_CMD)
                == (kbd | MacKeyMap.HID_RGUI), "SWAP_CTRL_CMD maps Right Ctrl to Command");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_RGUI, MacKeyMap.CMD_MAP_SWAP_CTRL_CMD)
                == (kbd | MacKeyMap.HID_RCTRL), "SWAP_CTRL_CMD maps Right GUI to Ctrl");
        check(MacKeyMap.applyCmdKeyMapping(kbd | MacKeyMap.HID_LALT, MacKeyMap.CMD_MAP_STANDARD)
                == (kbd | MacKeyMap.HID_LALT), "STANDARD leaves Left Alt unchanged");
        check(MacKeyMap.applyCmdKeyMapping(kbd | 0x04, MacKeyMap.CMD_MAP_LEFT_ALT)
                == (kbd | 0x04), "non-modifier keys remain unchanged");
        check(MacKeyMap.applyCmdKeyMapping(MacKeyMap.HID_APPLE_FN, MacKeyMap.CMD_MAP_SWAP_ALT_CMD)
                == MacKeyMap.HID_APPLE_FN, "non-keyboard page remains unchanged");

        System.out.println("MacKeyMapCharTest: passed");
    }
}
