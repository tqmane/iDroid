// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel

import android.content.Intent
import android.os.Build
import android.provider.Settings
import dev.idroid.panel.ui.ChoiceItem
import dev.idroid.panel.ui.Item
import dev.idroid.panel.ui.Mark
import dev.idroid.panel.ui.Option
import dev.idroid.panel.ui.RowItem
import dev.idroid.panel.ui.Section
import dev.idroid.panel.ui.SwitchItem

/** Getting around in the system: its buttons, Android's edges beside it, and what fingers and keys do. */
internal class ControlsPage(a: SettingsActivity) : SettingsPage(a) {
    override val title = R.string.settings_cat_controls
    override val available get() = device.ios() || device == Device.MAC

    override fun shown() = a.changed()

    override fun sections(): List<Section> = when {
        device.ios() -> iosControls()
        device == Device.MAC -> mac()
        else -> emptyList()
    }

    private fun alone(item: Item, footer: Int) = Section(listOf(item), footer = text(footer))

    private fun iosControls() = buildList {
        val device = device
        if (device == Device.PHONE || device.duo()) addAll(phone())
        if (device.ipad()) {
            val enabled = PanelView.isPadZoomEnabled(a)
            add(alone(
                SwitchItem(text(R.string.settings_pad_zoom), enabled, "pinch 缩放 手势") { checked ->
                    val ed = panel.edit().putBoolean(PanelView.PAD_ZOOM_ENABLED, checked)
                    if (!checked) ed.putBoolean(PanelView.PAD_ZOOM, false)
                    ed.apply()
                    a.changed()
                },
                if (enabled) R.string.settings_pad_zoom_on else R.string.settings_pad_zoom_off,
            ))
        }
        val captureOn = PanelView.isPointerCaptureEnabled(a)
        val interceptOn = KeyInterceptService.isEnabled(a)
        add(Section(listOf(
            SwitchItem(text(R.string.settings_pointer_capture), captureOn, "mouse pointer capture 鼠标 捕获 マウス") { checked ->
                panel.edit().putBoolean(PanelView.POINTER_CAPTURE, checked).apply()
                a.changed()
            },
            RowItem(
                text(R.string.settings_key_intercept),
                detail = text(if (interceptOn) R.string.settings_key_intercept_on else R.string.settings_key_intercept_off),
                mark = Mark.NEXT,
                keywords = "accessibility intercept special hardware keys cmd alt tab space 特殊キー 横取り 无障碍 快捷键",
            ) { a.openAndroid(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) },
        )))
    }

    private fun phone() = buildList {
        add(Section(
            listOf(
                action(R.string.nav_title, "home control center assistivetouch 主屏幕 控制中心 快捷") {
                    a.startActivity(
                        Intent(a, MainActivity::class.java).setAction(GuestQuickActions.ACTION).addFlags(
                            Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                Intent.FLAG_ACTIVITY_SINGLE_TOP,
                        ),
                    )
                },
                switch(R.string.nav_button, QuickButton.ENABLED, unset = true, keywords = "assistivetouch 悬浮球"),
            ),
            footer = text(R.string.nav_button_detail),
        ))
        // The bar and the strips that keep Android's gestures off the picture's edges.
        val bar = panel.getBoolean(MainActivity.NAV_BAR, false)
        if (Build.VERSION.SDK_INT >= 30) {
            add(alone(
                switch(R.string.settings_nav_bar, MainActivity.NAV_BAR, keywords = "gesture home 手势 全面屏"),
                R.string.settings_nav_bar_on,
            ))
            add(Section(
                listOfNotNull(
                    switch(R.string.settings_status_room, MainActivity.STATUS_ROOM, keywords = "notification shade 通知栏 下拉"),
                    if (bar) null else switch(R.string.settings_bottom_room, MainActivity.BOTTOM_ROOM, keywords = "上滑"),
                ),
                footer = text(R.string.settings_rooms_detail),
            ))
        }
        add(Section(listOf(
            switch(R.string.settings_right_edge_home, MainActivity.RIGHT_EDGE_HOME, unset = true, keywords = "返回 侧滑"),
            switch(R.string.settings_pin_screen, MainActivity.PIN_SCREEN, keywords = "app pinning 固定应用"),
        )))
        val pip = MainActivity.hasPip(a)
        if (pip) add(Section(
            listOf(switch(R.string.settings_pip, MainActivity.PIP, keywords = "float window 小窗 悬浮窗 pip")),
            footer = text(R.string.settings_pip_on, device.words(device.kind)),
        ))
        add(alone(
            switch(R.string.stop_on_remove, BackgroundService.STOP_ON_REMOVE, keywords = "recents 最近任务 划掉"),
            R.string.stop_on_remove_detail,
        ))
        add(Section(
            listOf(switch(
                R.string.nav_home_cores, Kernel.HOME_CORES,
                keywords = "touch response latency SpringBoard CPU home-cores 滑动 跟手 延迟 大核",
            )),
            header = text(R.string.settings_advanced),
            footer = text(R.string.nav_home_cores_detail),
        ))
        if (Device.WATCH.installed(a)) {
            if (pip) add(alone(
                switch(R.string.companion_auto_float, WatchActivity.AUTO_FLOAT), R.string.companion_auto_float_detail,
            ))
            add(alone(
                switch(R.string.companion_alarms, NativeAlarms.ENABLED, keywords = "clock watch 手表 闹钟"),
                R.string.companion_alarms_detail,
            ))
        }
    }

    private fun mac(): List<Section> {
        val touch = MacTouchMode.get(panel)
        val capture = KeyboardCapture.enabled(a)
        return listOf(
            Section(
                listOf(ChoiceItem(
                    text(R.string.settings_mac_touch), text(touch.label),
                    { MacTouchMode.entries.map { Option(text(it.label)) } }, touch.ordinal,
                    note = text(R.string.settings_mac_mouse_detail), keywords = "mouse pointer 鼠标 触控板",
                ) { MacTouchMode.entries[it].select(panel); a.changed() }),
                footer = text(R.string.settings_mac_touch_external),
            ),
            Section(
                listOf(
                    switch(R.string.settings_mac_keyboard_button, MacControls.PREF_KEYBOARD_BUTTON, unset = true),
                    switch(R.string.settings_mac_top_handle, MacControls.PREF_TOP_HANDLE, unset = true),
                    run {
                        val modes = listOf(
                            MacKeyMap.CMD_MAP_LEFT_ALT,
                            MacKeyMap.CMD_MAP_SWAP_ALT_CMD,
                            MacKeyMap.CMD_MAP_CAPS_LOCK,
                            MacKeyMap.CMD_MAP_SWAP_CTRL_CMD,
                            MacKeyMap.CMD_MAP_STANDARD,
                        )
                        val cur = MacDesktopPrefs.cmdKeyMap(a)
                        val idx = modes.indexOf(cur).coerceAtLeast(0)
                        ChoiceItem(
                            text(R.string.settings_mac_cmd_key),
                            text(MacControls.cmdKeyLabelRes(modes[idx])),
                            { modes.map { Option(text(MacControls.cmdKeyLabelRes(it))) } },
                            idx,
                            note = text(R.string.settings_mac_cmd_key_detail),
                            keywords = "command cmd meta alt caps lock ctrl remap shortcut コマンド キー 割り当て 快捷键 映射",
                        ) {
                            MacDesktopPrefs.setCmdKeyMap(a, modes[it])
                            a.changed()
                        }
                    },
                    RowItem(
                        text(R.string.settings_key_intercept),
                        detail = text(
                            if (KeyInterceptService.isEnabled(a)) R.string.settings_key_intercept_on
                            else R.string.settings_key_intercept_off,
                        ),
                        mark = Mark.NEXT,
                        keywords = "accessibility intercept special hardware keys cmd alt tab space 特殊キー 横取り 无障碍 快捷键",
                    ) { a.openAndroid(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) },
                ),
                footer = text(R.string.settings_mac_keyboard_ways),
            ),
            // On a Mac the bridge is the keyboard's: its home is here, beside what it enables.
            Section(
                listOfNotNull(
                    SwitchItem(text(R.string.settings_mac_capture_keys), capture, "shortcut command 快捷键 组合键") {
                        KeyboardCapture.setEnabled(a, it)
                        a.changed()
                    },
                    if (capture) RowItem(
                        text(R.string.key_access_title),
                        detail = text(if (KeyAccessService.running) R.string.key_access_on else R.string.key_access_off),
                        mark = Mark.NEXT,
                        keywords = "accessibility service 无障碍",
                    ) {
                        a.openAndroid(Intent(android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS))
                    } else null,
                    privilege(when (KeyboardCapture.status(a)) {
                        KeyboardCapture.Status.ROOT -> HostPrivilege.Tier.DIRECT_ROOT
                        KeyboardCapture.Status.SHIZUKU ->
                            if (HostPrivilege.shizukuUid() == 0) HostPrivilege.Tier.SHIZUKU_ROOT
                            else HostPrivilege.Tier.SHIZUKU_ADB
                        else -> HostPrivilege.Tier.NONE
                    }),
                ),
                footer = text(
                    if (capture && !KeyboardCapture.ready(a)) R.string.settings_mac_capture_keys_needs_bridge
                    else R.string.settings_mac_capture_keys_on,
                ),
            ),
        )
    }
}
