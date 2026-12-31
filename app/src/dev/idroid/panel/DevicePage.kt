// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel

import android.content.Intent
import android.graphics.Typeface
import android.text.InputFilter
import android.text.InputType
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.LinearLayout
import android.widget.Toast
import dev.idroid.panel.ui.ChoiceItem
import dev.idroid.panel.ui.Mark
import dev.idroid.panel.ui.Option
import dev.idroid.panel.ui.RowItem
import dev.idroid.panel.ui.Section
import dev.idroid.panel.ui.SwitchItem
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread

/** Which device iDroid is, and what belongs to the system on it. */
internal class DevicePage(a: SettingsActivity) : SettingsPage(a) {
    override val title = R.string.settings_device

    override fun sections(): List<Section> = buildList {
        val now = device
        val all = Device.listed()
        val here = now.installed(a)
        add(Section(all.map { d ->
            RowItem(
                d.name,
                "${d.system} ${d.version} · " + if (d.installed(a)) text(R.string.welcome_installed)
                    else a.getString(R.string.welcome_download, Setup.bytes(d.downloadTotal())),
                icon = d.tile(), selected = d == now, keywords = "switch 切换",
            ) { if (d != now) a.switchTo(d) }
        }))
        if (now == Device.WATCH) add(Section(
            listOf(SwitchItem(
                text(R.string.settings_watch_charger), BatteryLink.watchOnCharger(a), "nightstand 充电 床头",
            ) { BatteryLink.setWatchOnCharger(a, it); a.changed() }),
            footer = text(R.string.settings_watch_charger_on),
        ))
        val packages = PackagesPage(a)
        if (packages.available) add(Section(listOf(
            RowItem(
                text(packages.title), icon = Pages.PACKAGES.icon, mark = Mark.NEXT, value = packages.summary(),
                keywords = PackagesPage.NAMES,
            ) { a.open(Pages.PACKAGES) },
        )))
        val counts = FirmwareConnections.CHOICES
        add(Section(
            listOf(
                RowItem(
                    text(R.string.settings_serial), mark = Mark.NEXT, value = Kernel.effectiveSerial(a),
                    onClick = ::editSerial,
                ),
                ChoiceItem(
                    text(R.string.settings_download_connections), "${FirmwareConnectionChooser.get(a)}",
                    { counts.map { Option(FirmwareConnectionChooser.label(a, it)) } },
                    counts.indexOf(FirmwareConnectionChooser.get(a)), note = text(R.string.firmware_connections_hint),
                    keywords = "parallel 并行",
                ) { panel.edit().putInt(FirmwareConnections.KEY, counts[it]).apply(); a.changed() },
            ),
            header = text(R.string.settings_advanced),
        ))
        if (now.ios() && here)
            add(Section(listOf(action(R.string.safe_start, "crash boot 启动失败 崩溃", onClick = a::startSafely))))
        if (now == Device.MAC && here) add(Section(listOf(RowItem(
            text(R.string.settings_mac_account),
            text(R.string.settings_mac_account_summary),
            mark = Mark.NEXT,
            keywords = "macos password login sudo admin darwin system settings パスワード ログイン 管理者 設定 密码 登录 管理员",
            onClick = ::showMacAccountDialog,
        ))))
        if (all.any { it.installed(a) }) add(Section(listOf(action(
            R.string.settings_delete_system, "remove uninstall storage 存储 空间", danger = true, onClick = a::deleteSystem,
        ))))
    }

    private fun showMacAccountDialog() {
        if (a.busy()) return
        Dialogs.builder(a)
            .setTitle(R.string.settings_mac_account)
            .setMessage(R.string.settings_mac_account_detail)
            .setNegativeButton(android.R.string.ok, null)
            .setPositiveButton(R.string.settings_mac_password_reset) { _, _ -> confirmMacPasswordReset() }
            .show()
    }

    private fun confirmMacPasswordReset() {
        Dialogs.danger(
            Dialogs.builder(a)
                .setTitle(R.string.settings_mac_password_reset_title)
                .setMessage(R.string.settings_mac_password_reset_confirm)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.settings_mac_password_reset) { _, _ ->
                    val app = a.applicationContext
                    val tool = File(a.applicationInfo.nativeLibraryDir, "libfwprep.so")
                    val macRoot = File(Device.MAC.home(app), "root")
                    val wasRunning = Kernel.panelAnswers(app)
                    thread(name = "mac-password-reset") {
                        Kernel.restart(app)
                        var ok = false
                        try {
                            val p = ProcessBuilder(tool.path, "mac-password", "-root", macRoot.path)
                                .redirectErrorStream(true).start()
                            p.inputStream.use { input ->
                                val buf = ByteArray(512)
                                while (input.read(buf) >= 0) { }
                            }
                            ok = p.waitFor() == 0
                        } catch (_: IOException) {
                        } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                        }
                        a.runOnUiThread {
                            Toast.makeText(
                                app,
                                if (ok) R.string.settings_mac_password_reset_done
                                else R.string.settings_mac_password_reset_failed,
                                Toast.LENGTH_LONG,
                            ).show()
                            if (ok && wasRunning && !a.isFinishing && !a.isDestroyed) {
                                a.reopen(Intent(app, MainActivity::class.java))
                            }
                        }
                    }
                }.show(),
        )
    }

    /** The serial number the system says it has (Settings, General, About). */
    private fun editSerial() {
        val system = device.system
        val own = Kernel.serial(a)
        val unset = Kernel.defaultSerial(a)
        val gap = (10 * a.resources.displayMetrics.density).toInt()
        val field = Dialogs.field(a).apply {
            isSingleLine = true
            typeface = Typeface.MONOSPACE
            letterSpacing = .06f
            hint = unset
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            filters = arrayOf(InputFilter.LengthFilter(Kernel.MAX_SERIAL_LENGTH))
            setText(own)
            setSelection(length())
        }
        val random = Dialogs.button(a, R.string.settings_serial_random) {
            field.error = null
            field.setText(Kernel.randomSerial())
            field.setSelection(field.length())
        }
        // Below the field where its words would leave that too little room.
        random.measure(0, 0)
        val beside = random.measuredWidth <= 11 * gap
        val row = LinearLayout(a).apply {
            orientation = if (beside) LinearLayout.HORIZONTAL else LinearLayout.VERTICAL
            addView(field, LinearLayout.LayoutParams(if (beside) 0 else MATCH_PARENT, WRAP_CONTENT, if (beside) 1f else 0f))
            addView(random, LinearLayout.LayoutParams(if (beside) WRAP_CONTENT else MATCH_PARENT, WRAP_CONTENT).apply {
                if (beside) marginStart = gap else topMargin = gap
            })
        }
        val dialog = Dialogs.builder(a).setTitle(R.string.settings_serial)
            .setMessage(a.getString(R.string.settings_serial_detail, system, unset)).setView(row)
            .setNegativeButton(android.R.string.cancel, null).setPositiveButton(android.R.string.ok, null).show()
        // Not the dialog's own answer: it stays open for a number that is none.
        dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE)?.setOnClickListener {
            val wanted = field.text.toString().trim()
            if (wanted.isNotEmpty() && !Kernel.isValidSerial(wanted)) {
                field.error = a.getString(R.string.settings_serial_invalid)
                return@setOnClickListener
            }
            try {
                Kernel.setSerial(a, wanted)
            } catch (e: IOException) {
                return@setOnClickListener a.say(a.getString(R.string.settings_serial_failed, e.message))
            }
            dialog.dismiss()
            a.changed()
        }
    }
}
