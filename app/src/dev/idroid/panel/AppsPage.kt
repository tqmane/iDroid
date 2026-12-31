// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import dev.idroid.panel.ui.Mark
import dev.idroid.panel.ui.RowItem
import dev.idroid.panel.ui.Section

/** Bringing apps, texts and files into the system. */
internal class AppsPage(a: SettingsActivity) : SettingsPage(a) {
    override val title = R.string.settings_cat_apps
    override val available get() = device.supportsIpa() || device == Device.MAC

    private fun hasAndroidStorageAccess(): Boolean =
        if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
        else a.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED

    private fun openAndroidStorageSettings() {
        val packageUri = Uri.parse("package:${a.packageName}")
        val details = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageUri)
        if (Build.VERSION.SDK_INT >= 30) {
            a.openAndroid(
                Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, packageUri),
                Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION),
                details,
            )
        } else {
            a.openAndroid(details)
        }
    }

    private fun storageSection() = Section(listOf(
        RowItem(
            text(R.string.settings_android_storage),
            detail = text(
                if (hasAndroidStorageAccess()) R.string.settings_android_storage_on
                else R.string.settings_android_storage_off,
            ),
            mark = Mark.NEXT,
            keywords = "storage files access permission 存储 文件 权限 ストレージ",
            onClick = ::openAndroidStorageSettings,
        ),
    ))

    override fun sections(): List<Section> = if (device == Device.MAC) listOf(
        Section(
            listOf(action(R.string.mac_dmg, "install disk image hfs apfs zip archive xcode 安装 应用 解包 提取 磁盘映像 展開") { MacApps.choose(a) }),
            footer = text(R.string.mac_dmg_detail),
        ),
        Section(
            listOf(link(R.string.files_mac_downloads, keywords = "files finder 文件 访达 传输") { MacApps.downloads(a) }),
            footer = text(R.string.mac_downloads_detail),
        ),
        Section(
            listOf(link(R.string.folder_title, keywords = "android folder files shared directory volumes 文件 目录 共享 フォルダ") { AndroidFolder.choose(a, device) }),
            footer = words(R.string.folder_detail),
        ),
        storageSection(),
    ) else buildList {
        val device = device
        add(Section(listOf(
            action(R.string.ipa_pick, "tipa package 应用 包") { InstallActivity.pick(a) },
            link(R.string.ipa_history, keywords = "安装记录") { Installer.recover(a); InstallHistory.show(a) },
        )))
        if (!device.ios()) return@buildList
        add(Section(
            listOfNotNull(
                link(R.string.share_install, keywords = "helper share extension 助手 分享") { Installer.manageHelper(a, device) },
                link(R.string.clip_title, keywords = "copy paste 复制 粘贴 同步") { GuestClipboard.menu(a) }
                    .takeIf { device == Device.PHONE },
            ),
            footer = text(if (device == Device.PAD) R.string.share_detail_pad else R.string.share_detail),
        ))
        add(Section(
            listOf(link(R.string.folder_title, keywords = "files directory 文件 目录") { AndroidFolder.choose(a, device) }),
            footer = words(R.string.folder_detail),
        ))
        add(storageSection())
    }
}
