package dev.idroid.panel;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Locale;

/**
 * The IPA manager: picks IPA files out of Android's storage, says what devices they are for,
 * queues them for iOS's installer, and shows what is waiting and what is already installed.
 * iOS itself installs them (Installer and guest/installer); this activity is the visible
 * front of that path.
 */
public final class IpaManagerActivity extends Activity {
    private static final int PICK = 42;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private LinearLayout pendingList;
    private LinearLayout installedList;
    private TextView pendingEmpty;
    private TextView installedEmpty;
    private final Runnable refresh = new Runnable() {
        @Override
        public void run() {
            refreshLists();
            handler.postDelayed(this, 2000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(22);
        content.setPadding(pad, dp(28), pad, pad);

        TextView title = text(26, Typeface.BOLD);
        title.setText(R.string.ipa_manager_title);
        content.addView(title);

        TextView body = text(15, 0);
        body.setText(R.string.ipa_manager_body);
        body.setPadding(0, dp(10), 0, dp(18));
        content.addView(body);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        Button choose = new Button(this);
        choose.setText(R.string.ipa_manager_choose);
        choose.setOnClickListener(v -> choose());
        buttons.addView(choose, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        Button open = new Button(this);
        open.setText(R.string.ipa_manager_open_ios);
        open.setOnClickListener(v -> startActivity(new Intent(this, MainActivity.class)));
        buttons.addView(open, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        content.addView(buttons);

        if (Setup.needed(this)) {
            TextView setup = text(15, Typeface.BOLD);
            setup.setText(R.string.ipa_no_ios);
            setup.setPadding(0, dp(14), 0, 0);
            content.addView(setup);
            choose.setEnabled(false);
        }

        ScrollView scroll = new ScrollView(this);
        LinearLayout lists = new LinearLayout(this);
        lists.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(lists);
        content.addView(scroll, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1));

        pendingList = section(lists, R.string.ipa_manager_pending);
        pendingEmpty = empty(pendingList);
        installedList = section(lists, R.string.ipa_manager_installed);
        installedEmpty = empty(installedList);
        setContentView(content);
    }

    private LinearLayout section(LinearLayout parent, int titleText) {
        TextView title = text(18, Typeface.BOLD);
        title.setText(titleText);
        title.setPadding(0, dp(24), 0, dp(8));
        parent.addView(title);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        parent.addView(list);
        return list;
    }

    private TextView empty(LinearLayout list) {
        TextView view = text(14, 0);
        view.setText(R.string.ipa_manager_empty);
        view.setAlpha(0.65f);
        list.addView(view);
        return view;
    }

    private TextView text(int size, int style) {
        TextView view = new TextView(this);
        view.setTextSize(size);
        if (style != 0) view.setTypeface(Typeface.DEFAULT, style);
        return view;
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private void choose() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*")
                .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        startActivityForResult(intent, PICK);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != PICK || resultCode != RESULT_OK || data == null) return;
        ArrayList<Uri> files = new ArrayList<>();
        if (data.getClipData() != null) {
            for (int i = 0; i < data.getClipData().getItemCount(); i++) files.add(data.getClipData().getItemAt(i).getUri());
        } else if (data.getData() != null) {
            files.add(data.getData());
        }
        if (files.isEmpty()) return;
        new Thread(() -> inspect(files), "ipa-inspect").start();
    }

    private void inspect(ArrayList<Uri> files) {
        StringBuilder summary = new StringBuilder();
        for (Uri uri : files) {
            String name = Installer.displayName(this, uri);
            if (name == null) name = String.valueOf(uri.getLastPathSegment());
            IpaInfo info = IpaInfo.read(this, uri);
            summary.append('•').append(' ').append(name);
            if (info != null) {
                ArrayList<String> devices = new ArrayList<>();
                if (info.iphone) devices.add(getString(R.string.ipa_device_iphone));
                if (info.ipad) devices.add(getString(R.string.ipa_device_ipad));
                summary.append(" — ").append(join(devices));
                if (info.version != null) summary.append(", ").append(info.version);
                if (info.bundleId != null) summary.append('\n').append(info.bundleId);
            } else {
                summary.append(" — ").append(getString(R.string.ipa_devices_unknown));
            }
            summary.append('\n');
        }
        handler.post(() -> confirm(files, summary.toString()));
    }

    private static String join(ArrayList<String> items) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i != 0) out.append(" / ");
            out.append(items.get(i));
        }
        return out.length() == 0 ? "—" : out.toString();
    }

    private void confirm(ArrayList<Uri> files, String summary) {
        if (isFinishing()) return;
        new AlertDialog.Builder(this)
                .setTitle(R.string.ipa_manager_confirm)
                .setMessage(summary)
                .setPositiveButton(R.string.ipa_manager_install, (dialog, which) -> install(files))
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void install(ArrayList<Uri> files) {
        ClipData clip = null;
        for (Uri uri : files) {
            try {
                getContentResolver().takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (SecurityException ignored) {  // not every provider offers a lasting grant
            }
            if (clip == null) clip = ClipData.newRawUri(null, uri);
            else clip.addItem(new ClipData.Item(uri));
        }
        if (clip == null) return;
        Intent intent = new Intent(Installer.ACTION);
        intent.setClipData(clip);
        Installer.handle(this, intent);
        Toast.makeText(this, R.string.ipa_manager_queued, Toast.LENGTH_SHORT).show();
        handler.postDelayed(this::refreshLists, 500);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshLists();
        handler.postDelayed(refresh, 2000);
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(refresh);
        super.onPause();
    }

    private void refreshLists() {
        File inbox = new File(Kernel.home(this), "root/private/var/mobile/Media/iDroidInbox");
        ArrayList<File> pending = new ArrayList<>();
        File[] entries = inbox.listFiles();
        if (entries != null) {
            Arrays.sort(entries);
            for (File entry : entries) {
                if (!entry.isDirectory() || entry.getName().startsWith(".") || entry.getName().endsWith(".part")) continue;
                pending.add(entry);
            }
        }
        fillPending(pending);
        fillInstalled(installed());
    }

    private void fillPending(ArrayList<File> pending) {
        pendingList.removeAllViews();
        if (pending.isEmpty()) {
            pendingList.addView(pendingEmpty);
            return;
        }
        for (File entry : pending) {
            LinearLayout row = new LinearLayout(this);
            row.setGravity(Gravity.CENTER_VERTICAL);
            TextView name = text(15, 0);
            IpaInfo info = appInfo(new File(entry, "Payload"));
            name.setText(info == null || info.name == null ? entry.getName() : describe(info));
            row.addView(name, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
            Button remove = new Button(this);
            remove.setText(R.string.ipa_manager_remove);
            remove.setOnClickListener(v -> {
                deleteAll(entry);
                refreshLists();
            });
            row.addView(remove);
            pendingList.addView(row);
        }
    }

    private ArrayList<String> installed() {
        ArrayList<String> out = new ArrayList<>();
        File base = new File(Kernel.home(this), "root/private/var/containers/Bundle/Application");
        File[] containers = base.listFiles();
        if (containers == null) return out;
        Arrays.sort(containers);
        for (File container : containers) {
            File[] files = container.listFiles();
            if (files == null) continue;
            for (File file : files) {
                if (!file.isDirectory() || !file.getName().toLowerCase(Locale.ROOT).endsWith(".app")) continue;
                IpaInfo info = IpaInfo.readApp(file);
                out.add(info == null || info.name == null ? file.getName() : describe(info));
            }
        }
        return out;
    }

    private static IpaInfo appInfo(File payload) {
        File[] files = payload.listFiles();
        if (files == null) return null;
        for (File file : files)
            if (file.isDirectory() && file.getName().toLowerCase(Locale.ROOT).endsWith(".app")) return IpaInfo.readApp(file);
        return null;
    }

    private String describe(IpaInfo info) {
        ArrayList<String> devices = new ArrayList<>();
        if (info.iphone) devices.add(getString(R.string.ipa_device_iphone));
        if (info.ipad) devices.add(getString(R.string.ipa_device_ipad));
        StringBuilder out = new StringBuilder(info.name == null ? "app" : info.name);
        if (info.version != null) out.append(' ').append(info.version);
        out.append(" — ").append(join(devices));
        return out.toString();
    }

    private void fillInstalled(ArrayList<String> installed) {
        installedList.removeAllViews();
        if (installed.isEmpty()) {
            installedList.addView(installedEmpty);
            return;
        }
        for (String app : installed) {
            TextView row = text(15, 0);
            row.setText(app);
            row.setPadding(0, dp(5), 0, dp(5));
            installedList.addView(row);
        }
    }

    private static void deleteAll(File file) {
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteAll(child);
        file.delete();
    }
}
