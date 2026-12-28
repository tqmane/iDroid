// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;

/**
 * Local Apple authentication daemon (authd/, packaged as libidroidauthd.so): serves GrandSlam
 * ADI, Store V1.5 AMD, arbitrary-DSID Store V1 MD, kbsync, and SAP/Mescal strictly on
 * 127.0.0.1:6969 without depending on external Anisette servers. When Apple Music for Android
 * is installed on the host, its native libstoreapi.so/libCoreFP.so directory is passed via
 * --corefp-dir for SAP Prime acceleration.
 */
final class AuthHost {
    private static final String TAG = "iDroid";
    static final String HOST = "libidroidauthd.so";
    static final int PORT = 6969;
    private static final long START_TIMEOUT_MS = 2000;
    private static final String APPLE_MUSIC_PKG = "com.apple.android.music";

    private static Process process;

    private AuthHost() { }

    static boolean listening() {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", PORT), 200);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    static synchronized void start(Context c, File home, String serial, boolean mac) {
        if (process != null && process.isAlive() && listening()) return;
        File bin = new File(c.getApplicationInfo().nativeLibraryDir, HOST);
        if (!bin.exists()) {
            Log.w(TAG, "authd binary missing: " + bin);
            return;
        }
        File stateDir = new File(home, "auth");
        if (!stateDir.isDirectory() && !stateDir.mkdirs()) {
            Log.w(TAG, "cannot create authd state dir: " + stateDir);
            return;
        }
        try {
            Os.chmod(stateDir.getPath(), 0700);
        } catch (ErrnoException ignored) { }

        String coreFpDir = findCoreFpDir(c);
        List<String> cmd = new ArrayList<>();
        cmd.add(bin.getPath());
        cmd.add("--port");
        cmd.add(String.valueOf(PORT));
        cmd.add("--state-dir");
        cmd.add(stateDir.getPath());
        cmd.add("--device-class");
        cmd.add(mac ? "mac" : "ios");
        if (serial != null && !serial.isEmpty()) {
            cmd.add("--serial");
            cmd.add(serial);
        }
        if (coreFpDir != null) {
            cmd.add("--corefp-dir");
            cmd.add(coreFpDir);
        }
        File extraCa = new File(home, mac
                ? "root/System/Library/Security/Certificates.bundle/Contents/Resources/Anchors"
                : "root/System/Library/Security/Certificates.bundle/Anchors");
        if (extraCa.isDirectory()) {
            cmd.add("--extra-ca");
            cmd.add(extraCa.getPath());
        }
        if (mac) {
            File fpDir = new File(home, "root/private/var/idroid/fairplay");
            fpDir.mkdirs();
            try { Os.chmod(fpDir.getPath(), 0700); } catch (ErrnoException ignored) { }
            cmd.add("--fairplay-dir");
            cmd.add(fpDir.getPath());
            File scInfoDir = new File(home, "root/Users/Shared/SC Info");
            scInfoDir.mkdirs();
            try { Os.chmod(scInfoDir.getPath(), 0755); } catch (ErrnoException ignored) { }
            cmd.add("--scinfo-dir");
            cmd.add(scInfoDir.getPath());
        }
        migrateLegacyAnisetteConf(new File(home, "root/private/var/idroid/anisette.conf"));

        File log = new File(home, "authd.log");
        ProcessBuilder pb = new ProcessBuilder(cmd)
                .directory(home)
                .redirectErrorStream(true)
                .redirectOutput(log);
        if (coreFpDir != null) {
            pb.environment().put("LD_LIBRARY_PATH", coreFpDir);
        }
        try {
            stop();
            process = pb.start();
        } catch (IOException e) {
            Log.w(TAG, "cannot start idroidauthd", e);
            return;
        }
        long deadline = android.os.SystemClock.uptimeMillis() + START_TIMEOUT_MS;
        while (android.os.SystemClock.uptimeMillis() < deadline) {
            if (listening()) {
                Log.i(TAG, "idroidauthd listening on 127.0.0.1:" + PORT
                        + (coreFpDir != null ? " (corefp attached)" : " (pure apple-auth)"));
                return;
            }
            if (!process.isAlive()) {
                Log.w(TAG, "idroidauthd exited early with status " + process.exitValue()
                        + " (see " + log + ")");
                return;
            }
            android.os.SystemClock.sleep(25);
        }
        Log.w(TAG, "idroidauthd did not listen within " + START_TIMEOUT_MS + " ms (see " + log + ")");
    }

    static synchronized void stop() {
        Process p = process;
        process = null;
        if (p != null && p.isAlive()) {
            p.destroy();
        }
    }

    private static void migrateLegacyAnisetteConf(File conf) {
        if (!conf.isFile()) return;
        try {
            byte[] raw = java.nio.file.Files.readAllBytes(conf.toPath());
            String txt = new String(raw, java.nio.charset.StandardCharsets.UTF_8);
            if (txt.contains("allow_remote=1") || txt.contains("allow_remote=true")) return;
            if (!txt.contains("mac-ani.jkcoxson.com") && !txt.contains("ani.sidestore.io")) return;
            boolean enabled = !txt.contains("enabled=0") && !txt.contains("enabled=false");
            String next = "enabled=" + (enabled ? "1" : "0") + "\nurl=http://127.0.0.1:" + PORT + "\n";
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(conf)) {
                out.write(next.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            try { Os.chmod(conf.getPath(), 0644); } catch (ErrnoException ignored) { }
            Log.i(TAG, "migrated legacy anisette.conf to local authd");
        } catch (IOException e) {
            Log.w(TAG, "cannot migrate anisette.conf", e);
        }
    }

    private static String findCoreFpDir(Context c) {
        try {
            ApplicationInfo ai = c.getPackageManager().getApplicationInfo(APPLE_MUSIC_PKG, 0);
            if (ai == null || ai.nativeLibraryDir == null) return null;
            File dir = new File(ai.nativeLibraryDir);
            if (new File(dir, "libstoreapi.so").isFile() && new File(dir, "libCoreFP.so").isFile()) {
                return ai.nativeLibraryDir;
            }
        } catch (Exception ignored) { }
        return null;
    }
}
