// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * This project's own files for iOS's side that the package carries as assets and puts into
 * the root whenever the package changes, so that they are always of the package's build: the
 * speaker's driver (guest/audio, scripts/build-audio.sh), the app installer's daemon
 * (guest/installer, scripts/build-installer.sh), preinstalled Irisin (assets/irisin/var/jb,
 * built from tqmane/Irisin with FLAVOR=rootless), Managed Preferences for an uncompressed
 * 8-bit BGRA framebuffer, host DNS resolvers (/private/var/idroid/resolv.conf and
 * /private/var/run/resolv.conf), and in-place registry / launchd repairs across APK upgrades.
 */
final class GuestFiles {
    private static final String TAG = "iDroid";
    private static final String REFRESH_STAMP = "refresh-v6\n";

    private GuestFiles() { }

    static void install(Context c, File root) {
        String apkStamp = Kernel.apkBinaryStamp(c);
        File assetStamp = new File(root, "System/Library/Caches/idroid/.assets-stamp");
        File installerBin = new File(root, "usr/libexec/idroid-installd");
        File irisinBin = new File(root, "private/var/jb/usr/libexec/irisind");
        boolean fastPath = false;
        if (assetStamp.exists()) {
            try {
                String have = new String(readAll(assetStamp), StandardCharsets.UTF_8);
                if (apkStamp.equals(have)) {
                    fastPath = true;
                }
            } catch (IOException ignored) {
            }
        }

        boolean hasInstaller;
        boolean hasIrisin;
        if (fastPath) {
            hasInstaller = installerBin.exists();
            hasIrisin = irisinBin.exists();
        } else {
            copy(c, "assets/audio/iDroidAudio.driver/", new File(root, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver"));
            hasInstaller = copy(c, "assets/installer/", new File(root, "usr/libexec")) > 0;
            hasIrisin = copy(c, "assets/irisin/var/jb/", new File(root, "private/var/jb")) > 0;
            if (hasIrisin) {
                mkdir0755(new File(root, "private/var/mobile"));
                mkdir0755(new File(root, "private/var/mobile/Documents"));
                mkdir0755(new File(root, "private/var/mobile/Documents/wiki.qaq.irisin"));
            }
            try {
                mkdir0755(assetStamp.getParentFile());
                try (OutputStream out = new FileOutputStream(assetStamp)) {
                    out.write(apkStamp.getBytes(StandardCharsets.UTF_8));
                }
            } catch (IOException ignored) {
            }
        }
        cleanStaleRunSockets(root);
        shallowFramebuffer(root);
        syncDns(c, root);
        ensureSystemState(c, root, hasInstaller, hasIrisin);
    }

    private static void cleanStaleRunSockets(File root) {
        File runDir = new File(root, "private/var/run");
        if (!runDir.isDirectory()) return;
        String[] names = {"syslog", "mDNSResponder", "vpncontrol.sock", "lockdown.sock"};
        for (String name : names) {
            File f = new File(runDir, name);
            if (f.exists() && !f.isDirectory()) f.delete();
        }
    }

    /**
     * Writes Android's active DNS servers (plus public fallbacks) into the guest root so both
     * libresolv (/etc/resolv.conf -> ../var/run/resolv.conf) and idroid-installd's
     * SCDynamicStore publisher (for mDNSResponder) stay in sync with host connectivity.
     */
    static void syncDns(Context c, File root) {
        if (root == null || !root.isDirectory()) return;
        List<String> servers = new ArrayList<>();
        try {
            ConnectivityManager cm = c.getSystemService(ConnectivityManager.class);
            if (cm != null) {
                Network net = cm.getActiveNetwork();
                LinkProperties lp = net != null ? cm.getLinkProperties(net) : null;
                if (lp != null) {
                    for (InetAddress addr : lp.getDnsServers()) {
                        if (addr == null || addr.isLoopbackAddress() || addr.isLinkLocalAddress()) continue;
                        if (addr instanceof Inet6Address && ((Inet6Address) addr).getScopeId() != 0) continue;
                        String ip = addr.getHostAddress();
                        if (ip == null) continue;
                        int pct = ip.indexOf('%');
                        if (pct > 0) ip = ip.substring(0, pct);
                        if (!ip.isEmpty() && !servers.contains(ip)) servers.add(ip);
                    }
                }
            }
        } catch (RuntimeException ignored) {
        }
        if (!servers.contains("8.8.8.8")) servers.add("8.8.8.8");
        if (!servers.contains("1.1.1.1")) servers.add("1.1.1.1");

        StringBuilder sb = new StringBuilder();
        for (String ip : servers) sb.append("nameserver ").append(ip).append('\n');
        byte[] content = sb.toString().getBytes(StandardCharsets.UTF_8);

        String[] targets = {
            "private/var/idroid/resolv.conf",
            "private/var/run/resolv.conf",
        };
        for (String rel : targets) {
            File f = new File(root, rel);
            try {
                if (f.isFile() && f.length() == content.length && Arrays.equals(content, readAll(f))) continue;
                mkdir0755(f.getParentFile());
                File fresh = new File(f.getPath() + ".new");
                try (OutputStream out = new FileOutputStream(fresh)) {
                    out.write(content);
                }
                chmod(fresh, 0644);
                if (!fresh.renameTo(f)) fresh.delete();
                else chmod(f, 0644);
            } catch (IOException ignored) {
            }
        }

        File etcDir = new File(root, "private/etc");
        if (etcDir.isDirectory()) {
            File etcResolv = new File(etcDir, "resolv.conf");
            try {
                Os.lstat(etcResolv.getPath());
            } catch (ErrnoException e) {
                try {
                    Os.symlink("../var/run/resolv.conf", etcResolv.getPath());
                } catch (ErrnoException ignored) {
                }
            }
        }
    }

    /**
     * Ensures Managed Preferences disable QuartzCore's deep XR10 framebuffer and AGX 16x16
     * IOSurface / framebuffer compression on both mobile and root domains before launchd boots,
     * even on Data volumes prepared by older builds.
     */
    private static void shallowFramebuffer(File root) {
        String[] rels = {
            "private/var/Managed Preferences/mobile/.GlobalPreferences.plist",
            "private/var/Managed Preferences/root/.GlobalPreferences.plist",
        };
        String plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                + "<plist version=\"1.0\">\n<dict>\n"
                + "\t<key>CAEnableDeepFramebuffer</key>\n\t<false/>\n"
                + "\t<key>CAEnableIOSurfaceCompression</key>\n\t<false/>\n"
                + "\t<key>CAEnableFramebufferCompression</key>\n\t<false/>\n"
                + "</dict>\n</plist>\n";
        for (String rel : rels) {
            File f = new File(root, rel);
            try {
                if (f.exists()) {
                    String s = new String(readAll(f), StandardCharsets.ISO_8859_1);
                    if (s.contains("CAEnableDeepFramebuffer")
                            && s.contains("CAEnableIOSurfaceCompression")
                            && s.contains("CAEnableFramebufferCompression")) {
                        continue;
                    }
                }
                if (!f.getParentFile().isDirectory()) mkdir0755(f.getParentFile());
                File fresh = new File(f.getPath() + ".new");
                try (OutputStream out = new FileOutputStream(fresh)) {
                    out.write(plist.getBytes(StandardCharsets.UTF_8));
                }
                chmod(fresh, 0644);
                if (!fresh.renameTo(f)) throw new IOException("cannot put " + f + " in place");
                chmod(f, 0644);
            } catch (IOException e) {
                Log.w(TAG, "cannot set managed graphics preferences", e);
            }
        }
    }

    private static void mkdir0755(File dir) {
        if (dir == null) return;
        dir.mkdirs();
        chmod(dir, 0755);
    }

    private static void chmod(File f, int mode) {
        try {
            Os.chmod(f.getPath(), mode);
        } catch (ErrnoException ignored) {
        }
    }

    /**
     * Ensures an existing unpacked root has up-to-date IOKit registry.bin, pruned launchd.plist,
     * disabled.plist, and iDroid/Irisin launchd jobs (`fwprep refresh`) so upgrading the APK
     * never requires re-downloading firmware.
     */
    private static void ensureSystemState(Context c, File root, boolean wantInstaller, boolean wantIrisin) {
        File cache = new File(root, "System/Library/xpc/launchd.plist");
        if (!cache.exists()) return;
        File stamp = new File(root, "System/Library/Caches/idroid/.refresh-stamp");
        try {
            boolean stamped = stamp.exists() && REFRESH_STAMP.equals(new String(readAll(stamp), StandardCharsets.UTF_8));
            if (stamped) {
                byte[] all = readAll(cache);
                String text = new String(all, StandardCharsets.ISO_8859_1);
                boolean okInstaller = !wantInstaller || text.contains("dev.idroid.installd");
                boolean okIrisin = !wantIrisin || text.contains("wiki.qaq.irisind");
                if (okInstaller && okIrisin) return;
            }

            File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
            if (!fwprep.exists()) {
                Log.w(TAG, "no fwprep in this build: cannot refresh root");
                return;
            }
            File fwDir = new File(c.getFilesDir(), "firmware");
            Process p = new ProcessBuilder(
                    fwprep.getPath(), "refresh",
                    "-root", root.getPath(),
                    "-firmware", fwDir.getPath())
                    .redirectErrorStream(true)
                    .redirectOutput(new File(root.getParentFile(), "fwprep-refresh.log"))
                    .start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) {
                p.destroy();
                return;
            }
            if (p.exitValue() != 0) {
                Log.w(TAG, "fwprep refresh failed (files/fwprep-refresh.log)");
                return;
            }
            mkdir0755(stamp.getParentFile());
            try (OutputStream out = new FileOutputStream(stamp)) {
                out.write(REFRESH_STAMP.getBytes(StandardCharsets.UTF_8));
            }
        } catch (IOException e) {
            Log.w(TAG, "cannot refresh guest system state", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static boolean isMachO(byte[] b) {
        if (b.length < 4) return false;
        int m = ((b[0] & 0xff) << 24) | ((b[1] & 0xff) << 16) | ((b[2] & 0xff) << 8) | (b[3] & 0xff);
        return m == 0xfeedfacf || m == 0xcffaedfe || m == 0xcafebabe || m == 0xbebafeca;
    }

    private static void mkdirs0755(File dir, File stopAt) {
        if (dir == null || dir.exists()) return;
        mkdirs0755(dir.getParentFile(), stopAt);
        if (dir.mkdir()) chmod(dir, 0755);
    }

    /**
     * The package's files under `prefix` into `to`, where they differ; none: nothing.
     * Enforces 0755 on directories and executables (0644 on data files) so group/other write
     * bits are never set (required by Irisin's ExecutableAdmission / PeerAuthenticator).
     */
    private static int copy(Context c, String prefix, File to) {
        int files = 0;
        try (ZipFile apk = new ZipFile(c.getApplicationInfo().sourceDir)) {
            for (Enumeration<? extends ZipEntry> all = apk.entries(); all.hasMoreElements(); ) {
                ZipEntry e = all.nextElement();
                if (e.isDirectory() || !e.getName().startsWith(prefix)) continue;
                files++;
                if (!to.exists()) mkdirs0755(to, to.getParentFile());
                else chmod(to, 0755);
                File f = new File(to, e.getName().substring(prefix.length()));
                if (!f.getCanonicalPath().startsWith(to.getCanonicalPath() + File.separator)) continue;
                mkdirs0755(f.getParentFile(), to);
                byte[] bytes;
                try (InputStream in = apk.getInputStream(e)) {
                    bytes = readAll(in);
                }
                int mode = isMachO(bytes) ? 0755 : 0644;
                if (f.exists() && f.length() == bytes.length && Arrays.equals(bytes, readAll(f))) {
                    chmod(f, mode);
                    continue;
                }
                File fresh = new File(f.getPath() + ".new");
                try (OutputStream out = new FileOutputStream(fresh)) {
                    out.write(bytes);
                }
                chmod(fresh, mode);
                if (!fresh.renameTo(f)) throw new IOException("cannot put " + f + " in place");
                chmod(f, mode);
            }
        } catch (IOException e) {
            Log.w(TAG, "cannot install " + prefix, e);
            return 0;
        }
        return files;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        for (int n; (n = in.read(buf)) > 0; ) all.write(buf, 0, n);
        return all.toByteArray();
    }

    private static byte[] readAll(File f) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            return readAll(in);
        }
    }
}
