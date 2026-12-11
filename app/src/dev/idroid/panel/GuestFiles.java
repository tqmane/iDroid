// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * This project's own files for iOS's side that the package carries as assets and puts into
 * the root at every boot, so that they are always of the package's build: the speaker's
 * driver (guest/audio, scripts/build-audio.sh), the installer and DNS daemons, the
 * optional camera provider, and the rootless Procursus bootstrap with Sileo
 * (assets/bootstrap/var/jb). The app also installs the managed preference for an 8-bit
 * framebuffer.
 */
final class GuestFiles {
    private static final String TAG = "iDroid";
    private static final String REFRESH_STAMP = "refresh-v9\n";

    private GuestFiles() { }

    static void install(Context c, File root) {
        if (Device.current(c) != Device.PHONE) {  // the daemons and the driver are built for iOS
            // fwprep's part of an update all the same: its daemon lists and the cache's code
            // patches for a root an older build prepared (iDroid's own jobs it leaves out there).
            daemonJobs(c, root);
            registry(c, root);
            return;
        }
        copy(c, "assets/audio/iDroidAudio.driver/", new File(root, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver"));
        copy(c, "assets/daemons/", new File(root, "usr/libexec"));
        daemonJobs(c, root);

        String apkStamp = Kernel.apkBinaryStamp(c);
        File bootstrapStamp = new File(root, "System/Library/Caches/idroid/.bootstrap-stamp");
        File dpkgBin = new File(root, "private/var/jb/usr/bin/dpkg");
        boolean skipBootstrapCopy = false;
        if (dpkgBin.exists() && bootstrapStamp.exists()) {
            try {
                String have = new String(readAll(bootstrapStamp), StandardCharsets.UTF_8);
                if (apkStamp.equals(have)) {
                    skipBootstrapCopy = true;
                }
            } catch (IOException ignored) {
            }
        }
        if (!skipBootstrapCopy) {
            if (copy(c, "assets/bootstrap/var/jb/", new File(root, "private/var/jb")) > 0) {
                try {
                    mkdir0755(bootstrapStamp.getParentFile());
                    try (OutputStream out = new FileOutputStream(bootstrapStamp)) {
                        out.write(apkStamp.getBytes(StandardCharsets.UTF_8));
                    }
                } catch (IOException ignored) {
                }
            }
        }
        removeLegacyIrisin(root);

        ensureFallbackShell(root);
        ensureBootstrapRuntimeDirs(root);
        cleanStaleRunSockets(root);
        shallowFramebuffer(root);
        timeZone(root);
        registry(c, root);
        camera(c, root);
    }

    private static void camera(Context c, File root) {
        File staging = new File(c.getFilesDir(), "camera-provider");
        if (copy(c, "assets/camera/", staging) == 0) return;
        try {
            org.json.JSONObject lenses = CameraLink.capabilities(c);
            File inventory = new File(c.getFilesDir(), "camera-capabilities.json");
            android.util.AtomicFile file = new android.util.AtomicFile(inventory);
            FileOutputStream out = file.startWrite();
            try {
                out.write(lenses.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                file.finishWrite(out);
            } catch (IOException e) {
                file.failWrite(out);
                throw e;
            }
            if (lenses.length() == 0) return;
            File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
            Process p = new ProcessBuilder(fwprep.getPath(), "camera", root.getPath(),
                    new File(staging, "ISP.mediacapture").getPath(), inventory.getPath())
                    .redirectErrorStream(true)
                    .redirectOutput(new File(c.getFilesDir(), "fwprep-camera.log")).start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) {
                p.destroyForcibly();
                Log.w(TAG, "Camera preparation timed out");
            } else if (p.exitValue() != 0) Log.w(TAG, "Camera preparation failed (files/fwprep-camera.log)");
        } catch (IOException | android.hardware.camera2.CameraAccessException | org.json.JSONException | SecurityException e) {
            Log.w(TAG, "Cannot prepare camera", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * iOS's time zone, Android's: /var/db/timezone/localtime names the zone, as the firmware's
     * own Settings writes it (a link into /var/db/timezone/zoneinfo, which tzinit points at the
     * system's zone data). `fwprep data` makes a Data volume with UTC there; without this the
     * status bar's clock is the phone's less its offset from UTC. Set at every boot, so that a
     * zone Android changed to while iOS was off holds at the next. A zone the firmware's data
     * does not have leaves the link as it is.
     */
    private static void timeZone(File root) {
        String zone = java.util.TimeZone.getDefault().getID();
        if (!zone.matches("[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*")) return;
        if (!new File(root, "usr/share/zoneinfo.default/" + zone).isFile()) {
            Log.w(TAG, "iOS's zone data has no " + zone + ": its time zone stays as it is");
            return;
        }
        File link = new File(root, "private/var/db/timezone/localtime");
        String target = "/var/db/timezone/zoneinfo/" + zone;
        try {
            if (target.equals(android.system.Os.readlink(link.getPath()))) return;
        } catch (android.system.ErrnoException e) {
            // No link yet, or not a link: made below.
        }
        try {
            File fresh = new File(link.getPath() + ".new");
            fresh.delete();
            link.getParentFile().mkdirs();
            android.system.Os.symlink(target, fresh.getPath());
            android.system.Os.rename(fresh.getPath(), link.getPath());
        } catch (android.system.ErrnoException e) {
            Log.w(TAG, "cannot set iOS's time zone", e);
        }
    }

    /**
     * The IOKit registry of this build's fwprep: `fwprep registry -root` makes it again when an
     * older one made it, from the device tree the root keeps, or, in a root installed before
     * it kept one, from the download's or by updating the existing registry in place.
     */
    private static void registry(Context c, File root) {
        File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
        if (!fwprep.exists()) return;
        File tree = new File(FirmwareDownload.dir(c), new File(DeviceConfig.DEVICE_TREE).getName());
        List<String> cmd = new ArrayList<>(
                Arrays.asList(fwprep.getPath(), "registry", "-root", root.getPath()));
        if (tree.exists()) cmd.add(tree.getPath());
        try {
            Process p = new ProcessBuilder(cmd)
                    .redirectErrorStream(true)
                    .redirectOutput(new File(root.getParentFile(), "fwprep-registry.log"))
                    .start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) {
                p.destroy();
                Log.w(TAG, "fwprep registry timed out");
            } else {
                Log.i(TAG, "fwprep registry exit=" + p.exitValue());
                if (p.exitValue() != 0) Log.w(TAG, "fwprep registry failed (files/fwprep-registry.log)");
            }
        } catch (IOException e) {
            Log.w(TAG, "cannot make the registry again", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void ensureFallbackShell(File root) {
        File helper = new File(root, "usr/libexec/idroid-sh");
        if (!helper.exists()) return;
        chmod(helper, 0755);
        File jbBin = new File(root, "private/var/jb/bin");
        mkdir0755(jbBin);
        for (String name : new String[] {"sh", "bash"}) {
            File dst = new File(jbBin, name);
            if (!Files.exists(dst.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Os.symlink("/usr/libexec/idroid-sh", dst.getPath());
                } catch (ErrnoException e) {
                    Log.w(TAG, "cannot link fallback shell " + dst, e);
                }
            }
        }
        File jbUsrBin = new File(root, "private/var/jb/usr/bin");
        mkdir0755(jbUsrBin);
        File usrSh = new File(jbUsrBin, "sh");
        if (!Files.exists(usrSh.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            try {
                Os.symlink("/usr/libexec/idroid-sh", usrSh.getPath());
            } catch (ErrnoException e) {
                Log.w(TAG, "cannot link fallback shell " + usrSh, e);
            }
        }
    }


    private static void deleteTree(File file) {
        if (!file.exists()) return;
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) deleteTree(child);
        }
        if (!file.delete()) Log.w(TAG, "cannot delete " + file);
    }

    private static void removeLegacyIrisin(File root) {
        deleteTree(new File(root, "private/var/jb/Applications/irisin.app"));
        for (String path : new String[] {
                "private/var/jb/usr/libexec/irisind",
                "private/var/jb/usr/libexec/irisin-install",
                "private/var/jb/usr/bin/irisin-cli",
                "private/var/jb/Library/LaunchDaemons/wiki.qaq.irisind.plist"}) {
            File file = new File(root, path);
            if (file.exists() && !file.delete()) Log.w(TAG, "cannot delete " + file);
        }
        deleteTree(new File(root, "private/var/mobile/Documents/wiki.qaq.irisin"));
    }

    /**
     * Ensures the rootless dpkg database and temp directories exist with safe permissions
     * so dpkg, apt and Sileo can install packages on fresh or upgraded roots.
     */
    private static void ensureBootstrapRuntimeDirs(File root) {
        if (!new File(root, "private/var/jb/usr/bin/dpkg").exists()) return;
        File dpkg = new File(root, "private/var/jb/Library/dpkg");
        mkdir0755(dpkg);
        mkdir0755(new File(dpkg, "updates"));
        mkdir0755(new File(dpkg, "info"));
        mkdir0755(new File(dpkg, "triggers"));
        mkdir0755(new File(root, "private/var/jb/tmp"));
        mkdir0755(new File(root, "private/var/jb/var/lib/apt/lists/partial"));
        mkdir0755(new File(root, "private/var/jb/var/lib/apt/mirrors/partial"));
        mkdir0755(new File(root, "private/var/jb/var/cache/apt/archives/partial"));
        mkdir0755(new File(root, "private/var/jb/var/log/apt"));
        File procursusStamp = new File(root, "private/var/jb/.procursus_strapped");
        try {
            if (!procursusStamp.exists() && procursusStamp.createNewFile()) chmod(procursusStamp, 0644);
        } catch (IOException e) {
            Log.w(TAG, "cannot create Procursus bootstrap marker", e);
        }
        File status = new File(dpkg, "status");
        try {
            if (!status.exists() && status.createNewFile()) chmod(status, 0644);
            String have = status.isFile() ? new String(readAll(status), StandardCharsets.UTF_8) : "";
            if (!have.matches("(?ms).*^Package: firmware$.*")) {
                String record = "Package: firmware\n"
                        + "Essential: yes\n"
                        + "Status: install ok installed\n"
                        + "Priority: required\n"
                        + "Section: System\n"
                        + "Installed-Size: 0\n"
                        + "Maintainer: iDroid\n"
                        + "Architecture: iphoneos-arm64\n"
                        + "Version: " + DeviceConfig.VERSION + "\n"
                        + "Description: virtual package standing for iOS\n\n";
                String separator = have.isEmpty() || have.endsWith("\n\n") ? "" : have.endsWith("\n") ? "\n" : "\n\n";
                File fresh = new File(status.getPath() + ".new");
                try (OutputStream out = new FileOutputStream(fresh)) {
                    out.write((have + separator + record).getBytes(StandardCharsets.UTF_8));
                }
                chmod(fresh, 0644);
                if (!fresh.renameTo(status)) throw new IOException("cannot put " + status + " in place");
            }
        } catch (IOException e) {
            Log.w(TAG, "cannot create dpkg firmware record", e);
        }
    }

    /**
     * fwprep owns the job cache, which a firmware install replaces: `fwprep job` decides what
     * a root needs (an older prune version, a missing stamp, iDroid's jobs, the guest daemons
     * present) and changes nothing where it is current, so it runs before every boot.
     */
    private static void daemonJobs(Context c, File root) {
        if (!new File(root, "System/Library/xpc/launchd.plist").exists()) return;
        try {
            File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
            if (!fwprep.exists()) {
                Log.w(TAG, "no fwprep in this build: cannot register guest daemons");
                return;
            }
            Process p = new ProcessBuilder(fwprep.getPath(), "job", "-root", root.getPath())
                    .redirectErrorStream(true)
                    .redirectOutput(new File(root.getParentFile(), "fwprep-job.log"))
                    .start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) p.destroy();
            else if (p.exitValue() != 0) Log.w(TAG, "fwprep job failed (files/fwprep-job.log)");
        } catch (IOException e) {
            Log.w(TAG, "cannot register guest daemons", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void cleanStaleRunSockets(File root) {
        File runDir = new File(root, "private/var/run");
        if (runDir.isDirectory()) {
            String[] names = {"syslog", "mDNSResponder", "vpncontrol.sock", "lockdown.sock", "resolv.conf"};
            for (String name : names) {
                File f = new File(runDir, name);
                if (f.exists() && !f.isDirectory()) f.delete();
            }
        }
        File oldResolv = new File(root, "private/var/idroid/resolv.conf");
        if (oldResolv.isFile()) oldResolv.delete();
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
     * disabled.plist, and iDroid/DNS/Irisin launchd jobs (`fwprep refresh`) so upgrading the APK
     * never requires re-downloading firmware.
     */
    private static void ensureSystemState(Context c, File root) {
        File cache = new File(root, "System/Library/xpc/launchd.plist");
        if (!cache.exists()) return;
        File stamp = new File(root, "System/Library/Caches/idroid/.refresh-stamp");
        boolean wantInstaller = new File(root, "usr/libexec/idroid-installd").exists();
        boolean wantDns = new File(root, "usr/libexec/idroid-dns").exists();
        boolean wantIrisin = new File(root, "private/var/jb/usr/libexec/irisind").exists();
        try {
            boolean stamped = stamp.exists() && REFRESH_STAMP.equals(new String(readAll(stamp), StandardCharsets.UTF_8));
            if (stamped) {
                byte[] all = readAll(cache);
                String jobs = new String(all, StandardCharsets.ISO_8859_1);
                boolean okInstaller = !wantInstaller || jobs.contains("dev.idroid.installd");
                boolean okDns = jobs.contains("dev.idroid.dns") == wantDns;
                boolean okIrisin = !wantIrisin
                        || jobs.contains("/System/Library/LaunchDaemons/wiki.qaq.irisind.plist");
                if (okInstaller && okDns && okIrisin) return;
            }

            File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
            if (!fwprep.exists()) {
                Log.w(TAG, "no fwprep in this build: cannot refresh root");
                return;
            }
            File fwDir = FirmwareDownload.dir(c);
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
            Log.i(TAG, "fwprep refresh exit=" + p.exitValue());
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
     * bits are never set (required for executables and maintainer scripts).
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
                String assetName = e.getName().substring(prefix.length());
                if ("Library/dpkg/status".equals(assetName) && f.exists()) continue;
                boolean toolPath = assetName.contains("/bin/") || assetName.contains("/sbin/") || assetName.contains("/libexec/")
                        || assetName.matches(".*\\.(preinst|postinst|prerm|postrm)");
                int mode = isMachO(bytes) || toolPath ? 0755 : 0644;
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
