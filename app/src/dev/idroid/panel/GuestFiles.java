// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * This project's own files for iOS/iPadOS's side that the package carries as assets and puts into
 * the root at every boot, so that they are always of the package's build: the speaker's
 * driver (guest/audio, scripts/build-audio.sh), the installer, DNS, and fallback shell daemons,
 * the rootless Procursus bootstrap + Sileo archive (assets/sileo/jb.tar.gz), and the optional
 * camera provider. The app also installs the managed preference for an 8-bit framebuffer.
 */
final class GuestFiles {
    private static final String TAG = "iDroid";

    private GuestFiles() { }

    static void install(Context c, File root) {
        Device device = Device.current(c);
        if (device == Device.MAC) {
            daemonJobs(c, root);
            timeZone(root);
            return;
        }
        if (!device.ios()) {  // the daemons and the driver are built for iOS
            // fwprep's part of an update all the same: its daemon lists and the cache's code
            // patches for a root an older build prepared (iDroid's own jobs it leaves out there).
            daemonJobs(c, root);
            registry(c, root);
            return;
        }
        copy(c, "assets/audio/iDroidAudio.driver/", new File(root, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver"));
        copy(c, "assets/daemons/", new File(root, "usr/libexec"));
        installSileoBootstrap(c, root);
        ensureFallbackShell(root);
        daemonJobs(c, root);
        shallowFramebuffer(root);
        timeZone(root);
        registry(c, root);
        camera(c, root);
    }

    /**
     * Unpacks the bundled Procursus rootless bootstrap (dpkg, apt, coreutils, dash/bash, CLI tools)
     * and Sileo (assets/sileo/jb.tar.gz) into root/private/var/jb, preserving POSIX symlinks,
     * hardlinks, and mode bits. Guarded by a stamp so user-installed packages and APT sources are
     * preserved across boots and APK upgrades.
     */
    private static void installSileoBootstrap(Context c, File root) {
        File jb = new File(root, "private/var/jb");
        File stamp = new File(root, "System/Library/Caches/idroid/.sileo-stamp");
        try (ZipFile apk = new ZipFile(c.getApplicationInfo().sourceDir)) {
            ZipEntry entry = apk.getEntry("assets/sileo/jb.tar.gz");
            if (entry == null) return;
            String want = entry.getCrc() + ":" + entry.getSize() + "\n";
            if (new File(jb, "Applications/Sileo.app/Sileo").exists() && stamp.isFile()) {
                try {
                    String have = new String(readAll(stamp), StandardCharsets.UTF_8);
                    if (want.equals(have)) {
                        ensureSileoRuntimeDirs(root, jb);
                        return;
                    }
                } catch (IOException ignored) {
                }
            }
            if (!jb.isDirectory() && !jb.mkdirs()) {
                Log.w(TAG, "cannot create " + jb);
                return;
            }
            boolean hasUserDpkg = new File(jb, "Library/dpkg/status").isFile();
            try (InputStream raw = apk.getInputStream(entry);
                 GZIPInputStream gz = new GZIPInputStream(new BufferedInputStream(raw, 65536))) {
                extractTar(gz, jb, hasUserDpkg);
            }
            File parent = stamp.getParentFile();
            if (parent != null) parent.mkdirs();
            try (OutputStream out = new FileOutputStream(stamp)) {
                out.write(want.getBytes(StandardCharsets.UTF_8));
            }
            ensureSileoRuntimeDirs(root, jb);
            Log.i(TAG, "installed Sileo and Procursus rootless bootstrap into " + jb);
        } catch (IOException e) {
            Log.w(TAG, "cannot install Sileo bootstrap", e);
        }
    }

    /** POSIX ustar / PAX / GNU-LongName tar extractor preserving symlinks, hardlinks, and modes. */
    private static void extractTar(InputStream in, File destRoot, boolean preserveUserState) throws IOException {
        String rootCanon = destRoot.getCanonicalPath();
        byte[] hdr = new byte[512];
        byte[] buf = new byte[65536];
        String nextPath = null;
        String nextLink = null;
        while (readFully(in, hdr)) {
            if (allZero(hdr)) break;
            String name = tarString(hdr, 0, 100);
            String prefix = tarString(hdr, 345, 155);
            if (!prefix.isEmpty()) name = prefix + "/" + name;
            long mode = tarOctal(hdr, 100, 8);
            long size = tarOctal(hdr, 124, 12);
            byte type = hdr[156];
            String link = tarString(hdr, 157, 100);

            if (type == 'L' || type == 'K') {
                String val = readTarText(in, size);
                if (type == 'L') nextPath = val; else nextLink = val;
                continue;
            }
            if (type == 'x' || type == 'g') {
                String pax = readTarText(in, size);
                if (type == 'x') {
                    String[] parsed = parsePax(pax);
                    if (parsed[0] != null) nextPath = parsed[0];
                    if (parsed[1] != null) nextLink = parsed[1];
                }
                continue;
            }

            if (nextPath != null) { name = nextPath; nextPath = null; }
            if (nextLink != null) { link = nextLink; nextLink = null; }
            while (name.startsWith("./")) name = name.substring(2);
            while (name.startsWith("/")) name = name.substring(1);
            if (name.isEmpty() || name.equals(".")) {
                skipTarPayload(in, size);
                continue;
            }

            File dst = new File(destRoot, name);
            String dstPath = dst.getPath();
            if (name.contains("..") || !dstPath.startsWith(destRoot.getPath() + File.separator)) {
                skipTarPayload(in, size);
                continue;
            }
            boolean isAptOrSileoUserFile = name.equals("etc/apt/sources.list")
                    || name.startsWith("etc/apt/sources.list.d/")
                    || name.startsWith("etc/apt/sileo.list.d/")
                    || name.startsWith("etc/apt/trusted.gpg.d/")
                    || name.startsWith("var/lib/apt/sileolists/")
                    || name.startsWith("var/lib/apt/lists/");
            boolean isDpkgStatus = name.equals("Library/dpkg/status") || name.equals("var/lib/dpkg/status");
            if ((isAptOrSileoUserFile || (preserveUserState && isDpkgStatus)) && dst.exists() && !dst.isDirectory()) {
                skipTarPayload(in, size);
                continue;
            }

            if (type == '5') {
                dst.mkdirs();
                chmod(dst, (int) mode);
                skipTarPayload(in, size);
            } else if (type == '2') {
                File p = dst.getParentFile();
                if (p != null) p.mkdirs();
                deleteIfExists(dst);
                try {
                    Os.symlink(link, dst.getPath());
                } catch (ErrnoException e) {
                    Log.w(TAG, "tar symlink " + name + " -> " + link + ": " + e.getMessage());
                }
                skipTarPayload(in, size);
            } else if (type == '1') {
                String relLink = link;
                while (relLink.startsWith("./")) relLink = relLink.substring(2);
                while (relLink.startsWith("/")) relLink = relLink.substring(1);
                File target = new File(destRoot, relLink);
                File p = dst.getParentFile();
                if (p != null) p.mkdirs();
                deleteIfExists(dst);
                try {
                    if (target.getCanonicalPath().startsWith(rootCanon + File.separator)) {
                        Os.link(target.getPath(), dst.getPath());
                    }
                } catch (ErrnoException | IOException e) {
                    Log.w(TAG, "tar hardlink " + name + " -> " + link + ": " + e.getMessage());
                }
                skipTarPayload(in, size);
            } else if (type == '0' || type == 0) {
                File p = dst.getParentFile();
                if (p != null) p.mkdirs();
                deleteIfExists(dst);
                File tmp = new File(dst.getPath() + ".new");
                try (OutputStream out = new FileOutputStream(tmp)) {
                    long rem = size;
                    while (rem > 0) {
                        int want = (int) Math.min(buf.length, rem);
                        int n = in.read(buf, 0, want);
                        if (n < 0) throw new EOFException("truncated tar entry " + name);
                        out.write(buf, 0, n);
                        rem -= n;
                    }
                }
                chmod(tmp, (int) mode);
                if (!tmp.renameTo(dst)) {
                    tmp.delete();
                    throw new IOException("cannot place " + dst);
                }
                long pad = (512 - (size % 512)) % 512;
                skipExact(in, pad);
            } else {
                skipTarPayload(in, size);
            }
        }
    }

    private static void deleteIfExists(File f) {
        try {
            Files.deleteIfExists(f.toPath());
        } catch (IOException ignored) {
        }
    }

    private static void chmod(File f, int mode) {
        if (mode <= 0) return;
        try {
            Os.chmod(f.getPath(), mode & 07777);
        } catch (ErrnoException e) {
            try {
                Os.chmod(f.getPath(), mode & 0777);
            } catch (ErrnoException ignored) {
            }
        }
    }

    private static boolean readFully(InputStream in, byte[] dst) throws IOException {
        int off = 0;
        while (off < dst.length) {
            int n = in.read(dst, off, dst.length - off);
            if (n < 0) return off > 0;
            off += n;
        }
        return true;
    }

    private static boolean allZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }

    private static String tarString(byte[] b, int off, int len) {
        int end = off;
        while (end < off + len && b[end] != 0) end++;
        return new String(b, off, end - off, StandardCharsets.UTF_8);
    }

    private static long tarOctal(byte[] b, int off, int len) {
        if ((b[off] & 0x80) != 0) {
            long v = b[off] & 0x7f;
            for (int i = 1; i < len; i++) v = (v << 8) | (b[off + i] & 0xff);
            return v;
        }
        long v = 0;
        int end = off + len;
        while (off < end && (b[off] == ' ' || b[off] == 0)) off++;
        while (off < end && b[off] >= '0' && b[off] <= '7') {
            v = (v << 3) + (b[off] - '0');
            off++;
        }
        return v;
    }

    private static String readTarText(InputStream in, long size) throws IOException {
        byte[] data = new byte[(int) Math.min(size, 65536)];
        if (data.length > 0 && !readFully(in, data)) throw new EOFException("truncated tar metadata");
        if (size > data.length) skipExact(in, size - data.length);
        long pad = (512 - (size % 512)) % 512;
        skipExact(in, pad);
        int end = data.length;
        while (end > 0 && (data[end - 1] == 0 || data[end - 1] == '\n')) end--;
        return new String(data, 0, end, StandardCharsets.UTF_8);
    }

    private static String[] parsePax(String pax) {
        String path = null, link = null;
        int i = 0, n = pax.length();
        while (i < n) {
            int sp = pax.indexOf(' ', i);
            if (sp < 0) break;
            int len;
            try {
                len = Integer.parseInt(pax.substring(i, sp));
            } catch (NumberFormatException e) {
                break;
            }
            if (len <= 0 || i + len > n) break;
            String rec = pax.substring(sp + 1, i + len);
            if (rec.endsWith("\n")) rec = rec.substring(0, rec.length() - 1);
            int eq = rec.indexOf('=');
            if (eq > 0) {
                String k = rec.substring(0, eq), v = rec.substring(eq + 1);
                if ("path".equals(k)) path = v;
                else if ("linkpath".equals(k)) link = v;
            }
            i += len;
        }
        return new String[] {path, link};
    }

    private static void skipTarPayload(InputStream in, long size) throws IOException {
        if (size <= 0) return;
        long total = size + ((512 - (size % 512)) % 512);
        skipExact(in, total);
    }

    private static void skipExact(InputStream in, long n) throws IOException {
        byte[] tmp = new byte[4096];
        while (n > 0) {
            long s = in.skip(n);
            if (s > 0) {
                n -= s;
            } else {
                int r = in.read(tmp, 0, (int) Math.min(tmp.length, n));
                if (r < 0) throw new EOFException("unexpected EOF while skipping tar data");
                n -= r;
            }
        }
    }


    /**
     * Ensures Sileo / APT / dpkg runtime directories exist and are writable by mobile (uid 501),
     * fixes legacy procursus.sources suite lines, and updates any container-installed Sileo
     * giveMeRoot binary to a direct exec wrapper.
     */
    private static void ensureSileoRuntimeDirs(File root, File jb) {
        String[] dirs = {
            "var/lib/apt",
            "var/lib/apt/lists",
            "var/lib/apt/lists/partial",
            "var/lib/apt/sileolists",
            "var/lib/apt/sileolists/partial",
            "var/cache/apt",
            "var/cache/apt/archives",
            "var/cache/apt/archives/partial",
            "var/log/apt",
            "etc/apt/sources.list.d",
            "Library/dpkg",
            "Library/dpkg/info",
            "Library/dpkg/updates",
            "Library/dpkg/triggers",
            "tmp",
        };
        for (String rel : dirs) {
            File dir = new File(jb, rel);
            dir.mkdirs();
            try {
                Os.chmod(dir.getPath(), 0777);
            } catch (Exception ignored) {
            }
        }
        // Sileo 2.5.1 checks /var/jb/.installed_dopamine to classify the bootstrap as Procursus
        // rootless; without it, mv/cp/rm/ln/mkdir/chmod resolve to nonexistent /bin/* paths.
        File marker = new File(jb, ".installed_dopamine");
        if (!marker.exists()) {
            try {
                marker.createNewFile();
                Os.chmod(marker.getPath(), 0644);
            } catch (Exception ignored) {
            }
        }
        File procursus = new File(jb, "etc/apt/sources.list.d/procursus.sources");
        if (procursus.isFile()) {
            try {
                String txt = new String(readAll(procursus), StandardCharsets.UTF_8);
                if (txt.contains("Suites: iphoneos-arm64/1900")) {
                    txt = txt.replace("Suites: iphoneos-arm64/1900", "Suites: 1900");
                    try (OutputStream out = new FileOutputStream(procursus)) {
                        out.write(txt.getBytes(StandardCharsets.UTF_8));
                    }
                }
            } catch (IOException ignored) {
            }
        }
        File sourcesDir = new File(jb, "etc/apt/sources.list.d");
        File[] sourceFiles = sourcesDir.listFiles();
        if (sourceFiles != null) {
            for (File sf : sourceFiles) {
                if (sf.isFile()) {
                    try { Os.chmod(sf.getPath(), 0666); } catch (Exception ignored) {}
                }
            }
        }
        ensureSileoVirtualPackages(new File(jb, "Library/dpkg/status"));
        byte[] wrapper = "#!/var/jb/bin/sh\nexport PATH=\"/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:$PATH\"\nexec \"$@\"\n".getBytes(StandardCharsets.UTF_8);
        File jbGmr = new File(jb, "Applications/Sileo.app/giveMeRoot");
        writeGiveMeRootWrapper(jbGmr, wrapper);
        File appsDir = new File(root, "private/var/containers/Bundle/Application");
        File[] containers = appsDir.listFiles();
        if (containers != null) {
            for (File cDir : containers) {
                File gmr = new File(cDir, "Sileo.app/giveMeRoot");
                if (gmr.exists()) writeGiveMeRootWrapper(gmr, wrapper);
            }
        }
    }

    private static void ensureSileoVirtualPackages(File statusFile) {
        if (!statusFile.isFile()) return;
        try {
            String txt = new String(readAll(statusFile), StandardCharsets.UTF_8);
            String[][] pkgs = {
                {"firmware", "27.2.1", "Virtual iOS firmware version package"},
                {"cy+os.ios", "27.2.1", "Virtual iOS operating system package"},
                {"cy+cpu.arm64", "0", "Virtual arm64 CPU architecture package"},
                {"org.swift.libswift", "5.0", "Virtual Swift runtime package"},
                {"libkrw0-plugin", "1.0", "Virtual libkrw plugin placeholder"},
            };
            StringBuilder add = new StringBuilder();
            for (String[] pkg : pkgs) {
                if (!txt.contains("Package: " + pkg[0] + "\n")) {
                    add.append("\nPackage: ").append(pkg[0])
                       .append("\nStatus: install ok installed\nPriority: required\nSection: System\nMaintainer: iDroid\nArchitecture: iphoneos-arm64\nVersion: ")
                       .append(pkg[1])
                       .append("\nDescription: ").append(pkg[2]).append("\n");
                }
            }
            if (add.length() > 0) {
                try (OutputStream out = new FileOutputStream(statusFile, true)) {
                    out.write(add.toString().getBytes(StandardCharsets.UTF_8));
                }
            }
        } catch (IOException ignored) {
        }
    }

    private static void writeGiveMeRootWrapper(File file, byte[] wrapper) {
        if (!file.getParentFile().isDirectory()) return;
        try {
            if (file.isFile() && file.length() == wrapper.length) {
                byte[] existing = readAll(file);
                if (Arrays.equals(existing, wrapper)) return;
            }
            try (OutputStream out = new FileOutputStream(file)) {
                out.write(wrapper);
            }
            Os.chmod(file.getPath(), 0755);
        } catch (Exception ignored) {
        }
    }

    private static void ensureFallbackShell(File root) {
        File helper = new File(root, "usr/libexec/idroid-sh");
        if (!helper.exists()) return;
        chmod(helper, 0755);
        File jbBin = new File(root, "private/var/jb/bin");
        jbBin.mkdirs();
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
        // dpkg maintainer scripts and generic POSIX scripts often invoke #!/bin/sh.
        File rootBin = new File(root, "bin");
        rootBin.mkdirs();
        File binSh = new File(rootBin, "sh");
        if (!Files.exists(binSh.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            try {
                Os.symlink("/var/jb/bin/sh", binSh.getPath());
            } catch (ErrnoException e) {
                Log.w(TAG, "cannot link /bin/sh", e);
            }
        }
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
                out.write(lenses.toString().getBytes(StandardCharsets.UTF_8));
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
            if (target.equals(Os.readlink(link.getPath()))) return;
        } catch (ErrnoException e) {
            // No link yet, or not a link: made below.
        }
        try {
            File fresh = new File(link.getPath() + ".new");
            fresh.delete();
            link.getParentFile().mkdirs();
            Os.symlink(target, fresh.getPath());
            Os.rename(fresh.getPath(), link.getPath());
        } catch (ErrnoException e) {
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
        File tree = new File(FirmwareDownload.dir(c), Device.current(c).deviceTree());
        java.util.List<String> cmd = new java.util.ArrayList<>(
                Arrays.asList(fwprep.getPath(), "registry", "-root", root.getPath()));
        if (tree.exists()) cmd.add(tree.getPath());
        try {
            Process p = new ProcessBuilder(cmd)
                    .redirectErrorStream(true)
                    .redirectOutput(new File(root.getParentFile(), "fwprep-registry.log"))
                    .start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) p.destroy();
            else if (p.exitValue() != 0) Log.w(TAG, "fwprep registry failed (files/fwprep-registry.log)");
        } catch (IOException e) {
            Log.w(TAG, "cannot make the registry again", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Core Animation composites into an 8-bit framebuffer: a managed preference of the user,
     * CAEnableDeepFramebuffer false, which `fwprep data` writes into a Data volume it makes, and
     * this into one made before.
     */
    private static void shallowFramebuffer(File root) {
        File f = new File(root, "private/var/Managed Preferences/mobile/.GlobalPreferences.plist");
        String key = "CAEnableDeepFramebuffer";
        try {
            if (f.exists() && new String(readAll(f), StandardCharsets.ISO_8859_1).contains(key)) return;
            if (!f.getParentFile().isDirectory() && !f.getParentFile().mkdirs()) throw new IOException("no " + f.getParent());
            String plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                    + "<plist version=\"1.0\">\n<dict>\n\t<key>" + key + "</key>\n\t<false/>\n</dict>\n</plist>\n";
            File fresh = new File(f.getPath() + ".new");
            try (OutputStream out = new FileOutputStream(fresh)) {
                out.write(plist.getBytes(StandardCharsets.UTF_8));
            }
            fresh.setReadable(true, false);
            if (!fresh.renameTo(f)) throw new IOException("cannot put " + f + " in place");
        } catch (IOException e) {
            Log.w(TAG, "cannot set the framebuffer's depth", e);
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

    /**
     * The package's files under `prefix` into `to`, where they differ; none: nothing.
     * Returns how many files the package has there (0 also when it cannot be read).
     */
    static int copy(Context c, String prefix, File to) {
        int files = 0;
        try (ZipFile apk = new ZipFile(c.getApplicationInfo().sourceDir)) {
            for (Enumeration<? extends ZipEntry> all = apk.entries(); all.hasMoreElements(); ) {
                ZipEntry e = all.nextElement();
                if (e.isDirectory() || !e.getName().startsWith(prefix)) continue;
                files++;
                File f = new File(to, e.getName().substring(prefix.length()));
                if (!f.getCanonicalPath().startsWith(to.getCanonicalPath() + File.separator)) continue;
                f.getParentFile().mkdirs();
                byte[] bytes;
                try (InputStream in = apk.getInputStream(e)) {
                    bytes = readAll(in);
                }
                if (f.exists() && f.length() == bytes.length && Arrays.equals(bytes, readAll(f))) continue;
                // A new file, not the old one written over: a process that has it mapped keeps its own.
                File fresh = new File(f.getPath() + ".new");
                try (OutputStream out = new FileOutputStream(fresh)) {
                    out.write(bytes);
                }
                if (!fresh.renameTo(f)) throw new IOException("cannot put " + f + " in place");
                f.setExecutable(true, false);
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
