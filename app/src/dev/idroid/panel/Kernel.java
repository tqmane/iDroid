// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * iOS on this device: ikernel (the native library libikernel.so of this package, an
 * executable) running the firmware in the app's data directory, launchd first. Its
 * processes are children of the app's process and share its identity and sandbox. So is
 * the GPU's host (Gpu), started before them where the device has a GPU for it.
 */
final class Kernel {
    private static final String TAG = "iDroid";
    private static Process process;  // the first ikernel process (launchd), if this app process started it
    private static volatile long lastBootUptimeMs;
    private static final AtomicInteger tailGeneration = new AtomicInteger();
    private static volatile boolean tailersActive;

    enum State { NO_FIRMWARE, RUNNING, FAILED }

    enum BootStage { STARTING, GRAPHICS, SPRINGBOARD, HOME_SCREEN }

    private Kernel() { }

    static File home(Context c) {
        return c.getFilesDir();
    }

    /** Is the firmware's root file system in place (scripts/demo.sh puts it there)? */
    static boolean hasFirmware(Context c) {
        return new File(home(c), "root/sbin/launchd").exists();
    }

    /** Stamp identifying the installed APK binary so upgrades trigger asset & daemon refreshes. */
    static String apkBinaryStamp(Context c) {
        long updated = 0;
        long version = 0;
        try {
            PackageInfo pi = c.getPackageManager().getPackageInfo(c.getPackageName(), 0);
            updated = pi.lastUpdateTime;
            version = pi.getLongVersionCode();
        } catch (Exception ignored) {
        }
        long apkMtime = new File(c.getApplicationInfo().sourceDir).lastModified();
        return updated + ":" + version + ":" + apkMtime;
    }

    private static String bootConfigStamp(Context c) {
        return apkBinaryStamp(c) + ":" + (Gpu.isDisabledByFile(c) ? "cpu" : "gpu");
    }

    /** Whether any ikernel guest process is currently alive in this app's sandbox. */
    static synchronized boolean isRunning() {
        if (process != null && process.isAlive()) return true;
        return hasGuestProcesses();
    }

    static boolean hasGuestProcesses() {
        File[] entries = new File("/proc").listFiles();
        if (entries == null) return false;
        int self = android.os.Process.myPid();
        for (File e : entries) {
            int pid;
            try {
                pid = Integer.parseInt(e.getName());
            } catch (NumberFormatException x) {
                continue;
            }
            if (pid == self) continue;
            try {
                String exe = Os.readlink("/proc/" + pid + "/exe");
                if (exe.endsWith("/libikernel.so")) return true;
            } catch (ErrnoException ignored) {
            }
        }
        return false;
    }

    static boolean isGpuHostAlive() {
        File[] entries = new File("/proc").listFiles();
        if (entries == null) return false;
        int self = android.os.Process.myPid();
        for (File e : entries) {
            int pid;
            try {
                pid = Integer.parseInt(e.getName());
            } catch (NumberFormatException x) {
                continue;
            }
            if (pid == self) continue;
            try {
                String exe = Os.readlink("/proc/" + pid + "/exe");
                if (exe.endsWith("/libgpuhost.so")) return true;
            } catch (ErrnoException ignored) {
            }
        }
        return false;
    }

    /** Inspects live guest processes in /proc to report the current iOS boot milestone. */
    static BootStage bootStage() {
        File[] entries = new File("/proc").listFiles();
        if (entries == null) return BootStage.STARTING;
        int self = android.os.Process.myPid();
        boolean hasBackboard = false;
        boolean hasSpringBoard = false;
        for (File e : entries) {
            int pid;
            try {
                pid = Integer.parseInt(e.getName());
            } catch (NumberFormatException x) {
                continue;
            }
            if (pid == self) continue;
            try {
                String exe = Os.readlink("/proc/" + pid + "/exe");
                if (!exe.endsWith("/libikernel.so")) continue;
                String cmd = readProcCmdline(pid);
                if (cmd.contains("PosterBoard.app/PosterBoard")) return BootStage.HOME_SCREEN;
                if (cmd.contains("SpringBoard.app/SpringBoard")) hasSpringBoard = true;
                else if (cmd.contains("/usr/libexec/backboardd")) hasBackboard = true;
            } catch (ErrnoException ignored) {
            }
        }
        if (hasSpringBoard) return BootStage.SPRINGBOARD;
        if (hasBackboard) return BootStage.GRAPHICS;
        return BootStage.STARTING;
    }

    static long bootElapsedSeconds() {
        long at = lastBootUptimeMs;
        if (at == 0) return 0;
        return Math.max(0L, (SystemClock.uptimeMillis() - at) / 1000L);
    }

    private static String readProcCmdline(int pid) {
        try (FileInputStream in = new FileInputStream("/proc/" + pid + "/cmdline")) {
            byte[] buf = new byte[512];
            int n = in.read(buf);
            if (n <= 0) return "";
            for (int i = 0; i < n; i++) if (buf[i] == 0) buf[i] = ' ';
            return new String(buf, 0, n, StandardCharsets.ISO_8859_1);
        } catch (IOException e) {
            return "";
        }
    }

    /**
     * Boots iOS unless it is running already from the current APK build and render mode.
     * If the APK was upgraded or the GPU/CPU switch changed while an older guest was running,
     * restarts cleanly so the new binaries, Metal bundle, and launchd pruning take effect.
     */
    static synchronized State boot(Context c) {
        if (!hasFirmware(c)) return State.NO_FIRMWARE;
        File home = home(c);
        File stampFile = new File(home, ".booted-apk-stamp");
        String wantStamp = bootConfigStamp(c);
        String haveStamp = readText(stampFile);
        if (!wantStamp.equals(haveStamp) && ((process != null && process.isAlive()) || panelAnswers() || hasGuestProcesses())) {
            Log.i(TAG, "APK or render mode changed (" + haveStamp + " -> " + wantStamp + "): restarting guest");
            killAll();
            process = null;
        }
        if ((process != null && process.isAlive()) || panelAnswers()) {
            if (lastBootUptimeMs == 0) lastBootUptimeMs = SystemClock.uptimeMillis();
            ensureLogTailers(home, false);
            return State.RUNNING;
        }
        killAll();  // what is left of a boot that no longer serves the panel
        HomeReady.forget(c);  // the new system says again when its Home Screen is up
        String ikernel = c.getApplicationInfo().nativeLibraryDir + "/libikernel.so";
        java.util.List<String> cmd = new java.util.ArrayList<>();
        cmd.add(ikernel);
        cmd.add("--root");
        cmd.add(new File(home, "root").getPath());
        cmd.add("--battery-socket");
        cmd.add(BatteryLink.socketPath(c).getPath());
        GuestFiles.install(c, new File(home, "root"));  // the speaker's driver, installer/DNS daemons, Irisin, an 8-bit framebuffer
        File ikernelLog = new File(home, "ikernel.log");
        ikernelLog.delete();
        java.util.List<String> gpu = Gpu.start(c, home);  // hardware rendering, where the GPU's host starts
        cmd.addAll(gpu);
        if (gpu.isEmpty()) {
            // Drawn on the CPU, going Home from an app can abort backboardd ("found !=
            // slist->end ()", push_surface, ogl-context.cpp, under
            // CA::OGL::AsynchronousNode::retain_surface), and SpringBoard starts again. It
            // depends on timing: a Pixel 6 whose shared cache traps on few PAC instructions
            // aborts every time, the same phone kept busy does not. Without Core Animation's
            // asynchronous layers the path is not taken. Like the GPU's options this is a
            // --guest-env: one of ikernel's 16, not given to the programs --only leaves out,
            // and replaced by a later one of the same name in ikernel.args.
            cmd.add("--guest-env");
            cmd.add("CA_DISABLE_ASYNCHRONOUS=1");
        }
        cmd.addAll(lines(new File(home, "ikernel.args")));
        java.util.List<String> program = lines(new File(home, "ikernel.run"));
        if (program.isEmpty()) cmd.add("/sbin/launchd"); else cmd.addAll(program);
        try {
            process = new ProcessBuilder(cmd)
                    .directory(home)
                    .redirectErrorStream(true)
                    .redirectOutput(ikernelLog)
                    .start();
            lastBootUptimeMs = SystemClock.uptimeMillis();
            writeText(stampFile, wantStamp);
            ensureLogTailers(home, true);
            Log.i(TAG, "booted: " + ikernel + " (mode=" + (isGpuHostAlive() ? "gpu" : "cpu") + ")");
            return State.RUNNING;
        } catch (IOException e) {
            Log.e(TAG, "cannot start ikernel", e);
            return State.FAILED;
        }
    }

    /** Forces a clean guest restart (used when switching between GPU and CPU rendering). */
    static synchronized State restart(Context c) {
        killAll();
        process = null;
        lastBootUptimeMs = 0;
        return boot(c);
    }

    /**
     * Mirrors files/gpu-host.log and files/ikernel.log into Android's logcat so user-captured
     * LogFox logs always contain Vulkan capability lines, pipeline refusals, and guest crashes.
     */
    private static synchronized void ensureLogTailers(File home, boolean freshBoot) {
        if (tailersActive && !freshBoot) return;
        int gen = tailGeneration.incrementAndGet();
        tailersActive = true;
        startTailer(new File(home, "gpu-host.log"), "iDroid-gpu", freshBoot, gen);
        startTailer(new File(home, "ikernel.log"), "iDroid-kernel", freshBoot, gen);
    }

    private static void startTailer(File file, String logTag, boolean fromStart, int gen) {
        Thread t = new Thread(() -> {
            long offset = fromStart ? 0L : (file.exists() ? Math.max(0L, file.length() - 8192L) : 0L);
            ByteArrayOutputStream lineBuf = new ByteArrayOutputStream(256);
            byte[] chunk = new byte[8192];
            long windowStartMs = SystemClock.uptimeMillis();
            int linesInWindow = 0;
            while (tailGeneration.get() == gen) {
                boolean drainedAll = true;
                if (file.exists()) {
                    long len = file.length();
                    if (len < offset) {
                        offset = 0;
                        lineBuf.reset();
                    }
                    if (len > offset) {
                        try (RandomAccessFile raf = new RandomAccessFile(file, "r")) {
                            raf.seek(offset);
                            int n = raf.read(chunk);
                            if (n > 0) {
                                offset += n;
                                if (offset < len) drainedAll = false;
                                long now = SystemClock.uptimeMillis();
                                if (now - windowStartMs >= 1000L) {
                                    windowStartMs = now;
                                    linesInWindow = 0;
                                }
                                for (int i = 0; i < n; i++) {
                                    byte b = chunk[i];
                                    if (b == '\n') {
                                        String line = new String(lineBuf.toByteArray(), StandardCharsets.UTF_8).trim();
                                        lineBuf.reset();
                                        if (!line.isEmpty()) {
                                            if (isPriorityLogLine(line) || linesInWindow < 150) {
                                                Log.i(logTag, line);
                                                linesInWindow++;
                                            } else if (linesInWindow == 150) {
                                                Log.i(logTag, "... (rate-limiting verbose output; see " + file.getName() + ")");
                                                linesInWindow++;
                                            }
                                        }
                                    } else if (b != '\r' && lineBuf.size() < 4096) {
                                        lineBuf.write(b);
                                    }
                                }
                            }
                        } catch (IOException ignored) {
                        }
                    }
                }
                if (drainedAll) {
                    try {
                        Thread.sleep(400);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "tail-" + file.getName());
        t.setDaemon(true);
        t.start();
    }

    private static boolean isPriorityLogLine(String s) {
        return s.contains("RGFX") || s.contains("refused") || s.contains("listening")
                || s.contains("Vulkan") || s.contains("Adreno") || s.contains("Mali")
                || s.contains("SpringBoard") || s.contains("backboardd") || s.contains("PosterBoard")
                || s.contains("abort") || s.contains("panic") || s.contains("fault")
                || s.contains("error") || s.contains("Error") || s.contains("FAIL");
    }

    private static String readText(File f) {
        if (!f.exists()) return "";
        try (FileInputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[256];
            for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
            return new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
        } catch (IOException e) {
            return "";
        }
    }

    private static void writeText(File f, String s) {
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(s.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
        }
    }

    /**
     * For debugging, two files beside the root, absent normally, one argument per line:
     * ikernel.args, options for ikernel (tracing and the like), and ikernel.run, a guest
     * program and its arguments to run instead of launchd (a test, in the app's sandbox).
     * (A third, gpu-host.args, is the GPU's host's: Gpu.)
     */
    static java.util.List<String> lines(File f) {
        java.util.List<String> args = new java.util.ArrayList<>();
        if (!f.exists()) return args;
        try (java.io.BufferedReader r = new java.io.BufferedReader(new java.io.FileReader(f))) {
            for (String line; (line = r.readLine()) != null; )
                if (!line.trim().isEmpty()) args.add(line.trim());
        } catch (IOException e) {
            Log.w(TAG, "cannot read " + f, e);
        }
        return args;
    }

    /** Powers the phone off: ends every guest process. */
    static synchronized void shutdown() {
        tailGeneration.incrementAndGet();
        tailersActive = false;
        killAll();
        process = null;
        lastBootUptimeMs = 0;
    }

    private static boolean panelAnswers() {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", PanelLink.PORT), 300);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * Every guest process is an ikernel process of this app (others are not visible in
     * /proc); the GPU's host and its helpers go with them.
     */
    /**
     * Ends what a boot left: iOS's processes at once, then the GPU's host with SIGTERM, which it
     * takes as a quiesce, writing its pipeline cache, so the next boot does not compile again what
     * this one did (seconds of stalls on a driver whose creates are slow). A host that has not
     * ended in HOST_EXIT_MS is killed. Not on the main thread: boot's callers run it on their own.
     */
    private static void killAll() {
        File[] entries = new File("/proc").listFiles();
        if (entries == null) return;
        int self = android.os.Process.myPid();
        java.util.List<Integer> hosts = new java.util.ArrayList<>();
        for (File e : entries) {
            int pid;
            try {
                pid = Integer.parseInt(e.getName());
            } catch (NumberFormatException x) {
                continue;
            }
            if (pid == self) continue;
            try {
                String exe = Os.readlink("/proc/" + pid + "/exe");
                if (exe.endsWith("/libikernel.so")) {
                    android.os.Process.killProcess(pid);
                } else if (exe.endsWith("/" + Gpu.HOST)) {
                    hosts.add(pid);
                } else {
                    for (String program : Gpu.PROGRAMS)
                        if (exe.endsWith("/" + program)) android.os.Process.killProcess(pid);
                }
            } catch (ErrnoException x) {
                // not ours, or gone
            }
        }
        for (int pid : hosts) {
            try {
                Os.kill(pid, android.system.OsConstants.SIGTERM);
            } catch (ErrnoException x) {
                // gone
            }
        }
        long deadline = android.os.SystemClock.uptimeMillis() + HOST_EXIT_MS;
        for (int pid : hosts) {
            while (new File("/proc/" + pid).exists() && android.os.SystemClock.uptimeMillis() < deadline) {
                try {
                    Thread.sleep(50);
                } catch (InterruptedException x) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            if (new File("/proc/" + pid).exists()) android.os.Process.killProcess(pid);
        }
    }

    /**
     * How long the GPU's host may take to write its caches and end (killAll): past its own quiesce
     * deadline (2.5 s, gpu-host.cpp's exit_on_sigterm), so that a quiesce that takes its whole
     * time still reaches the last write.
     */
    private static final long HOST_EXIT_MS = 3000;
}
