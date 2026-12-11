// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * The client end of ikernel's panel link (kernel/hostlink.h): frames and the panel's power
 * state come in; touches, Apple Pencil stylus poses, device orientation, and button changes
 * go out. Reconnects for as long as it runs.
 */
final class PanelLink {
    static final int PORT = DeviceConfig.PANEL_PORT;
    private static final int FRAME = 0x42464449;        // 'IDFB'
    private static final int POWER = 0x57504449;        // 'IDPW'
    private static final int TOUCH = 0x43544449;        // 'IDTC'
    private static final int KEY = 0x594B4449;          // 'IDKY'
    private static final int TIME = 0x4D544449;         // 'IDTM'
    private static final int NO_PICTURES = 0x504E4449;  // 'IDNP'
    private static final int STYLUS_ATTR = 0x41504449;  // 'IDPA'
    private static final int STYLUS = 0x4E504449;       // 'IDPN'
    private static final int ORIENT = 0x524F4449;       // 'IDOR'

    static final int DOWN = 0, MOVE = 1, UP = 2, CANCEL = 3;
    static final int STYLUS_HOVER_ENTER = 0, STYLUS_HOVER_MOVE = 1, STYLUS_HOVER_EXIT = 2,
            STYLUS_DOWN = 3, STYLUS_MOVE = 4, STYLUS_UP = 5, STYLUS_CANCEL = 6;
    static final int STYLUS_FLAG_IN_RANGE = 1, STYLUS_FLAG_TOUCH = 2,
            STYLUS_FLAG_ERASER = 4, STYLUS_FLAG_BARREL = 8;

    /** HID consumer page usages of the phone's buttons. */
    static final int USAGE_POWER = 0x30, USAGE_VOLUME_UP = 0xE9, USAGE_VOLUME_DOWN = 0xEA;

    interface Listener {
        void onFrame(int width, int height, ByteBuffer pixels);
        void onPower(boolean on);
        void onRefreshRate(int hz);
        void onConnection(PanelLink source, boolean connected);
    }

    private final Listener listener;
    private final LinkedBlockingQueue<byte[]> outgoing = new LinkedBlockingQueue<>();
    private volatile boolean running = true;
    private volatile Socket socket;
    private long touchTime;
    private int quarterTurns;
    private volatile boolean haveGravity;
    private volatile int gravityX, gravityY, gravityZ;
    private int orientationCandidate, orientationShown;
    private long orientationSinceNanos;
    private Thread reader, writer;

    PanelLink(Listener listener) {
        this.listener = listener;
    }

    void start() {
        reader = new Thread(this::readLoop, "panel-link-in");
        writer = new Thread(this::writeLoop, "panel-link-out");
        reader.start();
        writer.start();
    }

    void stop() {
        running = false;
        Socket s = socket;
        if (s != null) {
            try { s.close(); } catch (IOException ignored) { }
        }
        reader.interrupt();
        writer.interrupt();
    }

    synchronized void touch(long nanos, int finger, int phase, float x, float y) {
        if (nanos != touchTime) {
            touchTime = nanos;
            send(packet(TIME).putLong(nanos).putLong(0));
        }
        send(packet(TOUCH).putInt(finger).putInt(phase).putFloat(x).putFloat(y));
    }

    synchronized void stylus(long nanos, int phase, int flags, float x, float y,
                             float pressure, float altitudeDeg, float azimuthDeg) {
        if (nanos != touchTime) {
            touchTime = nanos;
            send(packet(TIME).putLong(nanos).putLong(0));
        }
        send(packet(STYLUS_ATTR).putFloat(pressure).putFloat(altitudeDeg).putFloat(azimuthDeg).putInt(flags));
        send(packet(STYLUS).putInt(phase).putInt(flags).putFloat(x).putFloat(y));
    }

    synchronized void orientation(int newQuarterTurns) {
        quarterTurns = newQuarterTurns & 3;
        send(haveGravity ? orientationVectorPacket(quarterTurns, gravityX, gravityY, gravityZ)
                : orientationPacket(quarterTurns));
    }

    synchronized void orientation(int newQuarterTurns, float x, float y, float z) {
        haveGravity = true;
        // Android reports the acceleration opposing gravity; CoreMotion's gravity vector
        // points downward in device coordinates (upright portrait is negative y).
        gravityX = fixedG(-x);
        gravityY = fixedG(-y);
        gravityZ = fixedG(-z);
        orientation(newQuarterTurns);
    }

    private static int fixedG(float metersPerSecondSquared) {
        return Math.round(metersPerSecondSquared / 9.80665f * 65536.0f);
    }

    // IOHID device-orientation usages on Apple's motion page (0x64-0x6a): ambiguous,
    // portrait, upside down, landscape left/right, face up/down.
    private static final int HID_ORIENT_PORTRAIT = 0x65;
    private static final int HID_ORIENT_UPSIDE_DOWN = 0x66;
    private static final int HID_ORIENT_LANDSCAPE_LEFT = 0x67;
    private static final int HID_ORIENT_LANDSCAPE_RIGHT = 0x68;
    private static final int HID_ORIENT_FACE_UP = 0x69;
    private static final int HID_ORIENT_FACE_DOWN = 0x6a;
    private static final long HID_ORIENT_HOLD_NS = 300_000_000L;

    private static int fallbackOrientationUsage(int q) {
        switch (q & 3) {
            case 1: return HID_ORIENT_LANDSCAPE_LEFT;
            case 2: return HID_ORIENT_UPSIDE_DOWN;
            case 3: return HID_ORIENT_LANDSCAPE_RIGHT;
            default: return HID_ORIENT_PORTRAIT;
        }
    }

    private static ByteBuffer orientationPacket(int q) {
        // Fallback before Android's gravity sensor reports: nearly upright, tilted enough
        // that flat-table hysteresis does not ignore it.
        final int g = 64225, z = -9830;
        int gx, gy;
        switch (q & 3) {
            case 1: gx = -g; gy = 0; break;
            case 2: gx = 0; gy = g; break;
            case 3: gx = g; gy = 0; break;
            default: gx = 0; gy = -g; break;
        }
        return orientationPacket(fallbackOrientationUsage(q), gx, gy, z);
    }

    private ByteBuffer orientationVectorPacket(int q, int gx, int gy, int gz) {
        int ax = Math.abs(gx), ay = Math.abs(gy), az = Math.abs(gz);
        boolean wasFace = orientationCandidate == HID_ORIENT_FACE_UP
                || orientationCandidate == HID_ORIENT_FACE_DOWN;
        int candidate;
        if (az > (wasFace ? 52429 : 58982)) {
            // Enter face up/down at 0.9 g and leave it below 0.8 g.
            candidate = gz < 0 ? HID_ORIENT_FACE_UP : HID_ORIENT_FACE_DOWN;
        } else if (ay > ax + 16384) {
            candidate = gy < 0 ? HID_ORIENT_PORTRAIT : HID_ORIENT_UPSIDE_DOWN;
        } else if (ax > ay + 16384) {
            candidate = gx < 0 ? HID_ORIENT_LANDSCAPE_LEFT : HID_ORIENT_LANDSCAPE_RIGHT;
        } else {
            candidate = orientationCandidate != 0 ? orientationCandidate : fallbackOrientationUsage(q);
        }

        long now = System.nanoTime();
        if (orientationCandidate == 0) {
            orientationCandidate = candidate;
            orientationShown = candidate;
            orientationSinceNanos = now;
        } else if (candidate != orientationCandidate) {
            orientationCandidate = candidate;
            orientationSinceNanos = now;
        } else if (candidate != orientationShown && now - orientationSinceNanos >= HID_ORIENT_HOLD_NS) {
            orientationShown = candidate;
        }
        return orientationPacket(orientationShown, gx, gy, gz);
    }

    private static ByteBuffer orientationPacket(int usage, int gx, int gy, int gz) {
        return packet(ORIENT).putInt(usage).putInt(gx).putInt(gy).putInt(gz);
    }

    void key(int usage, boolean down) {
        send(packet(KEY).putInt(0x0C).putInt(usage).putInt(down ? 1 : 0).putInt(0));
    }

    private static ByteBuffer packet(int magic) {
        return ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN).putInt(magic);
    }

    private void send(ByteBuffer packet) {
        if (socket != null) outgoing.offer(packet.array());
    }

    private void readLoop() {
        ByteBuffer pixels = null;
        byte[] header = new byte[16];
        while (running) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", PORT), 1000);
                s.setTcpNoDelay(true);
                int q;
                synchronized (this) {
                    outgoing.clear();
                    touchTime = 0;
                    socket = s;
                    q = quarterTurns;
                }
                if (DisplayLink.LOADED) send(packet(NO_PICTURES).putInt(1).putInt(0).putInt(0).putInt(0));
                send(haveGravity ? orientationVectorPacket(q, gravityX, gravityY, gravityZ) : orientationPacket(q));
                listener.onConnection(this, true);
                DataInputStream in = new DataInputStream(s.getInputStream());
                while (running) {
                    in.readFully(header);
                    ByteBuffer h = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
                    int magic = h.getInt(), a = h.getInt(), b = h.getInt();
                    if (magic == POWER) {
                        if (b > 0) listener.onRefreshRate(b);
                        listener.onPower(a != 0);
                    } else if (magic == FRAME && a > 0 && b > 0 && a <= 8192 && b <= 8192) {
                        int size = a * b * 4;
                        if (pixels == null || pixels.capacity() != size) pixels = ByteBuffer.allocate(size);
                        in.readFully(pixels.array(), 0, size);
                        pixels.rewind();
                        listener.onFrame(a, b, pixels);
                    } else {
                        throw new IOException("unexpected message " + Integer.toHexString(magic));
                    }
                }
            } catch (IOException e) {
                // Not running yet, or gone: try again.
            } finally {
                if (socket != null) {
                    socket = null;
                    listener.onConnection(this, false);
                }
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void writeLoop() {
        while (running) {
            try {
                byte[] packet = outgoing.take();
                Socket s = socket;
                if (s == null) continue;
                OutputStream out = s.getOutputStream();
                out.write(packet);
                out.flush();
            } catch (InterruptedException e) {
                return;
            } catch (IOException e) {
                // The reader notices the broken connection and reconnects.
            }
        }
    }
}
