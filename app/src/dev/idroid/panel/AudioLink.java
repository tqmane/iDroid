// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The client end of ikernel's audio link (kernel/hostlink.h): what the phone's speaker
 * plays, played on this device. The link is up once the phone's audio server is, and sends
 * samples while something plays there. Hosted by VmService so sound continues in the
 * background; while backgrounded and idle, feeds silent cushion frames so AudioFlinger does
 * not drop the track on underrun timeout (which OEM cleaners such as ColorOS OGuard treat as
 * resource inactivity).
 */
final class AudioLink {
    static final int PORT = PanelLink.PORT + 1;
    private static final int FORMAT = 0x55414449;  // 'IDAU'
    private static final int READ_TIMEOUT_MS = 80;

    private volatile boolean running = true;
    private volatile Socket socket;
    private Thread thread;

    void start() {
        thread = new Thread(this::run, "audio-link");
        thread.start();
    }

    void stop() {
        running = false;
        Socket s = socket;
        if (s != null) {
            try { s.close(); } catch (IOException ignored) { }
        }
        if (thread != null) thread.interrupt();
    }

    /**
     * Reads a complete `buf.length` PCM block, returning false only when the read timed out
     * before a single byte arrived (preserving stereo sample alignment).
     */
    private boolean readChunk(DataInputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            try {
                int n = in.read(buf, off, buf.length - off);
                if (n < 0) throw new EOFException();
                off += n;
            } catch (SocketTimeoutException e) {
                if (off == 0) return false;
                if (!running) throw e;
            }
        }
        return true;
    }

    private void run() {
        byte[] header = new byte[16];
        while (running) {
            AudioTrack track = null;
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", PORT), 1000);
                s.setTcpNoDelay(true);
                socket = s;
                DataInputStream in = new DataInputStream(s.getInputStream());
                in.readFully(header);
                ByteBuffer h = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
                int magic = h.getInt(), rate = h.getInt(), channels = h.getInt(), bits = h.getInt();
                if (magic != FORMAT || bits != 16 || channels < 1 || channels > 2 || rate < 8000 || rate > 192000)
                    throw new IOException("unexpected format");
                s.setSoTimeout(READ_TIMEOUT_MS);
                int frame = channels * 2;
                int mask = channels == 1 ? AudioFormat.CHANNEL_OUT_MONO : AudioFormat.CHANNEL_OUT_STEREO;
                int tenth = rate / 10 * frame;  // bytes in 100 ms
                track = new AudioTrack.Builder()
                        .setAudioAttributes(new AudioAttributes.Builder()
                                .setUsage(AudioAttributes.USAGE_MEDIA)
                                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
                        .setAudioFormat(new AudioFormat.Builder()
                                .setSampleRate(rate).setChannelMask(mask)
                                .setEncoding(AudioFormat.ENCODING_PCM_16BIT).build())
                        .setBufferSizeInBytes(Math.max(2 * tenth,
                                AudioTrack.getMinBufferSize(rate, mask, AudioFormat.ENCODING_PCM_16BIT)))
                        .setTransferMode(AudioTrack.MODE_STREAM)
                        .build();
                track.play();
                byte[] samples = new byte[tenth / 10];      // 10 ms
                final int target = rate * 8 / 100;          // frames the track should have ahead: 80 ms
                byte[] cushion = new byte[target * frame];  // that much silence
                byte[] keepAlive = new byte[(rate * 2 / 100) * frame];  // 20 ms silence while backgrounded & idle
                float level = 0;                            // frames it has, averaged over half a second
                int written = 0;                            // frames given to it (wraps, as its position does)
                int playing = rate;                         // the rate it plays at
                while (running) {
                    if (!readChunk(in, samples)) {
                        if (VmService.isBackgrounded()) {
                            if (playing != rate) {
                                track.setPlaybackRate(rate);
                                playing = rate;
                            }
                            int w = track.write(keepAlive, 0, keepAlive.length);
                            if (w < 0) throw new IOException("AudioTrack: " + w);
                            written += w / frame;
                            level = Math.max(0, written - track.getPlaybackHeadPosition());
                        }
                        continue;
                    }
                    int ahead = written - track.getPlaybackHeadPosition();
                    if (ahead <= 0) {
                        // Sound starts, or the track ran dry: samples arrive a cycle of the
                        // phone's mixer at a time and not evenly, so the track gets a head
                        // start, or it would run dry at every late cycle from here on.
                        written += Math.max(0, track.write(cushion, 0, cushion.length)) / frame;
                        level = target;
                    } else if (ahead * frame + in.available() > 3 * tenth) {
                        // Far behind (the track was held up): what is over 100 ms is lost,
                        // rather than the sound staying late.
                        int skip = Math.min(in.available(), ahead * frame + in.available() - tenth);
                        skip -= skip % frame;
                        while (skip > 0) skip -= in.skipBytes(Math.min(skip, samples.length));
                    }
                    // The phone's clock and this device's are not one (the emulator's differ
                    // by a thousandth): the track plays up to half a percent slower or
                    // faster, as it has less or more ahead than it should.
                    level += (ahead - level) / 50;
                    float off = Math.max(-1, Math.min(1, (level - target) / target));
                    int now = rate + Math.round(off * 10) * rate / 2000;
                    if (now != playing) {
                        track.setPlaybackRate(now);
                        playing = now;
                    }
                    int w = track.write(samples, 0, samples.length);
                    if (w < 0) throw new IOException("AudioTrack: " + w);
                    written += w / frame;
                }
            } catch (IOException | RuntimeException e) {
                // Not running yet, gone, or no way to play this: try again.
            } finally {
                socket = null;
                if (track != null) track.release();
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                return;
            }
        }
    }
}
