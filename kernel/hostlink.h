// SPDX-License-Identifier: GPL-3.0-or-later

// The host's end of the device's panel. The phone/tablet has a display, touch & Apple Pencil
// digitizers, buttons, and motion/orientation sensors; here they end at a TCP socket on the
// loopback interface, where host programs (the Android app showing the screen, a tool beside
// it) take the frames the framebuffer presents and send input and orientation changes.
//
// Server to client, 16-byte headers:
//   a frame: u32 'IDFB', u32 width, u32 height, u32 sequence, then width * height * 4
//     bytes of RGBA (sent when the picture is not the one sent last);
//   the panel's power: u32 'IDPW', u32 on, u32 refresh rate, u32 0.
// Client to server, 20 bytes each:
//   a touch change: u32 'IDTC', u32 finger, u32 phase (0 down, 1 move, 2 up, 3 cancel), f32 x,
//     f32 y (0..1 across the panel, origin top left);
//   when the input changes that follow happened: u32 'IDTM', u64 nanoseconds of the
//     host's monotonic clock (CLOCK_MONOTONIC), u64 0;
//   a button change: u32 'IDKY', u32 HID usage page, u32 usage, u32 down, u32 0;
//   Apple Pencil stylus pose for the next stylus report: u32 'IDPA', f32 pressure (0..1),
//     f32 altitude_deg (0..90), f32 azimuth_deg (0..360), u32 flags;
//   Apple Pencil stylus report: u32 'IDPN', u32 phase (0 hover_enter, 1 hover_move,
//     2 hover_exit, 3 down, 4 move, 5 up, 6 cancel), u32 flags (bit 0 in_range, bit 1 touch,
//     bit 2 eraser, bit 3 barrel), f32 x, f32 y (0..1 across the portrait panel);
//   device orientation & gravity: u32 'IDOR', u32 Apple motion orientation usage (0x65
//     portrait, 0x66 upside down, 0x67/0x68 landscape, 0x69/0x6a face up/down),
//     i32 gx, i32 gy, i32 gz (IOFixed 16.16 in G's);
//   which pictures it takes: u32 'IDNP', u32 1, then zeros: none that the GPU's host shows
//     itself (the display link, kernel/display_link.h), which the app that shows those has
//     no use for. With u32 0, every picture again.
// All little-endian. The process whose framebuffer or digitizer client comes first
// (backboardd) serves the socket.
//
// The speaker ends at a second socket, on the port after the panel's. The audio driver in
// the guest (guest/audio) writes what the audio server mixes for the built-in speaker to
// /dev/idroid-audio: 16 bytes that say what the samples are (u32 'IDAU', u32 sample rate,
// u32 channels, u32 bits per sample), then interleaved PCM, one write per IO cycle while
// there is sound. The process that opens the device (audiomxd) serves the socket: a client
// gets the 16 bytes, then the samples as they are played. One that does not keep up loses
// whole cycles, never part of one.
//
// The battery's fuel gauge uses a Unix socket in the Android app's private directory.
// The host's battery (Android's BatteryManager) is the phone's. The client writes one 40-byte
// record whenever it changes: u32 'IDBT', then i32 each: percent, BatteryManager status,
// plugged (BatteryManager.BATTERY_PLUGGED_* bits), present, temperature (0.1 degrees
// Celsius), millivolts, milliamps (into the battery: negative while it discharges), the
// charge left in mAh and the charge cycles (-1 each: not known). The first process (launchd)
// serves it from the start: a process reads whether there is a battery once (MobileGestalt's
// gas-gauge-battery, from BatteryInstalled), so the first reading must come before them.
#pragma once
#include <cstdint>

#include "device.h"

namespace idroid::hostlink {

inline constexpr int kDefaultPort = IDROID_DEFAULT_PORT;
extern int g_port;        // --panel-port; 0: no socket
extern int g_refresh_hz;  // --refresh: the panel's refresh rate

struct Input {
  enum Kind : uint32_t { kTouch, kKey, kStylus, kOrientation, kDisconnected } kind;
  int source;        // panel connection that owns the contact until lift or disconnect
  uint32_t a, b;     // touch: finger, phase; key: page<<16|usage, down; stylus: phase, flags; orient: usage, 0
  float x, y;        // touch / stylus (0..1 across portrait panel)
  float pressure;    // stylus tip pressure (0..1)
  float altitude;    // stylus altitude angle in degrees (0..90, 90 = perpendicular)
  float azimuth;     // stylus azimuth angle in degrees (0..360, 0 = +X right, 90 = +Y down)
  int32_t gx, gy, gz;  // orientation gravity in IOFixed 16.16 G's
  uint64_t time_ns;  // touch / stylus: host monotonic clock nanoseconds (0: now)
};
using InputSink = void (*)(const Input&);

// Starts serving (once per process). Input goes to the sink, on the link's thread.
void start();
void set_input_sink(InputSink sink);

// Serves the battery link from the first process, which lives as long as the system: the
// gauge has its first reading before the processes that read it start. Readings go to
// kernel/battery.h.
bool serve_battery(const char* path);
void battery_before_fork();
void battery_after_fork(bool child);

// The panel is switched on or off (it starts on).
void power(bool on);

// The picture: what the framebuffer shows now, BGRA8 or RGBA16F rows. The link
// reads it between lock and unlock (lock: false if there is none), when it is told the
// picture changed and has a client to send it to: at most kMaxFps times a second, and
// not at all if what it reads is what it sent last.
struct Picture {
  const uint8_t* pixels;
  uint32_t width, height;
  uint64_t bytes_per_row;
  bool rgba16f;
};
inline constexpr int kMaxFps = 30;
void set_scanout(bool (*lock)(Picture*), void (*unlock)());
void changed(bool shown_by_host = false);

inline constexpr char kAudioDevice[] = "/dev/idroid-audio";
int audio_open(bool cloexec);

// The speaker's volume, from the driver in the guest to the app that plays its sound:
// /dev/idroid-volume, 8-byte records, u32 'IDVL' and f32 (0..1), one when iOS's volume
// changes. The app reads them from a socket beside the root (g_volume_socket).
inline constexpr char kVolumeDevice[] = "/dev/idroid-volume";
inline constexpr uint32_t kVolumeMagic = 0x4C564449;  // 'IDVL'
extern const char* g_volume_socket;
int volume_open(bool cloexec);
void volume_before_fork();
void volume_after_fork(bool child);

}  // namespace idroid::hostlink
