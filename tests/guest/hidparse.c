// SPDX-License-Identifier: GPL-3.0-or-later

// Feeds IOKit the bytes ikernel's digitizer puts in its event queue and prints what the
// event system makes of them.
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <string.h>

typedef struct __IOHIDEvent* IOHIDEventRef;
IOHIDEventRef IOHIDEventCreateWithBytesInternal(CFAllocatorRef, const uint8_t*, CFIndex);
CFArrayRef IOHIDEventGetChildren(IOHIDEventRef);
CFIndex IOHIDEventGetIntegerValue(IOHIDEventRef, uint32_t);
double IOHIDEventGetFloatValue(IOHIDEventRef, uint32_t);
uint32_t IOHIDEventGetType(IOHIDEventRef);
IOHIDEventRef IOHIDEventCreateDigitizerEvent(CFAllocatorRef, uint64_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
                                             double, double, double, double, double, Boolean, Boolean, uint32_t);
IOHIDEventRef IOHIDEventCreateDigitizerFingerEvent(CFAllocatorRef, uint64_t, uint32_t, uint32_t, uint32_t, double,
                                                   double, double, double, double, Boolean, Boolean, uint32_t);
void IOHIDEventAppendEvent(IOHIDEventRef, IOHIDEventRef, uint32_t);
CFDataRef IOHIDEventCreateData(CFAllocatorRef, IOHIDEventRef);
IOHIDEventRef IOHIDEventCreateWithData(CFAllocatorRef, CFDataRef);
IOHIDEventRef IOHIDEventCreateWithBytes(CFAllocatorRef, const uint8_t*, CFIndex);

struct Digi {
  uint32_t size, type, options;
  uint8_t depth, reserved[3];
  double x, y, z;
  uint32_t transducer_index, transducer_type, identity, event_mask, child_event_mask, button_mask;
  double tip_pressure, barrel_pressure, twist;
  uint32_t orientation_type, pad;
  double quality, density, irregularity, major_radius, minor_radius, accuracy;
  uint32_t generation, will_update_mask, did_update_mask, pad2;
};

static void show(const char* what, IOHIDEventRef e) {
  printf("%s: type %u index %ld ttype %ld identity %ld mask %#lx childmask %#lx range %ld touch %ld x %.3f y %.3f "
         "integrated %ld gen %ld did %ld\n",
         what, IOHIDEventGetType(e), IOHIDEventGetIntegerValue(e, 0xB0005), IOHIDEventGetIntegerValue(e, 0xB0004),
         IOHIDEventGetIntegerValue(e, 0xB0006), IOHIDEventGetIntegerValue(e, 0xB0007),
         IOHIDEventGetIntegerValue(e, 0xB0018), IOHIDEventGetIntegerValue(e, 0xB0008),
         IOHIDEventGetIntegerValue(e, 0xB0009), IOHIDEventGetFloatValue(e, 0xB0000), IOHIDEventGetFloatValue(e, 0xB0001),
         IOHIDEventGetIntegerValue(e, 0xB0019), IOHIDEventGetIntegerValue(e, 0xB001B),
         IOHIDEventGetIntegerValue(e, 0xB001D));
}

int main(void) {
  // In the queue every event, children too, has the 28-byte header before its data.
  struct {
    struct {
      uint64_t timestamp, sender;
      uint32_t options, attribute_length, event_count;
      struct Digi e;
    } __attribute__((packed)) ev[2];
  } __attribute__((packed)) q;
  memset(&q, 0, sizeof q);
  for (int i = 0; i < 2; ++i) {
    q.ev[i].timestamp = 1234;
    q.ev[i].sender = 0x10000026A;
    q.ev[i].options = 1 | 3 << 16;
    q.ev[i].event_count = 2;
  }
  q.ev[0].e = (struct Digi){.size = 160, .type = 11, .options = 1 | 3 << 16 | 1 << 19, .x = 0.5, .y = 0.6,
                            .transducer_type = 3, .event_mask = 3, .child_event_mask = 3};
  q.ev[1].e = (struct Digi){.size = 160, .type = 11, .options = 1 | 3 << 16, .depth = 1, .x = 0.5, .y = 0.6,
                            .transducer_index = 1, .transducer_type = 2, .identity = 2, .event_mask = 3,
                            .orientation_type = 2, .quality = 1, .density = 1, .irregularity = 1, .major_radius = 5,
                            .minor_radius = 5};
  printf("sizeof Digi %zu, q %zu\n", sizeof(struct Digi), sizeof q);
  {
    // The same events through the firmware's own serializer and back.
    IOHIDEventRef hand = IOHIDEventCreateDigitizerEvent(NULL, 1234, 3, 0, 0, 3, 0, 0.5, 0.6, 0, 0, 0, 1, 1, 0);
    IOHIDEventRef f = IOHIDEventCreateDigitizerFingerEvent(NULL, 1234, 1, 2, 3, 0.5, 0.6, 0, 0, 0, 1, 1, 0);
    IOHIDEventAppendEvent(hand, f, 0);
    CFArrayRef k0 = IOHIDEventGetChildren(hand);
    printf("made: children %ld\n", k0 ? CFArrayGetCount(k0) : -1);
    CFDataRef d = IOHIDEventCreateData(NULL, hand);
    IOHIDEventRef back = IOHIDEventCreateWithData(NULL, d);
    CFArrayRef k1 = back ? IOHIDEventGetChildren(back) : NULL;
    printf("round trip (%ld bytes): %s children %ld\n", CFDataGetLength(d), back ? "event" : "none",
           k1 ? CFArrayGetCount(k1) : -1);
    IOHIDEventRef back2 = IOHIDEventCreateWithBytes(NULL, CFDataGetBytePtr(d), CFDataGetLength(d));
    CFArrayRef k2 = back2 ? IOHIDEventGetChildren(back2) : NULL;
    printf("round trip via bytes: %s children %ld\n", back2 ? "event" : "none", k2 ? CFArrayGetCount(k2) : -1);
  }
  IOHIDEventRef e = IOHIDEventCreateWithBytesInternal(NULL, (const uint8_t*)&q, sizeof q);
  if (!e) { printf("no event\n"); return 1; }
  show("parent", e);
  CFArrayRef kids = IOHIDEventGetChildren(e);
  printf("children: %ld\n", kids ? CFArrayGetCount(kids) : -1);
  for (CFIndex i = 0; kids && i < CFArrayGetCount(kids); ++i) show(" child", (IOHIDEventRef)CFArrayGetValueAtIndex(kids, i));
  return 0;
}
