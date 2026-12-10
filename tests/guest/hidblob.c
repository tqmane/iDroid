// SPDX-License-Identifier: GPL-3.0-or-later

// Prints the serialized form (IOHIDEventCreateData) of digitizer events, the bytes an
// IOHIDEventService queue carries: one line per variant, to compare.
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>

typedef struct __IOHIDEvent* IOHIDEventRef;
IOHIDEventRef IOHIDEventCreateDigitizerEvent(CFAllocatorRef, uint64_t, uint32_t type, uint32_t index,
                                             uint32_t identity, uint32_t eventMask, uint32_t buttonMask,
                                             double x, double y, double z, double tipPressure,
                                             double barrelPressure, Boolean range, Boolean touch, uint32_t options);
IOHIDEventRef IOHIDEventCreateDigitizerFingerEvent(CFAllocatorRef, uint64_t, uint32_t index, uint32_t identity,
                                                   uint32_t eventMask, double x, double y, double z,
                                                   double tipPressure, double twist, Boolean range, Boolean touch,
                                                   uint32_t options);
void IOHIDEventAppendEvent(IOHIDEventRef, IOHIDEventRef, uint32_t);
void IOHIDEventSetIntegerValue(IOHIDEventRef, uint32_t field, CFIndex);
void IOHIDEventSetSenderID(IOHIDEventRef, uint64_t);
CFDataRef IOHIDEventCreateData(CFAllocatorRef, IOHIDEventRef);

static void dump(const char* what, IOHIDEventRef e) {
  CFDataRef d = IOHIDEventCreateData(NULL, e);
  const uint8_t* p = CFDataGetBytePtr(d);
  printf("%s (%ld):", what, CFDataGetLength(d));
  for (CFIndex i = 0; i < CFDataGetLength(d); ++i) printf("%s%02x", i % 4 ? "" : " ", p[i]);
  printf("\n");
}

static IOHIDEventRef make(uint64_t ts, uint32_t pmask, uint32_t idx, uint32_t ident, uint32_t fmask, double x,
                          double y, double pr, int range, int touch, int integrated, uint64_t sender) {
  IOHIDEventRef hand = IOHIDEventCreateDigitizerEvent(NULL, ts, 3 /*hand*/, 0, 0, pmask, 0, x, y, 0, 0, 0, range, touch, 0);
  if (integrated) IOHIDEventSetIntegerValue(hand, 0xB0019, 1);
  IOHIDEventRef f = IOHIDEventCreateDigitizerFingerEvent(NULL, ts, idx, ident, fmask, x, y, 0, pr, 0, range, touch, 0);
  IOHIDEventAppendEvent(hand, f, 0);
  if (sender) IOHIDEventSetSenderID(hand, sender);
  return hand;
}

IOHIDEventRef IOHIDEventCreateKeyboardEvent(CFAllocatorRef, uint64_t, uint32_t usagePage, uint32_t usage,
                                            Boolean down, uint32_t options);

int main(void) {
  dump("key down ", IOHIDEventCreateKeyboardEvent(NULL, 0x1111111111111111, 0x0c, 0x30, 1, 0));
  dump("key up   ", IOHIDEventCreateKeyboardEvent(NULL, 0x1111111111111111, 0x0c, 0x30, 0, 0));
  dump("key 7/4  ", IOHIDEventCreateKeyboardEvent(NULL, 0x1111111111111111, 0x07, 0x04, 1, 0));
  dump("base     ", make(0x1111111111111111, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0));
  dump("sender   ", make(0x1111111111111111, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2222222222222222));
  dump("pmask    ", make(0x1111111111111111, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0));
  dump("index    ", make(0x1111111111111111, 0, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0));
  dump("identity ", make(0x1111111111111111, 0, 0, 0x55, 0, 0, 0, 0, 0, 0, 0, 0));
  dump("fmask    ", make(0x1111111111111111, 0, 0, 0, 0x66, 0, 0, 0, 0, 0, 0, 0));
  dump("x        ", make(0x1111111111111111, 0, 0, 0, 0, 0.25, 0, 0, 0, 0, 0, 0));
  dump("y        ", make(0x1111111111111111, 0, 0, 0, 0, 0, 0.75, 0, 0, 0, 0, 0));
  dump("pressure ", make(0x1111111111111111, 0, 0, 0, 0, 0, 0, 0.5, 0, 0, 0, 0));
  dump("range    ", make(0x1111111111111111, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0));
  dump("touch    ", make(0x1111111111111111, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0));
  dump("integr   ", make(0x1111111111111111, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0));
  return 0;
}
