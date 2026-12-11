// Device-variant parameters shared by ikernel, gpu-host, the Android JNI display link, and
// the display relay. Plain C so every target (C and C++) includes one source of truth.
//
// Default: iPhone 14 (iPhone14,7, D27AP, A15 T8110) on iOS 27.2.1 (24B156).
// With -DIDROID_IPAD=1: iPad mini 6th generation Wi-Fi (iPad14,1, J310AP, A15 T8110) on
// iPadOS 27.2.1 (24B156). With -DIDROID_IPAD_PRO=1: iPad Pro 12.9-inch 6th generation
// Wi-Fi (iPad14,5, J620AP, M2 T8112) on iPadOS 27.2.1 (24B156).
#pragma once

#if defined(IDROID_IPAD_PRO)
#define IDROID_MACHINE            "iPad14,5"
#define IDROID_MODEL              "J620AP"
#define IDROID_TARGET_TYPE        "J620"
#define IDROID_HOSTNAME           "iPad"
#define IDROID_PANEL_WIDTH        2048
#define IDROID_PANEL_HEIGHT       2732
#define IDROID_PANEL_PPI          264
#define IDROID_DEFAULT_PORT       27046
#define IDROID_DISPLAY_LINK_NAME  "idroid-ipad-pro-display"
#elif defined(IDROID_IPAD)
#define IDROID_MACHINE            "iPad14,1"
#define IDROID_MODEL              "J310AP"
#define IDROID_TARGET_TYPE        "J310"
#define IDROID_HOSTNAME           "iPad"
#define IDROID_PANEL_WIDTH        1488
#define IDROID_PANEL_HEIGHT       2266
#define IDROID_PANEL_PPI          326
#define IDROID_DEFAULT_PORT       27044
#define IDROID_DISPLAY_LINK_NAME  "idroid-ipad-display"
#else
#define IDROID_MACHINE            "iPhone14,7"
#define IDROID_MODEL              "D27AP"
#define IDROID_TARGET_TYPE        "D27"
#define IDROID_HOSTNAME           "iPhone"
#define IDROID_PANEL_WIDTH        1170
#define IDROID_PANEL_HEIGHT       2532
#define IDROID_PANEL_PPI          460
#define IDROID_DEFAULT_PORT       27042
#define IDROID_DISPLAY_LINK_NAME  "idroid-display"
#endif
