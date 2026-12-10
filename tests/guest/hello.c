// SPDX-License-Identifier: GPL-3.0-or-later

// The first guest program: linked against the firmware's libSystem through the iOS SDK.
#include <stdio.h>
#include <unistd.h>

int main(int argc, char** argv) {
  printf("hello from iOS libSystem: pid %d, argc %d, argv[0] %s\n", getpid(), argc, argv[0]);
  return 0;
}
