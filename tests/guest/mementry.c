// SPDX-License-Identifier: GPL-3.0-or-later

// Memory entries come and go: far more are made than the kernel's table holds, each
// released again (its port deallocated, its mapping removed), and one stays mapped
// without a port and must keep its contents throughout.
#include <mach/mach.h>

// (<mach/mach_vm.h> is not in the iOS SDK; the calls are in libSystem.)
typedef uint64_t mach_vm_address_t;
typedef uint64_t mach_vm_size_t;
kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t*, mach_vm_size_t, uint64_t mask, int flags, mem_entry_name_port_t,
                          uint64_t offset, boolean_t copy, vm_prot_t, vm_prot_t, vm_inherit_t);
kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
#include <stdio.h>
#include <string.h>

int main(void) {
  mach_port_t self = mach_task_self();
  // The keeper: mapped, its port released.
  memory_object_size_t ksize = 0x8000;
  mach_port_t kport = MACH_PORT_NULL;
  kern_return_t kr = mach_make_memory_entry_64(self, &ksize, 0, MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE,
                                               &kport, MACH_PORT_NULL);
  mach_vm_address_t keeper = 0;
  kr |= mach_vm_map(self, &keeper, ksize, 0, VM_FLAGS_ANYWHERE, kport, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE,
                    VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
  if (kr) { printf("keeper: %#x\nFAILED\n", kr); return 0; }
  strcpy((char*)keeper, "kept");
  mach_port_deallocate(self, kport);

  int failed = 0, wrong = 0;
  enum { kRounds = 12000 };
  for (int i = 0; i < kRounds; ++i) {
    memory_object_size_t size = 0x4000;
    mach_port_t port = MACH_PORT_NULL;
    kr = mach_make_memory_entry_64(self, &size, 0, MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE, &port,
                                   MACH_PORT_NULL);
    if (kr) { ++failed; continue; }
    mach_vm_address_t a = 0, b = 0;
    kr = mach_vm_map(self, &a, size, 0, VM_FLAGS_ANYWHERE, port, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE,
                     VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
    kr |= mach_vm_map(self, &b, size, 0, VM_FLAGS_ANYWHERE, port, 0, FALSE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE);
    if (kr) { ++failed; mach_port_deallocate(self, port); continue; }
    *(int*)a = i;                 // two mappings of one object
    if (*(int*)b != i) ++wrong;
    mach_vm_deallocate(self, a, size);
    mach_vm_deallocate(self, b, size);
    mach_port_deallocate(self, port);
  }
  printf("%d rounds: %d failed, %d wrong; keeper says '%s'\n", kRounds, failed, wrong, (char*)keeper);
  printf(!failed && !wrong && !strcmp((char*)keeper, "kept") ? "done\n" : "FAILED\n");
  return 0;
}
