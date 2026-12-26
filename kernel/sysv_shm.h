// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

#include "trap.h"

namespace idroid::sysv_shm {
void init();
void before_fork();
void after_fork(bool child);
void reset_after_fork();
bool inherit_locked(int32_t parent_pid, int32_t child_pid);
bool inherit(int32_t parent_pid, int32_t child_pid);
void release(int32_t pid);
trap::Sys get(int32_t key, uint64_t size, int flags);
trap::Sys attach(int id, uint64_t shmaddr, int flags);
trap::Sys detach(uint64_t addr);
trap::Sys control(int id, int command, uint64_t arg);
}  // namespace idroid::sysv_shm
