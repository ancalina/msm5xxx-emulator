/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_BOOT_CONTROL_H
#define MSM5XXX_BOOT_CONTROL_H

#include "system/memory.h"

typedef struct {
    MemoryRegion region;
    uint32_t value;
    unsigned width;
    bool readable;
    bool byte_write;
    const uint32_t *status_source;
} MSM5xxxBootControlRegister;

typedef struct {
    MSM5xxxBootControlRegister registers[16];
} MSM5xxxBootControl;

void msm5xxx_boot_control_init(MSM5xxxBootControl *control, Object *owner);
void msm5xxx_boot_control_cleanup(MSM5xxxBootControl *control);

#endif
