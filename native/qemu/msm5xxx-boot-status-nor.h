/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_BOOT_STATUS_NOR_H
#define MSM5XXX_BOOT_STATUS_NOR_H

#include "system/memory.h"

void msm5xxx_boot_status_nor_create(MemoryRegion *primary, uint32_t base,
                                   bool six_bit);

#endif
