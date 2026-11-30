/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_MA3_HW_TRANSLATE_H
#define MSM5XXX_MA3_HW_TRANSLATE_H
#include "msm5xxx-ma3-audio.h"
#include "msm5xxx-ma-hw-translate.h"

typedef struct MSM5xxxMA3HwTranslate {
    MSM5xxxMAHwTranslate *target;
    uint8_t ram[0x2000], ram_valid[0x2000 / 8];
    uint8_t fm_channel[32], wt_channel[8];
    bool fm_active[32], wt_active[8], upload_active;
    uint16_t upload_start, upload_end;
    uint64_t operations, ram_syncs, rom_approximations;
    uint64_t skipped_controls, stale_keyoffs, invalid_descriptors;
    uint64_t unsupported_banks, resets;
} MSM5xxxMA3HwTranslate;

void msm5xxx_ma3_hw_translate_init(MSM5xxxMA3HwTranslate *t,
    MSM5xxxMAHwTranslate *target);
bool msm5xxx_ma3_hw_translate_operation(MSM5xxxMA3HwTranslate *t,
    const MSM5xxxMA3Audio *source, const MSM5xxxMA3Operation *operation);
/* Notify after an accepted source write. Source state remains read-only. */
bool msm5xxx_ma3_hw_translate_after_write(MSM5xxxMA3HwTranslate *t,
    const MSM5xxxMA3Audio *source, uint64_t time_ns, bool status, uint8_t value);
#endif
