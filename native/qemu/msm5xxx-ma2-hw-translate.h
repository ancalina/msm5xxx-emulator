/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_MA2_HW_TRANSLATE_H
#define MSM5XXX_MA2_HW_TRANSLATE_H
#include "msm5xxx-ma2-audio.h"
#include "msm5xxx-ma-hw-translate.h"

typedef struct MSM5xxxMA2HwTranslate {
    MSM5xxxMAHwTranslate *target;
    uint8_t note[32], channel[32];
    bool active[32], direct[32];
    bool adpcm_active;
    uint64_t adpcm_start_ns, adpcm_elapsed_samples;
    unsigned adpcm_rate, wave_written, wave_capacity;
    uint64_t fallback_voices, legacy_voices, pitch_clips, modulation_drops;
    uint64_t adpcm_truncated, adpcm_late_bytes, channel_conflicts;
} MSM5xxxMA2HwTranslate;

void msm5xxx_ma2_hw_init(MSM5xxxMA2HwTranslate *h,
    MSM5xxxMAHwTranslate *target);
bool msm5xxx_ma2_hw_output(MSM5xxxMA2HwTranslate *h,
    const MSM5xxxMA2Audio *audio, const MSM5xxxMA2Output *output);
bool msm5xxx_ma2_hw_direct(MSM5xxxMA2HwTranslate *h,
    const MSM5xxxMA2Audio *audio, uint64_t time_ns,
    unsigned index, bool prior_key);
bool msm5xxx_ma2_hw_after_write(MSM5xxxMA2HwTranslate *h,
    const MSM5xxxMA2Audio *audio, uint64_t time_ns,
    unsigned page, unsigned index, unsigned value, unsigned old_control);
bool msm5xxx_ma2_hw_all_off(MSM5xxxMA2HwTranslate *h, uint64_t time_ns);
/* Returns the 16- or 30-byte FM record. Invalid voices return zero. */
size_t msm5xxx_ma2_hw_voice(const MSM5xxxMA2FMVoice *voice, uint8_t data[30]);
#endif
