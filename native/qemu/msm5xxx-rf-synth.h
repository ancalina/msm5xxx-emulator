/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_RF_SYNTH_H
#define MSM5XXX_RF_SYNTH_H
#include <stdbool.h>
#include <stdint.h>

typedef struct MSM5xxxRFSynth {
    uint32_t shift, divider;
    uint8_t clocks, fields, control;
    bool selected, clock, locked;
} MSM5xxxRFSynth;

void msm5xxx_rf_synth_reset(MSM5xxxRFSynth *s);
void msm5xxx_rf_synth_lines(MSM5xxxRFSynth *s, uint32_t lines);
#endif
