/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_MA_HW_TRANSLATE_H
#define MSM5XXX_MA_HW_TRANSLATE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef void (*MSM5xxxMAHwTranslateEmit)(void *opaque, uint64_t time_ns,
    unsigned offset, unsigned size, unsigned value, bool write);

typedef struct MSM5xxxMAHwTranslate {
    MSM5xxxMAHwTranslateEmit emit;
    void *opaque;
    uint64_t last_ns;
    uint64_t bus_writes, register_writes, memory_bytes, voice_uploads;
    uint64_t note_on, note_off, pitch_updates, adpcm_starts, adpcm_stops;
    uint64_t unsupported, approximations, invalid, timestamp_regressions;
    unsigned max_packet_bytes;
    uint8_t fm_voice[32][30], fm_voice_size[32];
    uint8_t fm_channel[32], wt_channel[32];
    bool initialized, failed;
} MSM5xxxMAHwTranslate;

/* All commands are timestamped immediate writes; no delayed FIFO is used.
 * The callback must preserve order for equal timestamps. */
void msm5xxx_ma_hw_translate_init(MSM5xxxMAHwTranslate *t,
    MSM5xxxMAHwTranslateEmit emit, void *opaque);
bool msm5xxx_ma_hw_translate_start(MSM5xxxMAHwTranslate *t, uint64_t time_ns);
bool msm5xxx_ma_hw_translate_reset(MSM5xxxMAHwTranslate *t, uint64_t time_ns);
bool msm5xxx_ma_hw_translate_all_off(MSM5xxxMAHwTranslate *t, uint64_t time_ns);
bool msm5xxx_ma_hw_translate_host(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned index, unsigned value);
bool msm5xxx_ma_hw_translate_reg(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned address, unsigned value);
bool msm5xxx_ma_hw_translate_memory(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned address, const uint8_t *data, size_t size);
/* FM voices occupy 0x4000 + 32 * slot. Use memory/reg directly for a different
 * allocation. A voice record is 16 bytes for two operators, 30 for four. */
bool msm5xxx_ma_hw_translate_fm_voice(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned slot, const uint8_t *data, size_t size);
bool msm5xxx_ma_hw_translate_fm_pitch(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned slot, unsigned fnum, unsigned block, bool direct);
bool msm5xxx_ma_hw_translate_fm_key(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned slot, unsigned channel, bool on);
bool msm5xxx_ma_hw_translate_fm_level(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned slot, unsigned level5);
bool msm5xxx_ma_hw_translate_channel(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned channel, unsigned volume5, unsigned pan5);
/* WT/ADPCM descriptors are thirteen bytes. Their sample data must already be
 * in writable RAM and descriptor address must be even. */
bool msm5xxx_ma_hw_translate_wt_voice(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned slot, unsigned address, const uint8_t data[13]);
bool msm5xxx_ma_hw_translate_wt_pitch(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned slot, unsigned fnum, unsigned block, bool direct);
bool msm5xxx_ma_hw_translate_wt_key(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned slot, unsigned channel, bool on);
bool msm5xxx_ma_hw_translate_wt_level(MSM5xxxMAHwTranslate *t, uint64_t time_ns,
    unsigned slot, unsigned level5);
#endif
