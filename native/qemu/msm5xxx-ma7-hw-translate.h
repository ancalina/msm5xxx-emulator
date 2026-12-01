/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_MA7_HW_TRANSLATE_H
#define MSM5XXX_MA7_HW_TRANSLATE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MSM5XXX_MA7_MA5_RAM_SIZE 0x6000u
#define MSM5XXX_MA7_DELAY_CAPACITY 512u

typedef void (*MSM5xxxMA7HwEmit)(void *opaque, uint64_t time_ns,
                               unsigned port, unsigned value);
typedef struct MSM5xxxMA7Cursor {
    uint32_t address, count, delay;
    uint8_t phase;
} MSM5xxxMA7Cursor;

typedef struct MSM5xxxMA7HwTranslate {
    MSM5xxxMA7HwEmit emit;
    void *opaque;
    uint64_t last_ns, last_emit_ns, clock_ns, next_event_ns;
    uint64_t sequencer_q16, sequence_due_q16, tick_period_q16, sequencer_remainder;
    uint64_t bus_writes, register_writes, memory_bytes, output_writes;
    uint64_t voice_uploads, note_on, note_off, pitch_updates;
    uint64_t fm_note_on, wt_note_on, stream_note_on;
    uint64_t unsupported, approximations, invalid, timestamp_regressions;
    uint64_t waveform_approximations, multiplier_remaps, attack_approximations;
    uint64_t waveform_remaps, attack_remaps, pan_mode_remaps, wt_envelope_remaps;
    uint64_t wt_keyscale_approximations;
    uint64_t gain_approximations, modulation_approximations;
    uint64_t filter_approximations;
    uint64_t missing_voice, missing_samples, stream_approximations;
    uint64_t rom_sample_bytes, rom_sample_uploads;
    uint64_t ignored_reads, guest_only, resets, fifo_resets, fifo_overflow;
    uint64_t inactive_slot_writes, polyphony_approximations;
    uint64_t delayed_bytes, delayed_commands, discarded_bytes;
    uint32_t active_fm, active_wt, keyed_fm, keyed_wt;
    uint32_t unsupported_control[0x234];
    uint32_t unsupported_host[4][64];
    uint8_t registers[0x234], main[4][64];
    uint8_t memory[MSM5XXX_MA7_MA5_RAM_SIZE];
    uint8_t known[MSM5XXX_MA7_MA5_RAM_SIZE / 8];
    uint8_t voices[64][64], voice_size[64];
    uint8_t fm_velocity[32];
    uint8_t fm_ar_source[32][4], wt_eg_source[32][3];
    uint8_t wt_keyscale[32];
    uint8_t waveform_map[32];
    uint16_t rom_sample_source[32], rom_sample_size[32];
    uint32_t rom_sample_target[32];
    unsigned rom_sample_count, rom_sample_next;
    uint8_t delayed[MSM5XXX_MA7_DELAY_CAPACITY];
    unsigned delayed_head, delayed_count, delayed_max;
    MSM5xxxMA7Cursor immediate, sequence;
    uint8_t index, bank, stream_active;
    bool initialized, failed, sequence_running, sequence_waiting;
    bool sequencer_quantized, voice_changed, had_notes;
} MSM5xxxMA7HwTranslate;

/* Callback receives physical Hw_WriteReg ports, not MA5 index/data offsets.
 * Preserve callback order for equal timestamps. Call advance before rendering
 * each chunk; do not render across next_event_ns (UINT64_MAX means none).
 * The guest device model remains the only source of reads/IRQs. */
void msm5xxx_ma7_hw_translate_init(MSM5xxxMA7HwTranslate *t,
    MSM5xxxMA7HwEmit emit, void *opaque);
bool msm5xxx_ma7_hw_translate_start(MSM5xxxMA7HwTranslate *t, uint64_t time_ns);
bool msm5xxx_ma7_hw_translate_bus(MSM5xxxMA7HwTranslate *t, uint64_t time_ns,
    unsigned offset, unsigned size, unsigned value, bool write);
bool msm5xxx_ma7_hw_translate_advance(MSM5xxxMA7HwTranslate *t,
                                     uint64_t time_ns);
bool msm5xxx_ma7_hw_translate_can_idle(const MSM5xxxMA7HwTranslate *t);
/* Optional user-supplied MA5 boot ROM (first 0x4000 memory bytes). No vendor
 * ROM/table data is embedded or required by the translator. */
bool msm5xxx_ma7_hw_translate_set_rom(MSM5xxxMA7HwTranslate *t,
                                     const uint8_t *rom, size_t size);
/* Optional runtime-derived nearest MA7 waveform indices. The default keeps
 * defined indices except 7 -> 28, with a counted spectral approximation.
 * Mismatched waveforms are counted even when a nearest mapping is supplied. */
bool msm5xxx_ma7_hw_translate_set_waveforms(MSM5xxxMA7HwTranslate *t,
                                           const uint8_t map[32]);
#endif
