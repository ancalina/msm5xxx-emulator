/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-ma7-hw-translate.h"
#include <limits.h>
#include <string.h>

enum { FM_BASE = 0x10000, WT_BASE = 0x10800, FALLBACK_WAVE = 0x11000,
       SAMPLE_BASE = 0x12000 };

static bool reject(MSM5xxxMA7HwTranslate *t)
{
    if (t) { t->invalid++; t->failed = true; }
    return false;
}

static void out(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned port,
                unsigned value)
{
    if (t->failed) { return; }
    if (ns < t->last_emit_ns) { t->timestamp_regressions++; reject(t); return; }
    t->last_emit_ns = ns;
    t->emit(t->opaque, ns, port, value & 255);
    t->output_writes++;
}

static void main_reg(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned r,
                     unsigned v)
{
    out(t, ns, 1, r); out(t, ns, 2, v);
}

static void ctrl(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned r, unsigned v)
{
    out(t, ns, 3, r | 128); out(t, ns, 3, (v & 127) | 128);
}

static void memory(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned address,
                   const uint8_t *bytes, unsigned size)
{
    while (size) {
        unsigned n = size > 127 ? 127 : size;
        out(t, ns, 3, address & 127);
        out(t, ns, 3, (address >> 7) & 127);
        out(t, ns, 3, (address >> 14) | 128);
        out(t, ns, 3, n | 128);
        for (unsigned i = 0; i < n; i++) { out(t, ns, 3, bytes[i]); }
        address += n; bytes += n; size -= n;
    }
}

static void approx(MSM5xxxMA7HwTranslate *t, uint64_t *field)
{
    (*field)++; t->approximations++;
}

static bool known(const MSM5xxxMA7HwTranslate *t, unsigned a, unsigned n)
{
    if (a >= sizeof(t->memory) || n > sizeof(t->memory) - a) { return false; }
    for (unsigned i = 0; i < n; i++) {
        if (!(t->known[(a + i) / 8] & (1u << ((a + i) & 7)))) { return false; }
    }
    return true;
}

static unsigned base(unsigned slot, bool wt)
{
    return (slot < 16 ? slot * 6 : 0x110 + (slot - 16) * 6) + (wt ? 0x60 : 0);
}

static void select_slot(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned slot,
                        bool wt)
{
    ctrl(t, ns, 0, slot | (wt ? 64 : 0));
}

static void select_channel(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned ch)
{
    ctrl(t, ns, 11, ch);
}

static void set_voice(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned slot,
                      bool wt, const uint8_t *v, unsigned n)
{
    unsigned index = slot + (wt ? 32 : 0);
    unsigned address = (wt ? WT_BASE : FM_BASE) + slot * 64;
    if (t->voice_size[index] != n || memcmp(t->voices[index], v, n)) {
        memory(t, ns, address, v, n);
        memcpy(t->voices[index], v, n); t->voice_size[index] = n;
        t->voice_uploads++;
    }
    select_slot(t, ns, slot, wt);
    ctrl(t, ns, 1, address >> 15);
    ctrl(t, ns, 2, (address >> 8) & 127);
    ctrl(t, ns, 3, (address >> 1) & 127);
}

/* MA5 selects voice pan OR channel pan; MA7 adds them. Its no-pan flag also
 * needs channel-pan bypass, otherwise channel pan still affects the output. */
static void pan_mode(MSM5xxxMA7HwTranslate *t, uint8_t *v,
                     bool fixed, bool bypass)
{
    unsigned old = v[0] | (v[1] << 8);
    v[1] = (v[1] & ~0x30u) | ((fixed || bypass) ? 0x20 : 0) |
           (bypass ? 0x10 : 0);
    if (!fixed || bypass) { v[0] = (v[0] & 7) | 0x80; }
    if (old != (unsigned)(v[0] | (v[1] << 8))) { t->pan_mode_remaps++; }
}

/* Derived nearest-rate decisions, not an engine table. At these source EG
 * indices the lower MA7 five-bit step has the smaller log attack-time error.
 * Index52 is a rate-table discontinuity; AR0 and instantaneous AR15 stay put. */
static bool slower_attack(unsigned index)
{
    return (index >= 8 && index <= 56 && !(index & 3) && index != 52) ||
           index == 51 || index == 59;
}

static void fm_rates(MSM5xxxMA7HwTranslate *t, unsigned slot, uint8_t *v)
{
    unsigned b = base(slot, false);
    int bo = 1 - (v[0] & 3);
    for (unsigned i = 0; i < ((v[1] & 7) < 2 ? 2u : 4u); i++) {
        uint8_t *q = v + 2 + 10 * i;
        unsigned high = t->registers[b + 3], low = t->registers[b + 4];
        int block = ((high >> 3) & 7) + bo;
        unsigned fnum = ((high & 7) << 7) | low;
        if (q[0] & 4) {
            block = ((q[7] >> 2) & 7) + bo;
            fnum = ((q[7] & 3) << 8) | q[8];
        }
        if (block < 0) { block = 0; } if (block > 7) { block = 7; }
        unsigned key = (2 * (unsigned)block) | (fnum >> 9);
        if (!(q[0] & 1)) { key >>= 2; }
        unsigned ar = t->fm_ar_source[slot][i], index = 4 * ar + key;
        if (index > 63) { index = 63; }
        unsigned rate = 2 * ar;
        if (ar > 1 && ar < 15 && slower_attack(index)) {
            rate--; t->attack_remaps++;
        }
        q[2] = (q[2] & 15) | ((rate >> 1) << 4);
        q[5] = (q[5] & ~8u) | ((rate & 1) << 3);
    }
}

static void wt_rates(MSM5xxxMA7HwTranslate *t, unsigned slot, uint8_t *v)
{
    unsigned b = base(slot, true), high = t->registers[b + 3];
    unsigned key = (((high >> 3) & 7) * 2 | ((high & 7) >> 2)) >> 2;
    t->wt_keyscale[slot] = key;
    const uint8_t *p = t->wt_eg_source[slot];
    unsigned raw[4] = {p[0] >> 4, p[1] >> 4, p[1] & 15, p[2] >> 4};
    unsigned rate[4];
    /* MA5 WT always uses quarter key scaling. MA7 WT has only off/full KSR;
     * bake its nearest five-bit rates before key-on, leaving KSR off. */
    for (unsigned i = 0; i < 4; i++) {
        unsigned index = raw[i] ? 4 * raw[i] + key : 0;
        if (index > 63) { index = 63; }
        if (i == 3) {
            rate[i] = index / 2;
            if (index >= 60) { rate[i] = 30; }
            else if (index && !(index & 1) && slower_attack(index)) { rate[i]--; }
        } else { rate[i] = (index + 1) / 2; }
        if (rate[i] > 31) { rate[i] = 31; }
        if (rate[i] != 2 * raw[i]) { t->wt_envelope_remaps++; }
    }
    v[2] = (v[2] & 0x0a) | ((rate[0] >> 1) << 4);
    v[3] = ((rate[1] >> 1) << 4) | (rate[2] >> 1);
    v[4] = (v[4] & 15) | ((rate[3] >> 1) << 4);
    v[7] = (v[7] & 0xf0) | ((rate[0] & 1) << 1) | (rate[1] & 1) |
           ((rate[2] & 1) << 2) | ((rate[3] & 1) << 3);
}

static void pitch_voice(MSM5xxxMA7HwTranslate *t, uint64_t ns,
                        unsigned slot, bool wt)
{
    unsigned index = slot + (wt ? 32 : 0), n = t->voice_size[index];
    uint8_t v[64];
    if (!n) { return; }
    memcpy(v, t->voices[index], n);
    if (wt) { wt_rates(t, slot, v); } else { fm_rates(t, slot, v); }
    if (memcmp(v, t->voices[index], n)) { set_voice(t, ns, slot, wt, v, n); }
}

static void extended_voice(MSM5xxxMA7HwTranslate *t, unsigned slot, bool wt,
                           uint8_t *v, unsigned tail, unsigned ops)
{
    if (slot) { return; }
    const uint8_t *r = t->registers;
    /* MA5's global extended block belongs only to slot0. Its LPF model is
     * different (per-operator filtering in some algorithms), so preserve the
     * controls with the corresponding MA7 filtered algorithm and count it. */
    if (((r[0x219] >> 3) & 3) == (wt ? 3u : 2u)) {
        uint8_t *q = v + tail;
        unsigned offset = ((r[0x232] & 63) << 7) | r[0x233];
        v[1] |= 8;
        q[0] = r[0x21a] & 31;
        q[1] = ((r[0x229] >> 4) << 5) | ((r[0x229] & 8) << 1) |
               ((r[0x232] & 64) && !(r[0x229] & 8) ? 8 : 0) |
               (r[0x229] & 7);
        /* Source adds unsigned FC offset before clamping. Bake it into the
         * cutoffs; native offset control would discard its low three bits. */
        for (unsigned i = 0; i < 5; i++) {
            unsigned f = ((r[0x21b + 2 * i] << 7) | r[0x21c + 2 * i]) + offset;
            if (f < 8) { f = 8; } if (f > 8184) { f = 8184; }
            q[2 + i * 2] = f >> 8; q[3 + i * 2] = f;
        }
        for (unsigned i = 0; i < 4; i++) { q[12 + i] = r[0x225 + i] & 31; }
        approx(t, &t->filter_approximations);
    }
    if (!wt) {
        for (unsigned i = 0; i < ops; i++) {
            unsigned hi = r[0x22a + 2 * i], lo = r[0x22b + 2 * i];
            if (hi & 64) {
                uint8_t *op = v + 2 + i * 10;
                op[0] |= 4;
                op[7] = (((hi >> 3) & 7) << 2) | ((hi & 7) >> 1);
                op[8] = ((hi & 1) << 7) | lo;
            }
        }
    }
}

/* SR/RR/DR retain their base index. AR uses the nearest representable rate;
 * the one-entry table offset cannot be exactly removed at every key scale. */
static void fm_voice(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned slot)
{
    unsigned b = base(slot, false);
    unsigned a = (t->registers[b] << 8) | (t->registers[b + 1] << 1);
    uint8_t fallback[30] = {0}, v[64] = {0};
    const uint8_t *src;
    unsigned ops;
    if (!known(t, a, 2) || !known(t, a, (t->memory[a + 1] & 7) < 2 ? 16 : 30)) {
        /* A self-authored sine voice preserves note/pitch/timing when the
         * caller has not supplied the MA5 ROM. It is never reported exact. */
        fallback[0] = 0x81; fallback[1] = 0x20;
        fallback[3] = 0xc0; fallback[4] = 0xf0;
        fallback[5] = 0xfc; fallback[7] = 0x10;
        fallback[10] = 0xc0; fallback[11] = 0xf0;
        fallback[14] = 0x10;
        src = fallback; approx(t, &t->missing_voice);
    } else { src = t->memory + a; }
    ops = (src[1] & 7) < 2 ? 2 : 4;
    v[0] = src[0] & 0xfb; v[1] = src[1] & 0xf7;
    pan_mode(t, v, (src[1] & 0x20) != 0, (src[1] & 0x10) != 0);
    for (unsigned i = 0; i < ops; i++) {
        const uint8_t *p = src + 2 + 7 * i;
        uint8_t *q = v + 2 + 10 * i;
        unsigned multi = p[5] >> 4, wave = p[6] >> 3;
        memcpy(q, p, 5);
        q[0] &= 0xfb; /* MA5 reserved bit is MA7 fixed-oscillator mode. */
        q[4] &= 0x77;
        q[6] = (t->waveform_map[wave] << 3) | (p[6] & 7);
        t->fm_ar_source[slot][i] = p[2] >> 4;
        if (wave != t->waveform_map[wave]) { t->waveform_remaps++; }
        if (wave == 7 && t->waveform_map[wave] == 28) {
            /* The nearest spectrum is louder; eight 0.75dB TL steps also
             * minimize its isolated-wave level error. Saturation is lossy. */
            unsigned tl = (p[3] >> 2) + 8;
            if (tl > 63) { tl = 63; }
            q[3] = (tl << 2) | (p[3] & 3);
        }
        q[9] = (multi << 4) | (p[5] & 7);
        if (multi == 11 || multi == 13 || multi == 14) {
            multi = multi == 11 ? 10 : multi == 13 ? 12 : 15;
            q[9] = (multi << 4) | (p[5] & 7);
            t->multiplier_remaps++;
        }
        /* Actual pointer tables share these indices. Other waves have a
         * small phase-table difference, except 7 (substantial) and reserved
         * 15/23/31. Wave 31 is an external-wave slot without a source. */
        if (wave != 6 && wave != 14 &&
            !(wave >= 16 && wave <= 30 && wave != 23)) {
            approx(t, &t->waveform_approximations);
        }
        if (wave == 15 || wave == 23 || wave == 31) {
            q[6] &= 7; t->unsupported++;
        }
        if (p[2] >> 4) { approx(t, &t->attack_approximations); }
        if ((p[0] & 1) || (p[3] & 3) || (p[5] & 7) || (p[4] & 0x11)) {
            approx(t, &t->modulation_approximations);
        }
    }
    /* Only the source-selected slot0 engine gets the filter extension. */
    extended_voice(t, slot, false, v, 2 + ops * 10, ops);
    fm_rates(t, slot, v);
    set_voice(t, ns, slot, false, v, 2 + ops * 10 + 16);
}

static void wt_voice(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned slot)
{
    unsigned b = base(slot, true);
    unsigned a = (t->registers[b] << 8) | (t->registers[b + 1] << 1);
    uint8_t v[40] = {0};
    unsigned sample = 0, loop_start = 0, end = 0, fmt = 3;
    bool source = known(t, a, 13), stream = false;
    if (source) {
        const uint8_t *p = t->memory + a;
        fmt = p[1] & 3;
        sample = (p[7] << 8) | p[8];
        loop_start = (p[9] << 8) | p[10]; end = (p[11] << 8) | p[12];
        stream = (t->main[0][0x38] & 2) && (slot == 25 || slot == 26);
        v[0] = (p[0] & 0xf8) | 1; /* neutral MA7 BO; KSR is baked below */
        v[1] = p[1] & 0xc3;
        pan_mode(t, v, (p[0] & 1) != 0, (p[1] & 4) != 0);
        /* Both compact formats use SR, RR/DR, AR/SL. MA5 WT no-pan is
         * p1.bit2, which means noise on MA7 and must never be copied there. */
        v[2] = p[2] & 0xfa; v[3] = p[3]; v[4] = p[4];
        memcpy(t->wt_eg_source[slot], p + 2, 3);
        v[5] = p[5] & 0xfc; v[6] = p[6] & 0x77;
        if (p[0] & 2) { approx(t, &t->modulation_approximations); }
        if (stream && !loop_start && end) {
            approx(t, &t->stream_approximations);
            /* MA5's two stream channels read a live RAM ring. MA7 WT reads
             * our mirrored ring too, but its ADPCM loop predictor reset is
             * not identical. Count this approximation explicitly. */
        }
        if (loop_start > 32767 || end > 32767) { source = false; }
        unsigned samples = loop_start > end ? loop_start : end;
        unsigned bytes = fmt == 0 ? (samples + 1) / 2 : fmt == 1 ? 2 * samples : samples;
        if (!known(t, sample, bytes)) { source = false; }
        if (source) {
            unsigned mapped = 0;
            if (sample >= 0x4000) { mapped = SAMPLE_BASE + sample - 0x4000; }
            else {
                for (unsigned i = 0; i < t->rom_sample_count; i++) {
                    if (t->rom_sample_source[i] == sample && t->rom_sample_size[i] >= bytes) {
                        mapped = t->rom_sample_target[i]; break;
                    }
                }
                if (!mapped && t->rom_sample_count < 32 && bytes <= 0x12000 - t->rom_sample_next) {
                    unsigned i = t->rom_sample_count++;
                    mapped = t->rom_sample_next;
                    t->rom_sample_source[i] = sample; t->rom_sample_size[i] = bytes;
                    t->rom_sample_target[i] = mapped; t->rom_sample_next += (bytes + 1) & ~1u;
                    memory(t, ns, mapped, t->memory + sample, bytes);
                    t->rom_sample_bytes += bytes; t->rom_sample_uploads++;
                }
                if (!mapped) { source = false; }
            }
            if ((mapped & 1) || mapped + bytes > 0x13fff) { source = false; }
            sample = mapped;
        }
        if (p[4] >> 4) { approx(t, &t->attack_approximations); }
    }
    if (!source) {
        memset(v, 0, sizeof(v));
        v[0] = 0x81; v[1] = 0x23;
        v[3] = 0xc0; v[4] = 0xf0;
        memcpy(t->wt_eg_source[slot], v + 2, 3);
        sample = FALLBACK_WAVE; loop_start = 0; end = 64; fmt = 3;
        approx(t, &t->missing_samples);
    }
    v[1] = (v[1] & 0xfc) | fmt;
    v[8] = (sample >> 9) & 255; v[9] = (sample >> 1) & 255;
    v[10] = loop_start >> 8; v[11] = loop_start;
    v[12] = end >> 8; v[13] = end;
    extended_voice(t, slot, true, v, 14, 0);
    wt_rates(t, slot, v);
    set_voice(t, ns, slot, true, v, 39);
}

static void slot_reg(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned slot,
                     bool wt, unsigned field, unsigned value)
{
    unsigned b = base(slot, wt);
    uint32_t bit = UINT32_C(1) << slot;
    uint32_t *active = wt ? &t->active_wt : &t->active_fm;
    uint32_t *keyed = wt ? &t->keyed_wt : &t->keyed_fm;
    select_slot(t, ns, slot, wt);
    switch (field) {
    case 0: break; /* high voice address byte only latches */
    case 1:
        if (wt) { wt_voice(t, ns, slot); } else { fm_voice(t, ns, slot); }
        break;
    case 2:
        ctrl(t, ns, 6, value & 0x7c);
        if (!wt) { t->fm_velocity[slot] = value & 0x7c; }
        approx(t, &t->gain_approximations);
        if (value & 3) { t->guest_only++; } /* LED/motor stay guest-owned */
        break;
    case 3: break; /* high pitch byte only latches */
    case 4:
        if (!wt) { pitch_voice(t, ns, slot, false); }
        else if (*keyed & bit) {
            unsigned key = ((t->registers[b + 3] >> 3) & 7) >> 1;
            if (key != t->wt_keyscale[slot]) {
                /* Reissuing WT SetVoice here would reset its ADPCM decoder.
                 * Preserve live pitch and defer the EG-rate change to key-on. */
                approx(t, &t->wt_keyscale_approximations);
            }
        }
        ctrl(t, ns, 7, t->registers[b + 3] & 0x3f);
        ctrl(t, ns, 8, value);
        /* MA5 EXCH bypasses channel effects and uses unity channel 16. */
        ctrl(t, ns, 9, (t->registers[b + 3] & 64) ? 16 : t->registers[b + 5] & 15);
        t->pitch_updates++;
        break;
    case 5:
        if (!t->voice_size[slot + (wt ? 32 : 0)] && (value & 64)) {
            if (wt) { wt_voice(t, ns, slot); } else { fm_voice(t, ns, slot); }
        }
        if (wt && (value & 64) && !(*keyed & bit)) {
            pitch_voice(t, ns, slot, true);
        }
        ctrl(t, ns, 9, (t->registers[b + 3] & 64) ? 16 : value & 15);
        ctrl(t, ns, 10, value & 0x70);
        if (value & 64) {
            t->note_on++; t->had_notes = true; *keyed |= bit; *active |= bit;
            if (wt) {
                t->wt_note_on++;
                if ((t->main[0][0x38] & 2) && (slot == 25 || slot == 26)) {
                    t->stream_note_on++; t->stream_active |= 1u << (slot - 25);
                }
            } else { t->fm_note_on++; }
        } else {
            t->note_off++; *keyed &= ~bit;
            if (value & 16) { *active &= ~bit; }
            if (wt && (slot == 25 || slot == 26)) { t->stream_active &= ~(1u << (slot - 25)); }
        }
        break;
    }
}

static void control(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned a,
                    unsigned value)
{
    if (a >= sizeof(t->registers)) { reject(t); return; }
    bool terminal = (value & 128) != 0;
    value &= 127; t->registers[a] = value; t->register_writes++;
    if (a < 0xc0 || (a >= 0x110 && a < 0x1d0)) {
        bool upper = a >= 0x110;
        unsigned x = upper ? a - 0x110 : a;
        bool wt = x >= 0x60;
        if (wt) { x -= 0x60; }
        unsigned slot = x / 6 + (upper ? 16 : 0);
        if (!wt && upper && !(t->main[0][0x38] & 1)) {
            t->inactive_slot_writes++; t->guest_only++;
        } else if (wt && upper && ((t->main[0][0x38] & 4) && a < 0x1a6)) {
            t->unsupported_control[a]++; t->unsupported++;
        } else if (wt && upper && (t->main[0][0x38] & 8) && a >= 0x1b2) {
            t->unsupported_control[a]++; t->unsupported++;
        } else { slot_reg(t, ns, slot, wt, x % 6, value); }
    } else if (a < 0xe0) {
        select_channel(t, ns, a & 15);
        ctrl(t, ns, a < 0xd0 ? 12 : 13, value & 0x7d);
        approx(t, &t->gain_approximations);
    } else if (a < 0xf0) {
        select_channel(t, ns, a & 15);
        /* MA7 hold is bit0. Tremolo1 makes its AM stage follow the voice's
         * depth, as MA5 does; tremolo0 incorrectly forces the shallowest AM. */
        ctrl(t, ns, 14, 0x10 | ((value >> 4) & 1));
        /* The native nonextended depth codes already implement the source
         * depth ladder. Source bit6 is ignored by the MA5 hardware path. */
        ctrl(t, ns, 15, value & 7);
        if (value & 0x40) { t->guest_only++; }
        if (value & 0x47) { approx(t, &t->modulation_approximations); }
    } else if (a < 0x110) {
        if (a & 1) {
            select_channel(t, ns, (a - 0xf0) / 2);
            ctrl(t, ns, 16, t->registers[a - 1]);
            ctrl(t, ns, 17, value & 0x7e);
        }
    } else if (a == 0x1e0) {
        if (value & 1) { t->sequence_running = false; }
        t->guest_only++;
    } else if ((a >= 0x1d0 && a < 0x1dc) || a == 0x1de || a == 0x1df) {
        t->guest_only++; /* event/IRQ data has no audio side effect */
    } else if (a >= 0x219) {
        if (terminal) {
            if (t->voice_size[0]) { fm_voice(t, ns, 0); }
            if (t->voice_size[32]) { wt_voice(t, ns, 0); }
            approx(t, &t->filter_approximations);
        }
    } else {
        t->unsupported_control[a]++; t->unsupported++;
    }
}

static void write_memory(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned a,
                         unsigned v)
{
    if (a < 0x4000 || a >= sizeof(t->memory)) {
        t->unsupported++; return; /* MA5 ignores writes outside SRAM */
    }
    uint8_t byte = v;
    t->memory[a] = byte; t->known[a / 8] |= 1u << (a & 7); t->memory_bytes++;
    memory(t, ns, SAMPLE_BASE + a - 0x4000, &byte, 1);
}

static void parser_byte(MSM5xxxMA7HwTranslate *t, MSM5xxxMA7Cursor *c,
                        uint64_t ns, unsigned v, bool delayed)
{
    unsigned p = v & 127;
    switch (c->phase) {
    case 0: c->delay = p; c->phase = v & 128 ? 3 : 1; break;
    case 1: c->delay |= p << 7; c->phase = v & 128 ? 3 : 2; break;
    case 2: c->delay |= p << 14; c->phase = 3; break;
    case 3: c->address = p; c->phase = v & 128 ? 8 : 4; break;
    case 4: c->address |= p << 7; c->phase = v & 128 ? 8 : 5; break;
    case 5: c->address |= p << 14; c->phase = 6; break;
    case 6:
        c->count = p;
        c->phase = v & 128 ? (p ? 10 : delayed ? 0 : 3) : 7;
        break;
    case 7:
        c->count |= p << 7;
        c->phase = c->count ? 10 : delayed ? 0 : 3;
        break;
    case 8: /* immediate register run (delayed promotes to9 first) */
    case 9:
        control(t, ns, c->address++, v);
        if (v & 128) { c->phase = delayed ? 0 : 3; }
        break;
    case 10: /* immediate memory run */
    case 11:
        write_memory(t, ns, c->address++, v);
        if (!--c->count) { c->phase = delayed ? 0 : 3; }
        break;
    default: reject(t); break;
    }
    if (delayed && (c->phase == 8 || c->phase == 10)) {
        if (UINT64_MAX - t->sequence_due_q16 < ((uint64_t)c->delay << 16)) {
            reject(t); return;
        }
        t->sequence_due_q16 += (uint64_t)c->delay << 16;
        t->sequence_waiting = true;
    }
}

static void clock_add(MSM5xxxMA7HwTranslate *t, uint64_t delta_ns)
{
    uint64_t denominator = t->tick_period_q16 * UINT64_C(1000000);
    __uint128_t n = (__uint128_t)delta_ns * (UINT64_C(1) << 32) + t->sequencer_remainder;
    if (!denominator) { return; }
    uint64_t add = (uint64_t)(n / denominator);
    t->sequencer_remainder = (uint64_t)(n % denominator);
    if (UINT64_MAX - t->sequencer_q16 < add) { reject(t); return; }
    t->sequencer_q16 += add;
}

static uint64_t until_due(const MSM5xxxMA7HwTranslate *t)
{
    if (t->sequence_due_q16 <= t->sequencer_q16) { return 0; }
    __uint128_t n = (__uint128_t)(t->sequence_due_q16 - t->sequencer_q16) *
                    t->tick_period_q16 * UINT64_C(1000000);
    if (n > t->sequencer_remainder) { n -= t->sequencer_remainder; } else { return 0; }
    n = (n + ((UINT64_C(1) << 32) - 1)) >> 32;
    return n > UINT64_MAX ? UINT64_MAX : (uint64_t)n;
}

static void drain(MSM5xxxMA7HwTranslate *t, uint64_t horizon)
{
    t->next_event_ns = UINT64_MAX;
    while (!t->failed && t->sequence_running && t->delayed_count) {
        if (t->sequence_waiting) {
            uint64_t wait = until_due(t);
            if (wait > horizon - t->clock_ns) {
                clock_add(t, horizon - t->clock_ns);
                t->clock_ns = horizon;
                wait = until_due(t);
                t->next_event_ns = UINT64_MAX - horizon < wait ? UINT64_MAX : horizon + wait;
                return;
            }
            clock_add(t, wait); t->clock_ns += wait;
            t->sequence_waiting = false;
            t->sequence.phase = t->sequence.phase == 8 ? 9 : 11;
            t->delayed_commands++;
        }
        unsigned v = t->delayed[t->delayed_head];
        t->delayed_head = (t->delayed_head + 1) % MSM5XXX_MA7_DELAY_CAPACITY;
        t->delayed_count--;
        parser_byte(t, &t->sequence, t->clock_ns, v, true);
    }
    /* The source DLL's sequence counter stops while its input FIFO is empty.
     * Therefore silence and starvation are not accumulated as catch-up debt. */
    t->clock_ns = horizon;
}

static void reset_state(MSM5xxxMA7HwTranslate *t, uint64_t ns)
{
    memset(t->registers, 0, sizeof(t->registers));
    memset(t->main, 0, sizeof(t->main));
    memset(t->memory + 0x4000, 0, 0x2000);
    memset(t->known + 0x4000 / 8, 255, 0x2000 / 8);
    memset(t->voice_size, 0, sizeof(t->voice_size));
    memset(t->fm_velocity, 0, sizeof(t->fm_velocity));
    memset(t->fm_ar_source, 0, sizeof(t->fm_ar_source));
    memset(t->wt_eg_source, 0, sizeof(t->wt_eg_source));
    memset(t->wt_keyscale, 0, sizeof(t->wt_keyscale));
    memset(&t->immediate, 0, sizeof(t->immediate));
    memset(&t->sequence, 0, sizeof(t->sequence));
    t->immediate.phase = 3;
    t->index = t->bank = t->stream_active = 0;
    t->delayed_head = t->delayed_count = 0;
    t->active_fm = t->active_wt = t->keyed_fm = t->keyed_wt = 0;
    t->had_notes = false;
    t->rom_sample_count = 0; t->rom_sample_next = FALLBACK_WAVE + 64;
    t->sequence_running = t->sequence_waiting = false;
    t->sequencer_q16 = t->sequence_due_q16 = t->sequencer_remainder = 0;
    t->tick_period_q16 = (UINT64_C(1085) * 3684 << 16) / 1000000;
    t->clock_ns = ns; t->next_event_ns = UINT64_MAX;
    main_reg(t, ns, 0, 0x80); main_reg(t, ns, 0, 0);
    main_reg(t, ns, 1, 0xf0); main_reg(t, ns, 1, 0);
    main_reg(t, ns, 11, 0);
    main_reg(t, ns, 0x30, 0); /* stop DSP2, preserve its dry pass-through */
    main_reg(t, ns, 0x18, 124); main_reg(t, ns, 0x19, 124);
    main_reg(t, ns, 0x1a, 124); main_reg(t, ns, 0x1b, 124);
    main_reg(t, ns, 0x1d, 0); /* no HV traffic is fabricated */
    main_reg(t, ns, 0x23, 0); main_reg(t, ns, 0x28, 0);
    /* Every normal channel initially uses extra channel0. Its reset volume
     * is 25, not unity31, causing an otherwise unexplained -3.62dB stage. */
    ctrl(t, ns, 0x72, 0); ctrl(t, ns, 0x73, 124);
    ctrl(t, ns, 0x74, 64);
    for (unsigned ch = 0; ch <= 16; ch++) {
        select_channel(t, ns, ch);
        ctrl(t, ns, 12, ch == 16 ? 125 : 97);
        ctrl(t, ns, 13, 65); ctrl(t, ns, 14, 0x10); ctrl(t, ns, 15, 0);
        ctrl(t, ns, 16, 8); ctrl(t, ns, 17, 0); /* unity pitch ratio */
        ctrl(t, ns, 21, 0); ctrl(t, ns, 22, 0); ctrl(t, ns, 23, 124);
    }
    memset(t->registers + 0xc0, 0x60, 16);
    memset(t->registers + 0xd0, 0x3c, 16);
    for (unsigned ch = 0; ch < 16; ch++) { t->registers[0xf0 + 2 * ch] = 8; }
    /* Self-authored triangle, used only for explicitly counted missing WT
     * data. It is not copied from a library ROM. */
    uint8_t triangle[64];
    for (unsigned i = 0; i < 64; i++) {
        int x = i < 16 ? (int)i * 7 : i < 48 ? 224 - (int)i * 7 : (int)i * 7 - 448;
        triangle[i] = (uint8_t)(int8_t)x;
    }
    memory(t, ns, FALLBACK_WAVE, triangle, sizeof(triangle));
}

void msm5xxx_ma7_hw_translate_init(MSM5xxxMA7HwTranslate *t,
    MSM5xxxMA7HwEmit emit, void *opaque)
{
    if (!t) { return; }
    memset(t, 0, sizeof(*t)); t->emit = emit; t->opaque = opaque;
    t->next_event_ns = UINT64_MAX;
    for (unsigned i = 0; i < 32; i++) { t->waveform_map[i] = i; }
    t->waveform_map[7] = 28;
}

bool msm5xxx_ma7_hw_translate_start(MSM5xxxMA7HwTranslate *t, uint64_t ns)
{
    if (!t || !t->emit || t->failed) { return false; }
    if (!t->initialized) {
        t->initialized = true; t->last_ns = ns; reset_state(t, ns);
    }
    return !t->failed;
}

bool msm5xxx_ma7_hw_translate_advance(MSM5xxxMA7HwTranslate *t, uint64_t ns)
{
    if (!msm5xxx_ma7_hw_translate_start(t, ns)) { return false; }
    if (ns < t->last_ns) { t->timestamp_regressions++; return reject(t); }
    t->last_ns = ns; drain(t, ns);
    return !t->failed;
}

static void host(MSM5xxxMA7HwTranslate *t, uint64_t ns, unsigned r, unsigned v)
{
    unsigned bank = r < 5 ? 0 : t->bank;
    unsigned old = t->main[bank][r];
    t->main[bank][r] = v;
    if (r == 4) {
        if ((v & 0x80) && !(old & 0x80)) {
            unsigned index = t->index;
            t->discarded_bytes += t->delayed_count;
            reset_state(t, ns); t->resets++;
            t->index = index; t->main[0][4] = v;
        } else {
            unsigned edge = v & ~old;
            if (edge & 0x50) { memset(&t->immediate, 0, sizeof(t->immediate)); t->immediate.phase = 3; }
            if (edge & 0x20) {
                t->discarded_bytes += t->delayed_count;
                t->delayed_head = t->delayed_count = 0;
                memset(&t->sequence, 0, sizeof(t->sequence));
                t->sequence_waiting = false; t->fifo_resets++;
            } else if (edge & 4) {
                memset(&t->sequence, 0, sizeof(t->sequence)); t->sequence_waiting = false;
            }
            t->bank = v & 3;
            t->main[0][4] = ~(v & old & 0xfc) & v;
        }
        return;
    }
    if (bank) {
        /* Bank1/2 timing/analog controls and bank3 digital effects have no
         * shared MA7 register encoding. Preserve them diagnostically. */
        t->unsupported_host[bank][r]++; t->unsupported++; return;
    }
    switch (r) {
    case 0x24: {
        unsigned ms = (t->main[0][0x23] << 6) | (v >> 2);
        t->tick_period_q16 = (UINT64_C(1085) * ms << 16) / 1000000;
        if (!t->tick_period_q16) { t->tick_period_q16 = 1; t->unsupported++; }
        t->sequencer_remainder = 0;
        break;
    }
    case 0x26:
        if (v & 2) { t->sequencer_q16 = t->sequence_due_q16 = t->sequencer_remainder = 0; }
        t->sequence_running = (v & 1) != 0; t->clock_ns = ns;
        t->main[0][r] = v & ~2u;
        break;
    case 0x27: case 0x28: /* MA5 master: five-bit gain plus shift bits */
        main_reg(t, ns, r == 0x27 ? 0x18 : 0x19, ((v >> 3) << 2) | (v & 3));
        approx(t, &t->gain_approximations); break;
    case 0x29: case 0x2a:
        main_reg(t, ns, r == 0x29 ? 0x1a : 0x1b, ((v >> 3) << 2) | (v & 3));
        approx(t, &t->gain_approximations); break;
    case 0x2b:
        /* Stream aliases use the WT output; no separate gain on MA7. */
        approx(t, &t->stream_approximations); break;
    case 0x38:
        if (v & 12) { t->unsupported_host[0][r]++; t->unsupported++; }
        if ((v ^ old) & 1) {
            for (unsigned slot = 16; slot < 32; slot++) {
                select_slot(t, ns, slot, false);
                ctrl(t, ns, 6, (v & 1) ? t->fm_velocity[slot] : 0);
            }
            /* Muting preserves the allocation and key flags. Unlike MA5's
             * 16-slot loop, MA7 still advances these muted slots internally. */
            approx(t, &t->polyphony_approximations);
        }
        break;
    case 0x37:
        if ((v ^ old) & 0x34) { approx(t, &t->modulation_approximations); }
        break;
    default:
        /* Remaining bank0 registers are clocks, power, IRQ masks, counters,
         * FIFO thresholds or status. The guest model retains these. */
        t->guest_only++; break;
    }
}

bool msm5xxx_ma7_hw_translate_bus(MSM5xxxMA7HwTranslate *t, uint64_t ns,
    unsigned offset, unsigned size, unsigned value, bool write)
{
    if (!msm5xxx_ma7_hw_translate_advance(t, ns)) { return false; }
    if (!write) { t->ignored_reads++; return true; }
    if (size != 1 || value > 255 || (offset != 0 && offset != 2 && offset != 0x80)) {
        return reject(t);
    }
    t->bus_writes++;
    if (!offset) { t->index = value & 63; return true; }
    if (t->index == 1) {
        if (t->delayed_count == MSM5XXX_MA7_DELAY_CAPACITY) {
            /* MA-5 hardware drops a byte written to a full delayed FIFO. */
            t->fifo_overflow++; drain(t, ns); return !t->failed;
        }
        unsigned tail = (t->delayed_head + t->delayed_count) % MSM5XXX_MA7_DELAY_CAPACITY;
        t->delayed[tail] = value; t->delayed_count++; t->delayed_bytes++;
        if (t->delayed_count > t->delayed_max) { t->delayed_max = t->delayed_count; }
    } else if (t->index == 2) {
        parser_byte(t, &t->immediate, ns, value, false);
    } else if (t->index == 3) { t->guest_only++; }
    else { host(t, ns, t->index, value); }
    drain(t, ns);
    return !t->failed;
}

bool msm5xxx_ma7_hw_translate_can_idle(const MSM5xxxMA7HwTranslate *t)
{
    return t && t->initialized && !t->failed && t->note_on == 0 && !t->had_notes && !t->active_fm && !t->active_wt &&
           !t->stream_active && !t->delayed_count && !t->sequence_waiting;
}

bool msm5xxx_ma7_hw_translate_set_rom(MSM5xxxMA7HwTranslate *t,
                                     const uint8_t *rom, size_t size)
{
    if (!t || !rom || size != 0x4000 || t->initialized) { return false; }
    memcpy(t->memory, rom, size); memset(t->known, 255, size / 8);
    return true;
}

bool msm5xxx_ma7_hw_translate_set_waveforms(MSM5xxxMA7HwTranslate *t,
                                           const uint8_t map[32])
{
    if (!t || !map || t->initialized) { return false; }
    for (unsigned i = 0; i < 32; i++) { if (map[i] >= 32) { return false; } }
    memcpy(t->waveform_map, map, 32); return true;
}
