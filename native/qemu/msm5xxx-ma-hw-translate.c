/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-ma-hw-translate.h"
#include <string.h>

static bool bad(MSM5xxxMAHwTranslate *t)
{
    if (t) { t->invalid++; }
    return false;
}

static void byte(MSM5xxxMAHwTranslate *t, uint64_t ns, unsigned port, unsigned v)
{
    t->emit(t->opaque, ns, port, 1, v, true);
    t->bus_writes++;
}

static void host(MSM5xxxMAHwTranslate *t, uint64_t ns, unsigned r, unsigned v)
{
    byte(t, ns, 0, r);
    byte(t, ns, 0x80, v);
}

static bool timestamp(MSM5xxxMAHwTranslate *t, uint64_t ns)
{
    if (!t || !t->emit || t->failed) { return false; }
    if (ns < t->last_ns) {
        t->timestamp_regressions++;
        t->failed = true;
        return false;
    }
    t->last_ns = ns;
    return true;
}

void msm5xxx_ma_hw_translate_init(MSM5xxxMAHwTranslate *t,
    MSM5xxxMAHwTranslateEmit emit, void *opaque)
{
    if (!t) { return; }
    memset(t, 0, sizeof(*t));
    t->emit = emit;
    t->opaque = opaque;
}

bool msm5xxx_ma_hw_translate_start(MSM5xxxMAHwTranslate *t, uint64_t ns)
{
    static const uint8_t init[][2] = {
        {0x04,0x80}, {0x04,0x00}, {0x11,0x4c}, {0x12,0x0c},
        {0x39,0x10}, {0x37,0xbc}, {0x27,0xf8}, {0x28,0xf8},
        {0x0c,0x06}, {0x0e,0x06}, {0x23,0x39}, {0x24,0x90},
        {0x25,0x04}, {0x26,0x02}, {0x38,0x01}, {0x29,0xf8},
        {0x2a,0xfa}, {0x2b,0xfa}, {0x26,0x01}
    };
    if (!timestamp(t, ns)) { return false; }
    if (t->initialized) { return true; }
    t->initialized = true;
    for (size_t i = 0; i < sizeof(init) / sizeof(init[0]); ++i) {
        host(t, ns, init[i][0], init[i][1]);
    }
    for (unsigned ch = 0; ch < 16; ++ch) {
        msm5xxx_ma_hw_translate_channel(t, ns, ch, 31, 16);
    }
    return true;
}

bool msm5xxx_ma_hw_translate_reset(MSM5xxxMAHwTranslate *t, uint64_t ns)
{
    if (!timestamp(t, ns)) { return false; }
    t->initialized = false;
    memset(t->fm_voice_size, 0, sizeof(t->fm_voice_size));
    memset(t->fm_channel, 0, sizeof(t->fm_channel));
    memset(t->wt_channel, 0, sizeof(t->wt_channel));
    return msm5xxx_ma_hw_translate_start(t, ns);
}

bool msm5xxx_ma_hw_translate_host(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned index, unsigned value)
{
    if (index >= 64 || value > 255 || (index == 4 && (value & 3))) {
        return bad(t);
    }
    if (!msm5xxx_ma_hw_translate_start(t, ns)) { return false; }
    host(t, ns, index, value);
    return true;
}

static unsigned slot_base(unsigned slot, bool wt)
{
    return (slot < 16 ? 6 * slot : 0x110 + 6 * (slot - 16)) + (wt ? 0x60 : 0);
}

bool msm5xxx_ma_hw_translate_reg(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned address, unsigned value)
{
    unsigned slot, field;
    bool fm, wt;
    if (address >= 0x234 || value > 127) { return bad(t); }
    if (!msm5xxx_ma_hw_translate_start(t, ns)) { return false; }
    byte(t, ns, 0, 2);
    if (address < 128) {
        byte(t, ns, 0x80, address | 0x80);
    } else {
        byte(t, ns, 0x80, address & 127);
        byte(t, ns, 0x80, (address >> 7) | 0x80);
    }
    byte(t, ns, 0x80, value | 0x80);
    t->register_writes++;
    if (t->max_packet_bytes < 3) { t->max_packet_bytes = 3; }
    fm = address < 0x60 || (address >= 0x110 && address < 0x170);
    wt = (address >= 0x60 && address < 0xc0) ||
         (address >= 0x170 && address < 0x1d0);
    if (fm || wt) {
        unsigned a = address - (wt ? 0x60 : 0);
        slot = a < 0x110 ? a / 6 : 16 + (a - 0x110) / 6;
        field = a < 0x110 ? a % 6 : (a - 0x110) % 6;
        if (field == 4) { t->pitch_updates++; }
        if (field == 5) {
            if (fm) { t->fm_channel[slot] = value & 15; }
            else { t->wt_channel[slot] = value & 15; }
            if (value & 64) {
                t->note_on++;
                if (wt) { t->adpcm_starts++; }
            } else {
                t->note_off++;
                if (wt) { t->adpcm_stops++; }
            }
        }
    }
    return true;
}

bool msm5xxx_ma_hw_translate_memory(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned address, const uint8_t *data, size_t size)
{
    if (!data || !size || address < 0x4000 || address >= 0x6000 ||
        size > 0x6000 - address) { return bad(t); }
    if (!msm5xxx_ma_hw_translate_start(t, ns)) { return false; }
    while (size) {
        /* Three address bytes plus one count byte leave sixty payload bytes
         * in the transport's sixty-four-byte service budget. */
        unsigned n = size < 60 ? (unsigned)size : 60;
        byte(t, ns, 0, 2);
        byte(t, ns, 0x80, address & 127);
        byte(t, ns, 0x80, (address >> 7) & 127);
        byte(t, ns, 0x80, (address >> 14) | 0x80);
        byte(t, ns, 0x80, n | 0x80);
        for (unsigned i = 0; i < n; ++i) { byte(t, ns, 0x80, data[i]); }
        if (t->max_packet_bytes < n + 4) { t->max_packet_bytes = n + 4; }
        t->memory_bytes += n;
        address += n;
        data += n;
        size -= n;
    }
    return true;
}

bool msm5xxx_ma_hw_translate_fm_voice(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned slot, const uint8_t *data, size_t size)
{
    unsigned n, pointer;
    if (!t || !data || slot >= 32 || size < 2) { return bad(t); }
    n = (data[1] & 7) < 2 ? 16 : 30;
    if (size < n) { return bad(t); }
    if (!msm5xxx_ma_hw_translate_start(t, ns)) { return false; }
    if (t->fm_voice_size[slot] != n || memcmp(t->fm_voice[slot], data, n)) {
        if (!msm5xxx_ma_hw_translate_memory(t, ns, 0x4000 + 32 * slot, data, n)) {
            return false;
        }
        memcpy(t->fm_voice[slot], data, n);
        t->fm_voice_size[slot] = n;
        t->voice_uploads++;
    }
    pointer = (0x4000 + 32 * slot) / 2;
    return msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, false), pointer >> 7) &&
           msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, false) + 1, pointer & 127);
}

static bool pitch(MSM5xxxMAHwTranslate *t, uint64_t ns, unsigned slot,
    unsigned fnum, unsigned block, bool direct, bool wt)
{
    if (slot >= 32 || fnum >= 1024 || block >= 8) { return bad(t); }
    return msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, wt) + 3,
               (direct ? 64 : 0) | (block << 3) | (fnum >> 7)) &&
           msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, wt) + 4, fnum & 127);
}

bool msm5xxx_ma_hw_translate_fm_pitch(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned slot, unsigned fnum, unsigned block, bool direct)
{
    return pitch(t, ns, slot, fnum, block, direct, false);
}

bool msm5xxx_ma_hw_translate_wt_pitch(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned slot, unsigned fnum, unsigned block, bool direct)
{
    return pitch(t, ns, slot, fnum, block, direct, true);
}

static bool key(MSM5xxxMAHwTranslate *t, uint64_t ns, unsigned slot,
    unsigned channel, bool on, bool wt)
{
    if (slot >= 32 || channel >= 16) { return bad(t); }
    return msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, wt) + 5,
                                       channel | (on ? 64 : 0));
}

bool msm5xxx_ma_hw_translate_fm_key(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned slot, unsigned channel, bool on)
{
    return key(t, ns, slot, channel, on, false);
}

bool msm5xxx_ma_hw_translate_wt_key(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned slot, unsigned channel, bool on)
{
    return key(t, ns, slot, channel, on, true);
}

static bool level(MSM5xxxMAHwTranslate *t, uint64_t ns, unsigned slot,
    unsigned value, bool wt)
{
    if (slot >= 32 || value >= 32) { return bad(t); }
    return msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, wt) + 2, value << 2);
}

bool msm5xxx_ma_hw_translate_fm_level(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned slot, unsigned level5)
{
    return level(t, ns, slot, level5, false);
}

bool msm5xxx_ma_hw_translate_wt_level(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned slot, unsigned level5)
{
    return level(t, ns, slot, level5, true);
}

bool msm5xxx_ma_hw_translate_channel(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned channel, unsigned volume5, unsigned pan5)
{
    if (channel >= 16 || volume5 >= 32 || pan5 >= 32) { return bad(t); }
    return msm5xxx_ma_hw_translate_reg(t, ns, 0xc0 + channel, volume5 << 2) &&
           msm5xxx_ma_hw_translate_reg(t, ns, 0xd0 + channel, pan5 << 2);
}

bool msm5xxx_ma_hw_translate_wt_voice(MSM5xxxMAHwTranslate *t, uint64_t ns,
    unsigned slot, unsigned address, const uint8_t data[13])
{
    if (slot >= 32 || (address & 1)) { return bad(t); }
    if (!msm5xxx_ma_hw_translate_memory(t, ns, address, data, 13)) { return false; }
    t->voice_uploads++;
    return msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, true), address >> 8) &&
           msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, true) + 1,
                                       (address >> 1) & 127);
}

bool msm5xxx_ma_hw_translate_all_off(MSM5xxxMAHwTranslate *t, uint64_t ns)
{
    if (!t) { return false; }
    for (unsigned slot = 0; slot < 32; ++slot) {
        /* DAMP resets envelopes even when the descriptor has XOF set. */
        if (!msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, false) + 5,
                                        t->fm_channel[slot] | 0x10) ||
            !msm5xxx_ma_hw_translate_reg(t, ns, slot_base(slot, true) + 5,
                                        t->wt_channel[slot] | 0x10)) {
            return false;
        }
    }
    return true;
}
