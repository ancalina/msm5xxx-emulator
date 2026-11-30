/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-ma3-hw-translate.h"
#include <string.h>

static unsigned fm_source_base(unsigned slot)
{
    return slot < 16u ? 6u * slot : 0xe0u + 6u * (slot - 16u);
}

static unsigned fm_target_base(unsigned slot)
{
    return slot < 16u ? 6u * slot : 0x110u + 6u * (slot - 16u);
}

static unsigned voice_address(const MSM5xxxMA3Audio *s, unsigned base)
{
    return ((unsigned)(s->reg[base] & 0x7fu) << 8) |
           ((unsigned)(s->reg[base + 1u] & 0x7fu) << 1);
}

static unsigned be16(const uint8_t *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}

static bool sync_ram(MSM5xxxMA3HwTranslate *t, const MSM5xxxMA3Audio *s,
                     uint64_t ns, unsigned address, unsigned length)
{
    unsigned begin, end, i;
    if (address < 0x4000u || address >= 0x6000u ||
        length > 0x6000u - address) {
        t->invalid_descriptors++;
        t->target->unsupported++;
        return false;
    }
    end = address + length;
    for (i = address; i < end;) {
        unsigned r = i - 0x4000u;
        if ((t->ram_valid[r / 8u] & (1u << (r % 8u))) &&
            t->ram[r] == s->memory[i]) {
            i++;
            continue;
        }
        begin = i++;
        while (i < end) {
            r = i - 0x4000u;
            if ((t->ram_valid[r / 8u] & (1u << (r % 8u))) &&
                t->ram[r] == s->memory[i]) {
                break;
            }
            i++;
        }
        if (!msm5xxx_ma_hw_translate_memory(t->target, ns, begin,
                                             s->memory + begin, i - begin)) {
            return false;
        }
        t->ram_syncs++;
        for (unsigned a = begin; a < i; a++) {
            r = a - 0x4000u;
            t->ram[r] = s->memory[a];
            t->ram_valid[r / 8u] |= (uint8_t)(1u << (r % 8u));
        }
    }
    return true;
}

static void rom_approximation(MSM5xxxMA3HwTranslate *t)
{
    /* ponytail: retain the target ROM address; use an explicit ROM map when
     * independent hardware vectors establish matching voice/sample contents. */
    t->rom_approximations++;
    t->target->approximations++;
}

static bool channel(MSM5xxxMA3HwTranslate *t, const MSM5xxxMA3Audio *s,
                    uint64_t ns, unsigned ch)
{
    for (unsigned a = 0x90u + ch; a < 0xc0u; a += 16u) {
        if (!msm5xxx_ma_hw_translate_reg(t->target, ns, a + 0x30u,
                                         s->reg[a])) return false;
    }
    for (unsigned a = 0xc0u + 2u * ch; a < 0xc2u + 2u * ch; a++) {
        if (!msm5xxx_ma_hw_translate_reg(t->target, ns, a + 0x30u,
                                         s->reg[a])) return false;
    }
    return true;
}

static bool fm_prepare(MSM5xxxMA3HwTranslate *t, const MSM5xxxMA3Audio *s,
                       uint64_t ns, unsigned slot)
{
    unsigned base = fm_source_base(slot);
    unsigned address = voice_address(s, base);
    if (address < 0x4000u) {
        rom_approximation(t);
    } else {
        unsigned bytes;
        if (address + 2u > MSM5XXX_MA3_ADDRESS_SPACE) {
            t->invalid_descriptors++;
            t->target->unsupported++;
            return false;
        }
        bytes = (s->memory[address + 1u] & 7u) < 2u ? 16u : 30u;
        if (!sync_ram(t, s, ns, address, bytes)) return false;
        t->target->voice_uploads++;
    }
    /* Re-latch the pointer after RAM upload; the target loads its descriptor
     * on the low address byte. Preserve pitch, level and mode bits verbatim. */
    for (unsigned i = 0; i < 5u; i++) {
        if (!msm5xxx_ma_hw_translate_reg(t->target, ns,
                                         fm_target_base(slot) + i,
                                         s->reg[base + i])) return false;
    }
    return true;
}

static bool wt_prepare(MSM5xxxMA3HwTranslate *t, const MSM5xxxMA3Audio *s,
                       uint64_t ns, unsigned slot)
{
    unsigned base = 0x60u + 6u * slot;
    unsigned address = voice_address(s, base);
    if (address < 0x4000u) {
        rom_approximation(t);
    } else {
        const uint8_t *d;
        unsigned start, end, loop, format, bytes;
        if (address >= 0x5ff3u) {
            t->invalid_descriptors++;
            t->target->unsupported++;
            return false;
        }
        d = s->memory + address;
        start = be16(d + 7u);
        loop = be16(d + 9u);
        end = be16(d + 11u);
        format = d[1] & 3u;
        bytes = format == 0u ? (end + 1u) / 2u :
                format == 1u ? end * 2u : end;
        if (start >= 0x6000u || bytes > 0x6000u - start || loop > end) {
            t->invalid_descriptors++;
            t->target->unsupported++;
            return false;
        }
        if (start < 0x4000u) {
            rom_approximation(t);
            if (start + bytes > 0x4000u &&
                !sync_ram(t, s, ns, 0x4000u, start + bytes - 0x4000u)) {
                return false;
            }
        } else if (bytes && !sync_ram(t, s, ns, start, bytes)) {
            return false;
        }
        if (!sync_ram(t, s, ns, address, 13u)) return false;
        t->target->voice_uploads++;
    }
    for (unsigned i = 0; i < 5u; i++) {
        if (!msm5xxx_ma_hw_translate_reg(t->target, ns, base + i,
                                         s->reg[base + i])) return false;
    }
    return true;
}

void msm5xxx_ma3_hw_translate_init(MSM5xxxMA3HwTranslate *t,
                                  MSM5xxxMAHwTranslate *target)
{
    if (!t) return;
    memset(t, 0, sizeof(*t));
    t->target = target;
}

bool msm5xxx_ma3_hw_translate_operation(MSM5xxxMA3HwTranslate *t,
    const MSM5xxxMA3Audio *s, const MSM5xxxMA3Operation *op)
{
    unsigned address, slot, field, base, mapped;
    bool wt = false;
    if (!t || !t->target || !s || !op) return false;
    if (op->kind != MSM5XXX_MA3_OP_REGISTER_WRITE) return true;
    t->operations++;
    if (op->bank) {
        t->unsupported_banks++;
        t->target->unsupported++;
        return true;
    }
    address = op->address;
    if (address < 0x60u) {
        slot = address / 6u;
        field = address % 6u;
        base = 6u * slot;
        mapped = address;
    } else if (address < 0x90u) {
        slot = (address - 0x60u) / 6u;
        field = (address - 0x60u) % 6u;
        base = 0x60u + 6u * slot;
        mapped = address;
        wt = true;
    } else if (address < 0xe0u) {
        return msm5xxx_ma_hw_translate_reg(t->target, op->timestamp_ns,
                                            address + 0x30u, op->value);
    } else if (address < 0x140u) {
        slot = 16u + (address - 0xe0u) / 6u;
        field = (address - 0xe0u) % 6u;
        base = fm_target_base(slot);
        mapped = base + field;
    } else {
        /* Sequencing, timer, IRQ and cursor registers remain source-owned.
         * Forwarding them would address unrelated target slot registers. */
        t->skipped_controls++;
        t->target->unsupported++;
        return true;
    }
    if (field == 5u) {
        unsigned ch = op->value & 15u;
        bool *active = wt ? &t->wt_active[slot] : &t->fm_active[slot];
        uint8_t *old_ch = wt ? &t->wt_channel[slot] : &t->fm_channel[slot];
        if (op->value & 0x40u) {
            if (!(wt ? wt_prepare(t, s, op->timestamp_ns, slot) :
                       fm_prepare(t, s, op->timestamp_ns, slot))) {
                /* A malformed new descriptor must not leave the old note on. */
                if (*active) {
                    (void)msm5xxx_ma_hw_translate_reg(t->target,
                        op->timestamp_ns, base + 5u, 0x30u | *old_ch);
                }
                *active = false;
                return !t->target->failed;
            }
            if (!channel(t, s, op->timestamp_ns, ch)) return false;
            *active = true;
            *old_ch = (uint8_t)ch;
        } else {
            if (!*active || (!wt && *old_ch != ch)) {
                t->stale_keyoffs++;
                return true;
            }
            *active = false;
        }
    }
    return msm5xxx_ma_hw_translate_reg(t->target, op->timestamp_ns,
                                        mapped, op->value);
}

static bool sync_live_upload(MSM5xxxMA3HwTranslate *t,
                             const MSM5xxxMA3Audio *s, uint64_t ns)
{
    for (unsigned slot = 0; slot < 8u; slot++) {
        const uint8_t *d;
        unsigned address, start, end, count;
        if (!t->wt_active[slot]) continue;
        address = voice_address(s, 0x60u + slot * 6u);
        if (address < 0x4000u || address >= 0x5ff3u) continue;
        d = s->memory + address;
        start = be16(d + 7u);
        count = be16(d + 11u);
        count = (d[1] & 3u) == 0u ? (count + 1u) / 2u :
                (d[1] & 3u) == 1u ? count * 2u : count;
        if (start >= 0x6000u || count > 0x6000u - start) continue;
        end = start + count;
        if (start < t->upload_start) start = t->upload_start;
        if (end > t->upload_end) end = t->upload_end;
        if (start < end && !sync_ram(t, s, ns, start, end - start)) return false;
    }
    return true;
}

bool msm5xxx_ma3_hw_translate_after_write(MSM5xxxMA3HwTranslate *t,
    const MSM5xxxMA3Audio *s, uint64_t ns, bool status, uint8_t value)
{
    if (!t || !t->target || !s) return false;
    if (status) return true;
    if (s->mode == 4u && (value & 0x80u)) {
        memset(t->ram_valid, 0, sizeof(t->ram_valid));
        memset(t->fm_active, 0, sizeof(t->fm_active));
        memset(t->wt_active, 0, sizeof(t->wt_active));
        t->upload_active = false;
        t->resets++;
        return msm5xxx_ma_hw_translate_reset(t->target, ns);
    }
    if (s->mode >= 4u && s->mode <= 14u) {
        /* Keep target clock/output initialization stable. The source analog
         * power and bank controls have no established cross-generation map. */
        t->skipped_controls++;
        t->target->unsupported++;
        return true;
    }
    if (s->mode == 2u && s->ram_upload_data && !t->upload_active) {
        t->upload_start = s->address;
        t->upload_end = s->address + s->ram_upload_count;
        t->upload_active = true;
    } else if (t->upload_active && !s->ram_upload_data) {
        t->upload_active = false;
        return sync_live_upload(t, s, ns);
    }
    return true;
}
