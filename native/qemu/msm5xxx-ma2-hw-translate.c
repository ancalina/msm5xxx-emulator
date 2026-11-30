/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-ma2-hw-translate.h"
#include <math.h>
#include <string.h>

void msm5xxx_ma2_hw_init(MSM5xxxMA2HwTranslate *h,
    MSM5xxxMAHwTranslate *target)
{
    if (!h) return;
    memset(h, 0, sizeof(*h));
    h->target = target;
}

size_t msm5xxx_ma2_hw_voice(const MSM5xxxMA2FMVoice *voice, uint8_t data[30])
{
    static const uint8_t legacy_attack[16] =
        {0,1,1,1,1,1,2,3,4,5,6,7,8,9,10,15};
    static const uint8_t legacy_rate[16] =
        {0,1,1,2,3,4,5,6,7,8,9,10,11,12,13,14};
    if (!voice || !data || !voice->valid ||
        (voice->operator_count != 2 && voice->operator_count != 4)) return 0;
    memset(data, 0, 30);
    /* Pitch is normalized before emission; BO=1 contributes no octave shift. */
    data[0] = 1;
    data[1] = voice->legacy ? 0x80 : voice->info & 0xc7;
    if (voice->operator_count != ((data[1] & 7) < 2 ? 2 : 4)) return 0;
    for (unsigned i = 0; i < voice->operator_count; ++i) {
        uint8_t *p = data + 2 + 7 * i;
        if (voice->legacy) {
            const uint8_t *d = voice->decoded + 6 + 18 * i;
            unsigned release = legacy_rate[d[4] & 15];
            if (d[2]) {
                if (d[3]) release = 5;
            } else {
                p[0] = release << 4;
                if (!d[3]) release = 8;
            }
            p[1] = (release << 4) | legacy_rate[d[5] & 15];
            p[2] = (legacy_attack[d[6] & 15] << 4) | (d[7] & 15);
            p[3] = (d[8] & 63) << 2;
            p[4] = d[1] ? 5 : 0;
            p[5] = (d[0] & 7) << 4;
            p[6] = ((d[15] & 1) << 3) | (i ? 0 : d[17] & 7);
        } else {
            const uint8_t *r = voice->operation[i].data;
            unsigned high = r[1] & 0xf0;
            p[0] = (r[0] & 1) | ((r[0] & 4) ? 0 : high);
            p[1] = (r[1] & 15) | ((r[0] & 2) ? 0x40 : high);
            p[2] = r[2];
            p[3] = r[3];
            p[4] = ((r[0] >> 3) & 1) | ((r[4] >> 5) & 6) |
                   ((r[4] & 0x38) << 1);
            p[5] = r[0] & 0xf0;
            p[6] = ((r[4] & 7) << 3) | (i ? 0 : (voice->info >> 3) & 7);
        }
    }
    return 2 + 7 * voice->operator_count;
}

static unsigned gain5(unsigned volume, unsigned expression)
{
    if (!volume || !expression) return 0;
    if (volume > 127) volume = 127;
    if (expression > 127) expression = 127;
    double attenuation = floor(80.0 * log10(127.0 / volume) + 0.5) +
                         floor(80.0 * log10(127.0 / expression) + 0.5);
    if (attenuation >= 192) return 0;
    return (unsigned)floor(127.0 * pow(10.0, -attenuation / 80.0) + 0.5) >> 2;
}

static bool channel(MSM5xxxMA2HwTranslate *h, const MSM5xxxMA2Audio *audio,
                    unsigned ch, uint64_t ns)
{
    const MSM5xxxMA2FMChannel *c = &audio->fm_channel[ch];
    return msm5xxx_ma_hw_translate_channel(h->target, ns, ch,
        gain5(c->volume, c->expression), (c->pan > 127 ? 127 : c->pan) >> 2);
}

static bool pitch(MSM5xxxMA2HwTranslate *h, const MSM5xxxMA2Audio *audio,
                  unsigned slot, uint64_t ns)
{
    const MSM5xxxMA2FMChannel *c = &audio->fm_channel[h->channel[slot]];
    double scaled;
    unsigned block = 0, fnum;
    if (h->direct[slot]) {
        scaled = (double)c->direct_fnum * (1u << c->direct_block);
    } else {
        /* Match the model's two-semitone pitch-bend span and nominal clock. */
        double note = h->note[slot] + ((int)c->pitch_bend - 64) / 32.0;
        scaled = 440.0 * exp2((note - 69.0) / 12.0) *
                 4294967296.0 / 196608000.0;
    }
    while (scaled > 1023.0 && block < 7) { scaled *= 0.5; ++block; }
    if (scaled > 1023.0) {
        scaled = 1023.0;
        h->pitch_clips++;
        h->target->approximations++;
    }
    fnum = (unsigned)floor(scaled + 0.5);
    if (!fnum) fnum = 1;
    return msm5xxx_ma_hw_translate_fm_pitch(h->target, ns, slot, fnum, block, false);
}

static bool voice(MSM5xxxMA2HwTranslate *h, const MSM5xxxMA2Audio *audio,
                  unsigned slot, unsigned ch, uint64_t ns)
{
    static const uint8_t fallback[16] =
        {1,0, 0,0xf0,0xf0,0xfc,0,0x10,0, 0,0xf0,0xf0,0,0,0x10,0};
    unsigned source_slot = audio->fm_channel[ch].active_voice_slot;
    uint8_t data[30];
    size_t size = source_slot < MSM5XXX_MA2_FM_VOICE_COUNT ?
        msm5xxx_ma2_hw_voice(&audio->fm_voice[source_slot], data) : 0;
    if (!size) {
        memcpy(data, fallback, sizeof(fallback));
        size = sizeof(fallback);
        h->fallback_voices++;
        h->target->approximations++;
    } else if (audio->fm_voice[source_slot].legacy) {
        /* ponytail: legacy carrier level is retained; calibrate against legacy captures. */
        h->legacy_voices++;
        h->target->approximations++;
    }
    return msm5xxx_ma_hw_translate_fm_voice(h->target, ns, slot, data, size);
}

static bool key_off(MSM5xxxMA2HwTranslate *h, unsigned slot, uint64_t ns)
{
    if (!h->active[slot]) return true;
    h->active[slot] = false;
    return msm5xxx_ma_hw_translate_fm_key(h->target, ns, slot, h->channel[slot], false);
}

static bool key_on(MSM5xxxMA2HwTranslate *h, const MSM5xxxMA2Audio *audio,
                   unsigned slot, unsigned ch, unsigned note, bool direct,
                   uint64_t ns)
{
    if (!key_off(h, slot, ns)) return false;
    h->note[slot] = note;
    h->channel[slot] = ch;
    h->direct[slot] = direct;
    if (!voice(h, audio, slot, ch, ns) || !channel(h, audio, ch, ns) ||
        !msm5xxx_ma_hw_translate_fm_level(h->target, ns, slot, 31) ||
        !pitch(h, audio, slot, ns) ||
        !msm5xxx_ma_hw_translate_fm_key(h->target, ns, slot, ch, true)) return false;
    h->active[slot] = true;
    return true;
}

static bool adpcm_off(MSM5xxxMA2HwTranslate *h, uint64_t ns)
{
    if (!h->adpcm_active) return true;
    h->adpcm_active = false;
    return msm5xxx_ma_hw_translate_wt_key(h->target, ns, 31, 15, false);
}

static uint64_t adpcm_samples(const MSM5xxxMA2HwTranslate *h, uint64_t ns)
{
    uint64_t elapsed = ns >= h->adpcm_start_ns ? ns - h->adpcm_start_ns : 0;
    return h->adpcm_elapsed_samples + elapsed / 1000000000u * h->adpcm_rate +
           elapsed % 1000000000u * h->adpcm_rate / 1000000000u;
}

static bool adpcm_level(MSM5xxxMA2HwTranslate *h, const MSM5xxxMA2Audio *audio,
                        uint64_t ns)
{
    unsigned level = ((audio->register_shadow[1][0x20] & 31) *
                       (audio->register_shadow[1][0x21] & 31) + 15) / 31;
    return msm5xxx_ma_hw_translate_channel(h->target, ns, 15, level, 16);
}

static bool adpcm_on(MSM5xxxMA2HwTranslate *h, const MSM5xxxMA2Audio *audio,
                     uint64_t ns, bool direct)
{
    uint8_t bytes[4096], desc[13] = {0x78,0,0,0xf0,0xf0,0,0,0x50,0,0,0,0,0};
    unsigned samples, available, count;
    uint64_t gate = audio->adpcm_gate.deadline_ns;
    if (!adpcm_off(h, ns)) return false;
    h->adpcm_rate = audio->control & MSM5XXX_MA2_SAMPLE_RATE_8KHZ ? 8000 : 4000;
    uint64_t duration = gate > ns ? gate - ns : 0;
    uint64_t required = direct ? 8192 : duration / 1000000000u * h->adpcm_rate +
        (duration % 1000000000u * h->adpcm_rate + 999999999u) / 1000000000u;
    if (required > 8192) {
        h->adpcm_truncated++;
        h->target->approximations++;
        required = 8192;
    }
    samples = required < 2 ? 2 : (unsigned)required;
    h->wave_capacity = (samples + 1) / 2;
    memset(bytes, 0x08, h->wave_capacity);
    available = audio->fifo_count[MSM5XXX_MA2_FIFO_ADPCM_WAVE];
    count = available < h->wave_capacity ? available : h->wave_capacity;
    for (unsigned i = 0; i < count; ++i) {
        unsigned pos = (audio->fifo_read[MSM5XXX_MA2_FIFO_ADPCM_WAVE] + i) %
                       MSM5XXX_MA2_ADPCM_WAVE_CAPACITY;
        bytes[i] = audio->adpcm_wave_fifo[pos];
    }
    h->wave_written = count;
    h->adpcm_start_ns = ns;
    h->adpcm_elapsed_samples = 0;
    desc[9] = desc[11] = samples >> 8;
    desc[10] = desc[12] = samples;
    for (unsigned i = 0; i < 32; ++i) {
        if (h->active[i] && h->channel[i] == 15) {
            h->channel_conflicts++;
            h->target->approximations++;
            break;
        }
    }
    /* ponytail: at most 4096 stream bytes per gate; longer streams need a RAM ring. */
    h->target->approximations++;
    if (!msm5xxx_ma_hw_translate_memory(h->target, ns, 0x5000, bytes, h->wave_capacity) ||
        !msm5xxx_ma_hw_translate_wt_voice(h->target, ns, 31, 0x4400, desc) ||
        !adpcm_level(h, audio, ns) ||
        !msm5xxx_ma_hw_translate_wt_level(h->target, ns, 31, 31) ||
        !msm5xxx_ma_hw_translate_wt_pitch(h->target, ns, 31, 341,
            h->adpcm_rate == 8000 ? 2 : 1, false) ||
        !msm5xxx_ma_hw_translate_wt_key(h->target, ns, 31, 15, true)) return false;
    h->adpcm_active = true;
    return true;
}

bool msm5xxx_ma2_hw_output(MSM5xxxMA2HwTranslate *h,
    const MSM5xxxMA2Audio *audio, const MSM5xxxMA2Output *output)
{
    if (!h || !h->target || !audio || !output) return false;
    uint64_t ns = output->timestamp_ns;
    if (output->unhandled_reason != MSM5XXX_MA2_UNHANDLED_NONE &&
        output->unhandled_reason != MSM5XXX_MA2_UNHANDLED_VOICE_LOOKUP_MISS)
        h->target->unsupported++;
    if (output->kind == MSM5XXX_MA2_OUTPUT_NONE) return true;
    if (output->stream == MSM5XXX_MA2_FIFO_ADPCM_SEQUENCE) {
        if (output->kind == MSM5XXX_MA2_OUTPUT_GATE_OFF) return adpcm_off(h, ns);
        if (output->kind == MSM5XXX_MA2_OUTPUT_EVENT &&
            output->event.kind == MSM5XXX_MA2_COMPACT_WAVE) return adpcm_on(h, audio, ns, false);
        return true;
    }
    if (output->channel >= 16) { h->target->invalid++; return false; }
    if (output->kind == MSM5XXX_MA2_OUTPUT_GATE_OFF) {
        if (!output->voice_id || output->voice_id > 32) { h->target->invalid++; return false; }
        return key_off(h, output->voice_id - 1, ns);
    }
    if (output->kind != MSM5XXX_MA2_OUTPUT_EVENT) return true;
    if (output->event.kind == MSM5XXX_MA2_COMPACT_NOTE) {
        if (!output->voice_id || output->voice_id > 32) { h->target->invalid++; return false; }
        return key_on(h, audio, output->voice_id - 1, output->channel, output->note, false, ns);
    }
    if (output->event.kind == MSM5XXX_MA2_COMPACT_CONTROL) {
        if (output->event.control_family == 2 ||
            (output->event.control_family == 3 && output->event.control_code == 3)) {
            if (audio->fm_channel[output->channel].modulation > 1) {
                h->modulation_drops++;
                h->target->unsupported++;
            } else if (!msm5xxx_ma_hw_translate_reg(h->target, ns,
                         0xe0 + output->channel, 0)) return false;
        }
        if (!channel(h, audio, output->channel, ns)) return false;
        for (unsigned slot = 0; slot < 32; ++slot) {
            if (h->active[slot] && h->channel[slot] == output->channel &&
                !pitch(h, audio, slot, ns)) return false;
        }
    }
    return true;
}

bool msm5xxx_ma2_hw_direct(MSM5xxxMA2HwTranslate *h,
    const MSM5xxxMA2Audio *audio, uint64_t ns, unsigned index, bool prior_key)
{
    if (!h || !h->target || !audio || index < 0xb0 || index > 0xff) return false;
    unsigned ch = index & 15;
    const MSM5xxxMA2FMChannel *c = &audio->fm_channel[ch];
    if (index >= 0xc0 && index < 0xd0 && c->key_on != prior_key) {
        if (c->key_on) return key_on(h, audio, ch, ch, 0, true, ns);
        return key_off(h, ch, ns);
    }
    if (index >= 0xb0 && index < 0xd0 && h->active[ch] && h->direct[ch])
        return pitch(h, audio, ch, ns);
    if (index >= 0xe0) return channel(h, audio, ch, ns);
    return true;
}

bool msm5xxx_ma2_hw_all_off(MSM5xxxMA2HwTranslate *h, uint64_t ns)
{
    if (!h || !h->target) return false;
    for (unsigned slot = 0; slot < 32; ++slot) {
        if (!key_off(h, slot, ns)) return false;
    }
    return adpcm_off(h, ns);
}

bool msm5xxx_ma2_hw_after_write(MSM5xxxMA2HwTranslate *h,
    const MSM5xxxMA2Audio *audio, uint64_t ns,
    unsigned page, unsigned index, unsigned value, unsigned old_control)
{
    if (!h || !h->target || !audio) return false;
    if (page == 1 && index == MSM5XXX_MA2_CONTROL) {
        if ((old_control & MSM5XXX_MA2_FM_START) && !(value & MSM5XXX_MA2_FM_START)) {
            for (unsigned slot = 0; slot < 32; ++slot)
                if (!key_off(h, slot, ns)) return false;
        }
        if ((old_control ^ value) & MSM5XXX_MA2_DIRECT_START) {
            if (value & MSM5XXX_MA2_DIRECT_START) return adpcm_on(h, audio, ns, true);
            return adpcm_off(h, ns);
        }
        if ((old_control & MSM5XXX_MA2_ADPCM_START) &&
            !(value & (MSM5XXX_MA2_ADPCM_START | MSM5XXX_MA2_DIRECT_START)))
            return adpcm_off(h, ns);
        if (h->adpcm_active && ((old_control ^ value) & MSM5XXX_MA2_SAMPLE_RATE_8KHZ)) {
            h->adpcm_elapsed_samples = adpcm_samples(h, ns);
            h->adpcm_start_ns = ns;
            h->adpcm_rate = value & MSM5XXX_MA2_SAMPLE_RATE_8KHZ ? 8000 : 4000;
            h->target->approximations++;
            return msm5xxx_ma_hw_translate_wt_pitch(h->target, ns, 31, 341,
                h->adpcm_rate == 8000 ? 2 : 1, false);
        }
    } else if (page == 1 && index == MSM5XXX_MA2_FIFO_CONTROL) {
        if (value & (MSM5XXX_MA2_FM_SOFT_RESET | MSM5XXX_MA2_SEQUENCE_SOFT_RESET)) {
            for (unsigned slot = 0; slot < 32; ++slot)
                if (!key_off(h, slot, ns)) return false;
        }
        if (value & MSM5XXX_MA2_ADPCM_SOFT_RESET) return adpcm_off(h, ns);
        if (h->adpcm_active && (value & MSM5XXX_MA2_WAVE_FIFO_CLEAR)) {
            uint64_t passed = adpcm_samples(h, ns) / 2;
            unsigned start = passed < h->wave_capacity ? (unsigned)passed : h->wave_capacity;
            uint8_t silence[4096];
            unsigned count = h->wave_written > start ? h->wave_written - start : 0;
            h->wave_written = start;
            h->target->approximations++;
            memset(silence, 8, count);
            if (count) return msm5xxx_ma_hw_translate_memory(h->target, ns,
                0x5000 + start, silence, count);
        }
    } else if (page == 1 && (index == 0x20 || index == 0x21) && h->adpcm_active) {
        return adpcm_level(h, audio, ns);
    } else if (page == 0 && index == MSM5XXX_MA2_ADPCM_WAVE_DATA && h->adpcm_active) {
        uint64_t passed = adpcm_samples(h, ns) / 2;
        if (passed > h->wave_written) {
            h->adpcm_late_bytes++;
            h->target->approximations++;
            h->wave_written = passed > h->wave_capacity ? h->wave_capacity : (unsigned)passed;
        }
        if (h->wave_written >= h->wave_capacity) {
            h->adpcm_truncated++;
            h->target->unsupported++;
            return true;
        }
        uint8_t byte = value;
        return msm5xxx_ma_hw_translate_memory(h->target, ns,
            0x5000 + h->wave_written++, &byte, 1);
    }
    return true;
}
