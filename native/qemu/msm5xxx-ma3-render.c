/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-ma3-render.h"
#include "msm5xxx-ma5-fm-voice.h"

#include <math.h>
#include <string.h>

#define MA3_FM_SLOT_COUNT 32u
#define MA3_VOICE_ID(slot) ((uint8_t)((slot) + 1u)) /* the synth reads 0 as "any" */
#define MA3_WT_SLOT_FIRST 32u
#define MA3_REGISTER_FM_FIRST 0u
#define MA3_REGISTER_FM_EXT 224u
#define MA3_REGISTER_WT 96u

static uint8_t ma3_scale_7bit(uint8_t value)
{
    unsigned scaled = (unsigned)(value & 0x7cu) * 127u / 124u;

    return (uint8_t)(scaled > 127u ? 127u : scaled);
}

uint8_t msm5xxx_ma3_volume_gain(uint8_t value)
{
    unsigned code = value & 0x7cu ? (value & 0x7cu) + 3u : 0u;

    return (uint8_t)((code * code + 63u) / 127u);
}

uint32_t msm5xxx_ma3_bend_q16(const MSM5xxxMA3Audio *device, unsigned channel)
{
    uint32_t bend = ((uint32_t)(device->reg[192u + channel * 2u] & 31u) << 13) |
                    ((uint32_t)(device->reg[193u + channel * 2u] & 126u) << 6);

    return bend ? bend : UINT32_C(65536); /* not programmed yet */
}

static uint32_t ma3_bent_step(uint32_t step, uint32_t bend_q16)
{
    uint64_t bent = (uint64_t)step * bend_q16 >> 16;

    return bent > UINT32_MAX ? UINT32_MAX : (uint32_t)bent;
}

static bool ma3_pitch_to_step(unsigned fnum, unsigned octave,
                              uint32_t *step, uint8_t *note)
{
    /* FM F-numbers are linear: f = fnum * 2^octave * 48 kHz / 2^20. */
    double freq = ldexp((double)fnum, (int)octave) * 48000.0 / 1048576.0;
    double midi;

    if (fnum == 0u) {
        return false;
    }
    *step = (uint32_t)(freq * 4294967296.0 / MSM5XXX_AUDIO_SAMPLE_RATE + 0.5);
    midi = floor(69.5 + 12.0 * log2(freq / 440.0));
    *note = (uint8_t)(midi < 0.0 ? 0.0 : midi > 127.0 ? 127.0 : midi);
    return true;
}

uint32_t msm5xxx_ma3_eg_factor_q30(unsigned setting, unsigned offset)
{
    static const double base_ms[4] = {5.25, 4.2, 3.5, 3.0};
    unsigned rate;
    double milliseconds;
    double factor;

    if (setting == 0u) {
        return UINT32_C(1) << 30u;
    }
    rate = 4u * setting + offset;
    if (rate > 63u) {
        rate = 63u;
    }
    if (rate < 4u) {
        return UINT32_C(1) << 30u;
    }
    milliseconds = rate >= 60u ? 2.625 :
        base_ms[rate & 3u] * ldexp(1.0, (int)(59u - rate) / 4);
    factor = pow(10.0, -96.0 /
                 (20.0 * milliseconds * MSM5XXX_AUDIO_SAMPLE_RATE / 1000.0));
    return (uint32_t)floor(factor * (UINT32_C(1) << 30u) + 0.5);
}

uint32_t msm5xxx_ma3_sustain_threshold(unsigned level)
{
    double attenuation = level == 15u ? 93.0 : 3.0 * level;
    double threshold = pow(10.0, -attenuation / 20.0) * 2147483648.0;

    return (uint32_t)floor(threshold + 0.5);
}

static bool ma3_decode_voice(const MSM5xxxMA3Audio *device,
                             uint16_t voice_address,
                             uint16_t pitch,
                             MSM5xxxAudioEvent *event,
                             MSM5xxxMA3Renderer *renderer)
{
    size_t address;
    unsigned operator_count;
    unsigned algorithm;
    unsigned index;
    unsigned fnum;
    unsigned block;
    unsigned key_scale;
    int adjusted;
    bool half_multiplier = false;
    const uint8_t *patch;

    address = (size_t)voice_address * 2u;
    if (address < 0x4000u || address + 30u > MSM5XXX_MA3_ADDRESS_SPACE) {
        renderer->reject_reason =
            MSM5XXX_MA3_RENDER_UNSUPPORTED_ROM_VOICE;
        renderer->unsupported_rom_voices++;
        return false;
    }
    patch = device->memory + address;
    algorithm = patch[1] & 7u;
    operator_count = algorithm < 2u ? 2u : 4u;

    fnum = (unsigned)(pitch & 0x007fu) |
           (unsigned)((pitch >> 3) & 0x0380u);
    block = (unsigned)(pitch >> 7) & 7u;
    /* Base octave offsets are +1, 0, -1 and -2. */
    adjusted = (int)block + 1 - (int)(patch[0] & 3u);
    block = adjusted < 0 ? 0u : adjusted > 7 ? 7u : (unsigned)adjusted;
    key_scale = 2u * block + (fnum >> 9);
    if (!ma3_pitch_to_step(fnum, block, &event->direct_phase_step,
                           &event->note)) {
        renderer->reject_reason = MSM5XXX_MA3_RENDER_INVALID_PITCH;
        renderer->invalid_pitches++;
        return false;
    }

    event->timbre_valid = true;
    event->timbre_algorithm = (uint8_t)algorithm;
    event->timbre_operator_count = (uint8_t)operator_count;
    event->timbre_operator_feedback_valid = true;
    event->timbre_decay_threshold_valid = true;
    for (index = 0u; index < operator_count; index++) {
        const uint8_t *op = patch + 2u + index * 7u;
        unsigned sustain_level = op[2] & 0x0fu;
        unsigned attack_rate = op[2] >> 4;
        unsigned decay_rate = op[1] & 0x0fu;
        unsigned release_rate = op[1] >> 4;
        unsigned sustain_rate = op[0] >> 4;
        unsigned rate_offset = (op[0] & 1u) ? key_scale : key_scale >> 2;
        unsigned raw_multiplier = op[5] >> 4;
        unsigned waveform = op[6] >> 3;
        unsigned feedback = op[6] & 7u;
        unsigned ksl = op[3] & 3u;
        uint16_t ksl_gain;
        double ksl_db;
        unsigned ksl_steps;
        unsigned total_level = (op[3] >> 2) & 0x3fu;

        if (waveform == 15u || waveform == 23u || waveform == 31u) {
            renderer->reject_reason = MSM5XXX_MA3_RENDER_UNSUPPORTED_WAVEFORM;
            renderer->unsupported_waveforms++;
            return false;
        }
        /* Real ring tones leave feedback bits set on operators without a
         * modelled feedback path; play the note without them. */
        if (index != 0u && !(algorithm == 5u && index == 2u)) {
            feedback = 0u;
        }
        if (op[0] & 8u) {
            event->timbre_ignore_key_off |= (uint8_t)(1u << index);
        }
        event->timbre_waveform[index] = (uint8_t)waveform;
        event->timbre_operator_feedback[index] = (uint8_t)feedback;
        half_multiplier |= raw_multiplier == 0u;
        event->timbre_multiplier[index] =
            (uint8_t)(raw_multiplier == 0u ? 1u : raw_multiplier);

        ksl_gain = msm5xxx_ma5_fm_ksl_gain(ksl, fnum >> 6, block);
        if (ksl_gain == 0u) {
            renderer->reject_reason = MSM5XXX_MA3_RENDER_UNSUPPORTED_ALGORITHM;
            renderer->unsupported_algorithms++;
            return false;
        }
        ksl_db = -20.0 * log10((double)ksl_gain / 32768.0);
        ksl_steps = (unsigned)floor(ksl_db / 0.75 + 0.5);
        event->timbre_level[index] = (uint8_t)(
            total_level + ksl_steps > 63u ? 63u : total_level + ksl_steps);
        event->timbre_attack_step[index] =
            msm5xxx_ma5_fm_attack_step(attack_rate, rate_offset,
                                       MSM5XXX_AUDIO_SAMPLE_RATE);
        event->timbre_decay_factor[index] =
            msm5xxx_ma3_eg_factor_q30(decay_rate, rate_offset);
        event->timbre_sustain_factor[index] =
            msm5xxx_ma3_eg_factor_q30(sustain_rate, rate_offset);
        event->timbre_release_factor[index] =
            msm5xxx_ma3_eg_factor_q30(release_rate, rate_offset);
        if (event->timbre_release_factor[index] == UINT32_C(1) << 30u) {
            event->timbre_release_factor[index]--; /* rate 0: practically held */
        }
        event->timbre_decay_threshold[index] =
            msm5xxx_ma3_sustain_threshold(sustain_level);
    }
    if (half_multiplier) {
        event->direct_phase_step /= 2u;
        for (index = 0u; index < operator_count; index++) {
            event->timbre_multiplier[index] =
                (uint8_t)((patch[2u + index * 7u + 5u] >> 4) == 0u ? 1u :
                          event->timbre_multiplier[index] * 2u);
        }
    }
    return true;
}

void msm5xxx_ma3_renderer_init(MSM5xxxMA3Renderer *renderer)
{
    if (renderer != NULL) {
        memset(renderer, 0, sizeof(*renderer));
    }
}

static int ma3_slot_from_address(uint16_t address, unsigned *offset)
{
    if (address < 96u) {
        unsigned relative = address - MA3_REGISTER_FM_FIRST;
        if (relative % 6u == 5u) {
            *offset = 5u;
            return (int)(relative / 6u);
        }
    }
    if (address >= MA3_REGISTER_FM_EXT && address < 320u) {
        unsigned relative = address - MA3_REGISTER_FM_EXT;
        if (relative % 6u == 5u) {
            *offset = 5u;
            return 16 + (int)(relative / 6u);
        }
    }
    if (address >= MA3_REGISTER_WT && address < 144u) {
        unsigned relative = address - MA3_REGISTER_WT;
        if (relative % 6u == 5u) {
            *offset = 5u;
            return (int)(MA3_WT_SLOT_FIRST + relative / 6u);
        }
    }
    return -1;
}

static void ma3_fill_channel_event(const MSM5xxxMA3Audio *device,
                                   MSM5xxxAudioEvent *event,
                                   uint8_t channel)
{
    event->channel = channel;
    event->volume = msm5xxx_ma3_volume_gain(device->reg[144u + channel]);
    event->pan = ma3_scale_7bit(device->reg[160u + channel]);
    event->expression = 127u;
    event->pitch_bend = 64u; /* bend is folded into the phase step */
}

static bool ma3_emit_note(MSM5xxxMA3Renderer *renderer,
                          const MSM5xxxMA3Audio *device,
                          const MSM5xxxMA3Operation *operation,
                          MSM5xxxAudioSynth *synth, unsigned slot,
                          uint8_t channel)
{
    uint16_t base;
    uint16_t address;
    uint16_t pitch;
    MSM5xxxAudioEvent event;

    if (slot >= MA3_FM_SLOT_COUNT) {
        renderer->reject_reason = MSM5XXX_MA3_RENDER_UNSUPPORTED_WAVE_SLOT;
        renderer->unsupported_wave_slots++;
        return false;
    }
    base = slot < 16u ? (uint16_t)(slot * 6u) :
           (uint16_t)(MA3_REGISTER_FM_EXT + (slot - 16u) * 6u);
    address = (uint16_t)(((uint16_t)(device->reg[base] & 0x7fu) << 7) |
                         (device->reg[base + 1u] & 0x7fu));
    pitch = (uint16_t)(((uint16_t)(device->reg[base + 3u] & 0x7fu) << 7) |
                       (device->reg[base + 4u] & 0x7fu));
    memset(&event, 0, sizeof(event));
    event.kind = MSM5XXX_AUDIO_EVENT_NOTE_ON;
    event.voice_id = MA3_VOICE_ID(slot);
    event.velocity = msm5xxx_ma3_volume_gain(device->reg[base + 2u]);
    if (event.velocity == 0u) {
        event.velocity = 1u;
    }
    ma3_fill_channel_event(device, &event, channel);
    if (!ma3_decode_voice(device, address, pitch, &event, renderer)) {
        return false;
    }
    renderer->voice[slot].phase_step = event.direct_phase_step;
    event.direct_phase_step = ma3_bent_step(
        event.direct_phase_step, msm5xxx_ma3_bend_q16(device, channel));
    if (!msm5xxx_audio_synth_event(synth, operation->timestamp_ns, &event)) {
        renderer->reject_reason = MSM5XXX_MA3_RENDER_SYNTH_REJECTED;
        return false;
    }
    renderer->voice[slot].channel = channel;
    renderer->voice[slot].note = event.note;
    renderer->voice[slot].active = true;
    renderer->reject_reason = MSM5XXX_MA3_RENDER_OK;
    return true;
}

static bool ma3_emit_note_off(MSM5xxxMA3Renderer *renderer,
                              const MSM5xxxMA3Operation *operation,
                              MSM5xxxAudioSynth *synth, unsigned slot)
{
    MSM5xxxAudioEvent event;
    MSM5xxxMA3RenderVoice *voice;

    if (slot >= MA3_FM_SLOT_COUNT) {
        renderer->reject_reason = MSM5XXX_MA3_RENDER_UNSUPPORTED_WAVE_SLOT;
        renderer->unsupported_wave_slots++;
        return false;
    }
    voice = &renderer->voice[slot];
    if (!voice->active) {
        return true;
    }
    memset(&event, 0, sizeof(event));
    event.kind = MSM5XXX_AUDIO_EVENT_NOTE_OFF;
    event.voice_id = MA3_VOICE_ID(slot);
    event.channel = voice->channel;
    event.note = voice->note;
    event.volume = 127u;
    event.pan = 64u;
    event.expression = 127u;
    event.pitch_bend = 64u;
    if (!msm5xxx_audio_synth_event(synth, operation->timestamp_ns, &event)) {
        renderer->reject_reason = MSM5XXX_MA3_RENDER_SYNTH_REJECTED;
        return false;
    }
    voice->active = false;
    renderer->reject_reason = MSM5XXX_MA3_RENDER_OK;
    return true;
}

static bool ma3_emit_control(MSM5xxxMA3Renderer *renderer,
                             const MSM5xxxMA3Audio *device,
                             const MSM5xxxMA3Operation *operation,
                             MSM5xxxAudioSynth *synth, uint8_t channel)
{
    uint32_t bend = msm5xxx_ma3_bend_q16(device, channel);
    unsigned slot;

    /* Released voices still ring, so follow the slot's last channel. */
    for (slot = 0u; slot < MA3_FM_SLOT_COUNT; slot++) {
        const MSM5xxxMA3RenderVoice *voice = &renderer->voice[slot];
        MSM5xxxAudioEvent event;

        if (voice->phase_step == 0u || voice->channel != channel) {
            continue;
        }
        memset(&event, 0, sizeof(event));
        event.kind = MSM5XXX_AUDIO_EVENT_CONTROL;
        event.voice_id = MA3_VOICE_ID(slot);
        event.control_one_voice = true;
        event.direct_phase_step = ma3_bent_step(voice->phase_step, bend);
        ma3_fill_channel_event(device, &event, channel);
        if (!msm5xxx_audio_synth_event(synth, operation->timestamp_ns,
                                       &event)) {
            renderer->reject_reason = MSM5XXX_MA3_RENDER_SYNTH_REJECTED;
            return false;
        }
    }
    renderer->reject_reason = MSM5XXX_MA3_RENDER_OK;
    return true;
}

bool msm5xxx_ma3_renderer_operation(
    MSM5xxxMA3Renderer *renderer, const MSM5xxxMA3Audio *device,
    const MSM5xxxMA3Operation *operation, MSM5xxxAudioSynth *synth)
{
    unsigned offset;
    int slot;
    uint8_t value;

    if (renderer == NULL || device == NULL || operation == NULL ||
        synth == NULL || operation->kind != MSM5XXX_MA3_OP_REGISTER_WRITE) {
        return false;
    }
    value = operation->value;
    slot = ma3_slot_from_address(operation->address, &offset);
    if (slot >= 0) {
        if ((unsigned)slot >= MA3_WT_SLOT_FIRST) {
            renderer->reject_reason = MSM5XXX_MA3_RENDER_UNSUPPORTED_WAVE_SLOT;
            renderer->unsupported_wave_slots++;
            return false;
        }
        if (value & 0x40u) {
            return ma3_emit_note(renderer, device, operation, synth,
                                 (unsigned)slot, value & 0x0fu);
        }
        if (value & 0x30u) {
            uint8_t channel = value & 0x0fu;
            if (renderer->voice[slot].active &&
                renderer->voice[slot].channel != channel) {
                return true;
            }
            return ma3_emit_note_off(renderer, operation, synth,
                                     (unsigned)slot);
        }
        if (renderer->voice[slot].active &&
            renderer->voice[slot].channel != (value & 0x0fu)) {
            return true;
        }
        return ma3_emit_note_off(renderer, operation, synth, (unsigned)slot);
    }
    if (operation->address >= 144u && operation->address < 160u) {
        return ma3_emit_control(renderer, device, operation, synth,
                                (uint8_t)(operation->address - 144u));
    }
    if (operation->address >= 160u && operation->address < 176u) {
        return ma3_emit_control(renderer, device, operation, synth,
                                (uint8_t)(operation->address - 160u));
    }
    if (operation->address >= 192u && operation->address < 224u) {
        return ma3_emit_control(renderer, device, operation, synth,
                                (uint8_t)((operation->address - 192u) / 2u));
    }
    return true;
}
