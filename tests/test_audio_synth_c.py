import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


class TestAudioSynthC(unittest.TestCase):
    def test_legacy_fm_algorithms_match_pre_ma3_sample_path(self):
        repo = Path(__file__).resolve().parents[1]
        core = repo / "native" / "qemu" / "msm5xxx-audio-synth.c"
        waveform = repo / "native" / "qemu" / "msm5xxx-ma5-waveform.c"
        harness = r"""
#include <assert.h>
#include <string.h>
#include "msm5xxx-audio-synth.c"

static int32_t legacy_operator(MSM5xxxAudioVoice *voice, size_t index,
                               int64_t modulation)
{
    uint32_t amplitude;
    uint32_t phase = voice->timbre_phase[index] +
        (uint32_t)((int64_t)modulation * MSM5XXX_AUDIO_TIMBRE_MODULATION_SCALE);
    int32_t sample;

    if (voice->timbre_envelope_state[index] == 0u) {
        return 0;
    }
    audio_timbre_advance_envelope(voice, index, 1u);
    amplitude = (uint32_t)((uint64_t)
        audio_timbre_gain(voice->timbre_level[index]) *
        (voice->timbre_envelope[index] >> 16u) >> 15u);
    sample = audio_sine(phase);
    sample = (int32_t)((int64_t)sample * amplitude >> 15u);
    voice->timbre_phase[index] +=
        voice->phase_step * voice->timbre_multiplier[index];
    return sample;
}

static int32_t legacy_sample(MSM5xxxAudioVoice *voice)
{
    int32_t first, second;
    if (voice->timbre_algorithm == 0u) {
        int64_t feedback = voice->timbre_feedback == 6u ?
            (int64_t)voice->timbre_feedback_history[0] +
            voice->timbre_feedback_history[1] : 0;
        first = legacy_operator(voice, 0u, feedback);
        voice->timbre_feedback_history[1] =
            voice->timbre_feedback_history[0];
        voice->timbre_feedback_history[0] = first;
        second = legacy_operator(voice, 1u, first);
        voice->active = voice->timbre_envelope_state[0] != 0u ||
                        voice->timbre_envelope_state[1] != 0u;
        return second;
    }
    assert(voice->timbre_algorithm == 5u);
    first = legacy_operator(voice, 0u, 0);
    second = legacy_operator(voice, 2u, 0);
    first = legacy_operator(voice, 1u, first);
    second = legacy_operator(voice, 3u, second);
    for (size_t index = 0u;
         index < MSM5XXX_AUDIO_TIMBRE_OPERATOR_COUNT; index++) {
        if (voice->timbre_envelope_state[index] != 0u) {
            return (first + second) / 2;
        }
    }
    voice->active = false;
    return (first + second) / 2;
}

static void initialize_voice(MSM5xxxAudioVoice *voice, unsigned algorithm,
                             unsigned feedback)
{
    memset(voice, 0, sizeof(*voice));
    voice->timbre_algorithm = (uint8_t)algorithm;
    voice->timbre_operator_count = algorithm == 0u ? 2u : 4u;
    voice->timbre_feedback = (uint8_t)feedback;
    voice->phase_step = UINT32_C(0x013579bd);
    voice->active = true;
    for (unsigned index = 0u; index < voice->timbre_operator_count; index++) {
        voice->timbre_phase[index] = UINT32_C(0x12765432) * (index + 1u);
        voice->timbre_envelope[index] = UINT32_C(0x70000000) -
                                        index * UINT32_C(0x08000000);
        voice->timbre_envelope_state[index] = 5u;
        voice->timbre_sustain_factor[index] = UINT32_C(0x3ffff123);
        voice->timbre_release_factor[index] = UINT32_C(0x3f123456);
        voice->timbre_level[index] = (uint8_t)(12u + index * 7u);
        voice->timbre_multiplier[index] = (uint8_t)(index + 1u);
        /* Legacy shared-synth events did not select MA3 waveforms. */
        voice->timbre_waveform[index] = 7u;
    }
    voice->timbre_feedback_history[0] = 1234567;
    voice->timbre_feedback_history[1] = -765432;
}

int main(void)
{
    static const unsigned algorithm[] = {0u, 0u, 5u};
    static const unsigned feedback[] = {0u, 6u, 0u};
    for (unsigned algorithm_index = 0u; algorithm_index < 3u;
         algorithm_index++) {
        MSM5xxxAudioVoice actual, expected;
        initialize_voice(&actual, algorithm[algorithm_index],
                         feedback[algorithm_index]);
        expected = actual;
        for (unsigned frame = 0u; frame < 128u; frame++) {
            assert(audio_timbre_sample(&actual) == legacy_sample(&expected));
            assert(memcmp(&actual, &expected, sizeof(actual)) == 0);
        }
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "legacy.c"
            binary = Path(directory) / "legacy"
            source.write_text(harness)
            sanitizers = ([] if os.name == "nt" else
                          ["-fsanitize=undefined", "-fno-sanitize-recover=all"])
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            *sanitizers,
                            "-I", str(core.parent), str(source), str(waveform),
                            "-lm", "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

    def test_silent_batches_preserve_pcm_and_full_state(self):
        repo = Path(__file__).resolve().parents[1]
        core = repo / "native" / "qemu" / "msm5xxx-audio-synth.c"
        waveform = repo / "native" / "qemu" / "msm5xxx-ma5-waveform.c"
        text = core.read_text()
        # Oracle is the unchanged slow renderer; remove only the optimization.
        begin = text.index("    /* Only batch-entry silence:")
        end = text.index("    for (frame = 0u; frame < frames; frame++)", begin)
        reference = (text[:begin] + text[end:]).replace(
            "msm5xxx_audio_synth_", "reference_")
        header = core.with_suffix(".h").read_text()
        declarations = header[header.index("void msm5xxx_audio_synth_init"):
                              header.rindex("#endif")].replace(
                                  "msm5xxx_audio_synth_", "reference_")
        harness = r"""
#include <assert.h>
#include <string.h>
#include "msm5xxx-audio-synth.h"
DECLARATIONS
static MSM5xxxAudioSynth a, b;
static void same(void) { assert(memcmp(&a, &b, sizeof(a)) == 0); }
static void advance(uint64_t ns) {
    assert(msm5xxx_audio_synth_advance(&a, ns) == reference_advance(&b, ns));
    same();
}
static void read_pcm(size_t n) {
    int16_t x[MSM5XXX_AUDIO_MAX_FRAMES][2], y[MSM5XXX_AUDIO_MAX_FRAMES][2];
    uint64_t e, s, f, re, rs, rf;
    assert(msm5xxx_audio_synth_read(&a, x, n, &e, &s, &f) ==
           reference_read(&b, y, n, &re, &rs, &rf));
    assert(e == re && s == rs && f == rf);
    assert(memcmp(x, y, n * sizeof(x[0])) == 0); same();
}
int main(void) {
    MSM5xxxAudioEvent event = { .kind = MSM5XXX_AUDIO_EVENT_NOTE_ON,
        .note = 69, .velocity = 100, .volume = 127, .pan = 64,
        .expression = 127, .pitch_bend = 64 };
    uint64_t ns = 0;
    msm5xxx_audio_synth_init(&a); reference_init(&b); same();
    advance(0); advance(1000000000); /* Pre-stream silent skip. */
    read_pcm(441); /* Start stream with underflow. */
    for (unsigned i = 0; i < 80; i++) {
        ns = 1000000000ULL + (i + 1) * 10000000ULL;
        advance(ns); if (i % 3 == 0) read_pcm(441);
    } /* Nonempty wrap and make-room overflow. */
    assert(a.overflow_frames > 0);
    advance(ns + 2000000000ULL); /* Large-advance skip and epoch. */
    read_pcm(441);
    msm5xxx_audio_synth_resync(&a); reference_resync(&b); same();
    ns += 2000000000ULL;
    advance(ns + 10000000); read_pcm(441);
    msm5xxx_audio_synth_reset(&a); reference_reset(&b); same();
    assert(msm5xxx_audio_synth_event(&a, 0, &event) ==
           reference_event(&b, 0, &event)); same();
    advance(10000000); read_pcm(441); /* Active branch unchanged. */
    event.kind = MSM5XXX_AUDIO_EVENT_NOTE_OFF;
    assert(msm5xxx_audio_synth_event(&a, 10000000, &event) ==
           reference_event(&b, 10000000, &event)); same();
    advance(40000000); /* Mid-batch deactivation remains per-frame. */
    assert(!msm5xxx_audio_synth_active(&a)); read_pcm(441);
    advance(50000000); read_pcm(441);
    a.voice[31].phase = b.voice[31].phase = 1234;
    a.ring_write = b.ring_write = MSM5XXX_AUDIO_MAX_FRAMES - 1;
    a.ring_read = b.ring_read = a.ring_write;
    a.ring_count = b.ring_count = 0;
    advance(50000000); /* Zero-frame batch preserves stale cells. */
    advance(60000000); read_pcm(441); /* Explicit two-span wrap. */
    return 0;
}
""".replace("DECLARATIONS", declarations)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            baseline = folder / "reference.c"
            baseline.write_text('#include "msm5xxx-audio-synth.h"\n' +
                                declarations + reference)
            source = folder / "test.c"
            source.write_text(harness)
            binary = folder / "test"
            # MinGW does not ship libubsan; keep the same state/PCM oracle.
            sanitizers = ([] if os.name == "nt" else
                          ["-fsanitize=undefined", "-fno-sanitize-recover=all"])
            subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra",
                            "-Werror", *sanitizers, "-I", str(core.parent),
                            str(source), str(core), str(baseline), str(waveform),
                            "-lm", "-o", str(binary)], check=True, timeout=30)
            subprocess.run([str(binary)], check=True, timeout=10)

    def test_integer_synth_and_bounded_ring(self):
        repo = Path(__file__).resolve().parents[1]
        core = repo / "native" / "qemu" / "msm5xxx-audio-synth.c"
        waveform = repo / "native" / "qemu" / "msm5xxx-ma5-waveform.c"
        harness = textwrap.dedent(
            r"""
            #include <assert.h>
            #include <stdint.h>
            #include <string.h>

            #include "msm5xxx-audio-synth.h"

            static uint64_t hash_pcm(uint64_t hash, int16_t pcm[][2],
                                     size_t frames)
            {
                const uint8_t *bytes = (const uint8_t *)pcm;
                size_t index;

                for (index = 0; index < frames * 4; index++) {
                    hash ^= bytes[index];
                    hash *= UINT64_C(1099511628211);
                }
                return hash;
            }

            static uint64_t render_sequence(unsigned voices, bool timbre)
            {
                MSM5xxxAudioSynth synth;
                MSM5xxxAudioEvent event = {
                    .kind = MSM5XXX_AUDIO_EVENT_NOTE_ON,
                    .channel = 0, .note = 69, .velocity = 100,
                    .volume = 110, .pan = 32, .expression = 120,
                    .pitch_bend = 64,
                };
                int16_t pcm[MSM5XXX_AUDIO_CHUNK_FRAMES][2];
                uint64_t epoch, sequence, start;
                uint64_t hash = UINT64_C(1469598103934665603);

                if (timbre) {
                    static const uint8_t multiplier[] = {7, 1, 12, 1};
                    static const uint8_t level[] = {24, 0, 36, 5};
                    static const uint32_t attack[] = {
                        0x001b1720, 0x80000000, 0x03609b10, 0x80000000,
                    };
                    static const uint32_t sustain[] = {
                        0x3ffd53b1, 0x3fff6d5a, 0x3ffea9d5, 0x3fff6d5a,
                    };
                    static const uint32_t decay[] = {
                        0x3ff14531, 0x3ffe6bd1, 0x3ff14531, 0x3ffcd7ac,
                    };

                    event.timbre_valid = true;
                    event.timbre_algorithm = 5;
                    event.timbre_operator_count = 4;
                    memcpy(event.timbre_multiplier, multiplier,
                           sizeof(multiplier));
                    memcpy(event.timbre_level, level, sizeof(level));
                    memcpy(event.timbre_attack_step, attack, sizeof(attack));
                    memcpy(event.timbre_decay_factor, decay, sizeof(decay));
                    memcpy(event.timbre_sustain_factor, sustain,
                           sizeof(sustain));
                    memcpy(event.timbre_release_factor, sustain,
                           sizeof(sustain));
                }
                msm5xxx_audio_synth_init(&synth);
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                if (voices == 2) {
                    event.channel = 1;
                    event.note = 76;
                    event.pan = 96;
                    assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                }
                assert(msm5xxx_audio_synth_advance(&synth, 10000000));
                assert(msm5xxx_audio_synth_read(
                    &synth, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES,
                    &epoch, &sequence, &start) ==
                    MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(epoch == 1 && sequence == 1 && start == 0);
                hash = hash_pcm(hash, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES);

                event.kind = MSM5XXX_AUDIO_EVENT_CONTROL;
                event.channel = 0;
                event.note = 69;
                event.volume = 70;
                event.pan = 64;
                event.expression = 80;
                event.pitch_bend = 80;
                assert(msm5xxx_audio_synth_event(
                    &synth, 10000000, &event));
                assert(synth.voice[0].phase_step > synth.voice[0].base_step);
                assert(msm5xxx_audio_synth_advance(&synth, 20000000));
                assert(msm5xxx_audio_synth_read(
                    &synth, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES,
                    NULL, NULL, NULL) == MSM5XXX_AUDIO_CHUNK_FRAMES);
                hash = hash_pcm(hash, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES);

                event.kind = MSM5XXX_AUDIO_EVENT_NOTE_OFF;
                assert(msm5xxx_audio_synth_event(
                    &synth, 20000000, &event));
                assert(synth.voice[0].releasing);
                assert(msm5xxx_audio_synth_advance(&synth, 20000000000));
                assert(!synth.voice[0].active);
                return hash;
            }

            int main(void)
            {
                MSM5xxxAudioSynth synth;
                MSM5xxxAudioSynth stepped;
                MSM5xxxAudioEvent event = {
                    .kind = MSM5XXX_AUDIO_EVENT_NOTE_ON,
                    .channel = 0, .note = 60, .velocity = 100,
                    .volume = 127, .pan = 64, .expression = 127,
                    .pitch_bend = 64,
                };
                int16_t pcm[MSM5XXX_AUDIO_CHUNK_FRAMES][2];
                uint64_t epoch;
                uint64_t sequence;
                uint64_t start;
                uint64_t hash1 = render_sequence(2, false);
                uint64_t hash2 = render_sequence(2, false);
                uint64_t timbre_hash = render_sequence(2, true);

                assert(hash1 == hash2);
                assert(hash1 != render_sequence(1, false));
                assert(timbre_hash == render_sequence(2, true));
                assert(timbre_hash != hash1);

                /* ALG5 keeps one bit of carrier headroom before voice mix. */
                msm5xxx_audio_synth_init(&synth);
                synth.clock_initialized = true;
                synth.voice[0].active = true;
                synth.voice[0].timbre_valid = true;
                synth.voice[0].timbre_algorithm = 5;
                synth.voice[0].timbre_operator_count = 4;
                synth.voice[0].velocity = 127;
                synth.voice[0].volume = 127;
                synth.voice[0].expression = 127;
                synth.voice[0].pan = 0;
                synth.voice[0].timbre_envelope_state[1] = 5;
                synth.voice[0].timbre_envelope_state[3] = 5;
                synth.voice[0].timbre_envelope[1] = 0x40000000u;
                synth.voice[0].timbre_envelope[3] = 0x40000000u;
                synth.voice[0].timbre_sustain_factor[1] = 0x40000000u;
                synth.voice[0].timbre_sustain_factor[3] = 0x40000000u;
                synth.voice[0].timbre_phase[1] = 0x40000000u;
                synth.voice[0].timbre_phase[3] = 0x40000000u;
                assert(msm5xxx_audio_synth_advance(&synth, 22676));
                assert(synth.ring_count == 1);
                assert(synth.ring[0][0] == 16382 && synth.ring[0][1] == 0);

                /* Independent voices sum before the final S16 clamp. */
                msm5xxx_audio_synth_init(&synth);
                synth.clock_initialized = true;
                synth.voice[0].active = true;
                synth.voice[0].envelope = 32767;
                synth.voice[0].velocity = 127;
                synth.voice[0].volume = 32;
                synth.voice[0].expression = 127;
                synth.voice[0].pan = 0;
                synth.voice[1] = synth.voice[0];
                assert(msm5xxx_audio_synth_advance(&synth, 22676));
                assert(synth.ring_count == 1);
                assert(synth.ring[0][0] == -16512 && synth.ring[0][1] == 0);

                msm5xxx_audio_synth_init(&synth);
                assert(msm5xxx_audio_synth_advance(&synth, 0));
                assert(msm5xxx_audio_synth_advance(&synth, 1000000000));
                assert(synth.ring_count == 0 && synth.overflow_frames == 0);
                assert(synth.generated_frame == 44100 &&
                       synth.ring_start_frame == 44100 &&
                       synth.output_frame == 44100);
                assert(msm5xxx_audio_synth_event(&synth, 1000000000,
                                                 &event));
                assert(msm5xxx_audio_synth_advance(&synth, 1010000000));
                assert(msm5xxx_audio_synth_read(
                    &synth, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES,
                    NULL, NULL, &epoch) == MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(epoch == 44100);
                assert(memcmp(pcm,
                              (int16_t[MSM5XXX_AUDIO_CHUNK_FRAMES][2]){{0}},
                              sizeof(pcm)) != 0);

                msm5xxx_audio_synth_init(&synth);
                event.kind = MSM5XXX_AUDIO_EVENT_NOTE_ON;
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                assert(msm5xxx_audio_synth_advance(&synth, 10000000));
                event.kind = MSM5XXX_AUDIO_EVENT_NOTE_OFF;
                assert(msm5xxx_audio_synth_event(&synth, 10000000, &event));
                assert(msm5xxx_audio_synth_advance(&synth, 30000000));
                assert(!msm5xxx_audio_synth_active(&synth));
                assert(synth.sequence == 0 && synth.ring_count == 1323);
                assert(msm5xxx_audio_synth_advance(&synth, 40000000));
                assert(synth.ring_count == 1764);

                msm5xxx_audio_synth_init(&synth);
                event.kind = MSM5XXX_AUDIO_EVENT_NOTE_ON;
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                assert(msm5xxx_audio_synth_advance(&synth, 10000000));
                assert(msm5xxx_audio_synth_read(
                    &synth, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES,
                    &epoch, &sequence, &start) ==
                    MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(epoch == 1 && sequence == 1 && start == 0);
                event.kind = MSM5XXX_AUDIO_EVENT_NOTE_OFF;
                assert(msm5xxx_audio_synth_event(&synth, 10000000, &event));
                assert(msm5xxx_audio_synth_advance(&synth, 20000000));
                assert(msm5xxx_audio_synth_read(
                    &synth, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES,
                    &epoch, &sequence, &start) ==
                    MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(epoch == 1 && sequence == 2 && start == 441);
                assert(msm5xxx_audio_synth_advance(&synth, 30000000));
                assert(msm5xxx_audio_synth_read(
                    &synth, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES,
                    &epoch, &sequence, &start) ==
                    MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(epoch == 1 && sequence == 3 && start == 882);
                assert(!msm5xxx_audio_synth_active(&synth));
                assert(msm5xxx_audio_synth_advance(&synth, 40000000));
                assert(msm5xxx_audio_synth_read(
                    &synth, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES,
                    &epoch, &sequence, &start) ==
                    MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(epoch == 1 && sequence == 4 && start == 1323);
                assert(memcmp(pcm,
                              (int16_t[MSM5XXX_AUDIO_CHUNK_FRAMES][2]){{0}},
                              sizeof(pcm)) == 0);

                memset(&event, 0, sizeof(event));
                event.kind = MSM5XXX_AUDIO_EVENT_NOTE_ON;
                event.note = 69;
                event.velocity = event.volume = event.expression = 127;
                event.pan = event.pitch_bend = 64;
                event.timbre_valid = true;
                event.timbre_algorithm = 5;
                event.timbre_operator_count = 4;
                for (unsigned operation = 0; operation < 4; operation++) {
                    event.timbre_multiplier[operation] = 1;
                    event.timbre_attack_step[operation] = 0x80000000u;
                    event.timbre_decay_factor[operation] = 0x20000000u;
                    event.timbre_sustain_factor[operation] = 0x40000000u;
                    event.timbre_release_factor[operation] = 0x20000000u;
                }
                msm5xxx_audio_synth_init(&synth);
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                assert(msm5xxx_audio_synth_advance(&synth, 22676));
                assert(synth.voice[0].timbre_envelope_state[0] == 3 &&
                       synth.voice[0].timbre_envelope[0] == 0);
                assert(msm5xxx_audio_synth_advance(&synth, 45352));
                assert(synth.voice[0].timbre_envelope_state[0] == 4 &&
                       synth.voice[0].timbre_envelope[0] == 0x80000000u);
                assert(msm5xxx_audio_synth_advance(&synth, 68028));
                assert(synth.voice[0].timbre_envelope_state[0] == 5 &&
                       synth.voice[0].timbre_envelope[0] == 0x40000000u);
                stepped = synth;
                assert(msm5xxx_audio_synth_advance(&synth, 1000068028));
                for (unsigned chunk = 1; chunk <= 100; chunk++) {
                    assert(msm5xxx_audio_synth_advance(
                        &stepped, 68028 + (uint64_t)chunk * 10000000));
                }
                assert(memcmp(&synth.voice[0], &stepped.voice[0],
                              sizeof(synth.voice[0])) == 0);

                for (unsigned operation = 0; operation < 4; operation++) {
                    event.timbre_attack_step[operation] = 0;
                }
                msm5xxx_audio_synth_init(&synth);
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                assert(msm5xxx_audio_synth_advance(&synth, 22676));
                assert(!msm5xxx_audio_synth_active(&synth));
                assert(synth.ring_count == 1);
                assert(synth.ring[synth.ring_read][0] == 0 &&
                       synth.ring[synth.ring_read][1] == 0);

                msm5xxx_audio_synth_init(&synth);
                memset(&event, 0, sizeof(event));
                event.kind = MSM5XXX_AUDIO_EVENT_NOTE_ON;
                event.channel = 0;
                event.note = 60;
                event.velocity = 100;
                event.volume = 127;
                event.pan = 64;
                event.expression = 127;
                event.pitch_bend = 64;
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                event.note = 64;
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                assert(synth.voice[0].active && synth.voice[0].note == 60);
                assert(synth.voice[1].active && synth.voice[1].note == 64);
                event.kind = MSM5XXX_AUDIO_EVENT_CONTROL;
                event.volume = 63;
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                assert(synth.voice[0].volume == 63);
                assert(synth.voice[1].volume == 63);
                event.kind = MSM5XXX_AUDIO_EVENT_NOTE_OFF;
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                assert(!synth.voice[0].releasing);
                assert(synth.voice[1].releasing);

                msm5xxx_audio_synth_init(&synth);
                event.kind = MSM5XXX_AUDIO_EVENT_NOTE_ON;
                event.note = 60;
                event.volume = 127;
                assert(msm5xxx_audio_synth_read(
                    &synth, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES,
                    NULL, NULL, NULL) == MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(synth.underflow_frames == MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(memcmp(pcm, (int16_t[MSM5XXX_AUDIO_CHUNK_FRAMES][2]){{0}},
                              sizeof(pcm)) == 0);
                assert(synth.ring_start_frame == synth.output_frame);
                assert(msm5xxx_audio_synth_event(&synth, 10000000, &event));
                assert(msm5xxx_audio_synth_clamp_event_timestamp(
                    &synth, 8000000) == 10000000);
                assert(synth.late_events == 1 &&
                       synth.collapsed_events == 0 &&
                       synth.max_lateness_ns == 2000000);
                assert(msm5xxx_audio_synth_clamp_event_timestamp(
                    &synth, 9000000) == 10000000);
                assert(synth.late_events == 2 &&
                       synth.collapsed_events == 1);
                assert(msm5xxx_audio_synth_clamp_event_timestamp(
                    &synth, 9000000) == 10000000);
                assert(synth.collapsed_events == 1);
                assert(msm5xxx_audio_synth_advance(&synth, 20000000));
                assert(msm5xxx_audio_synth_read(
                    &synth, pcm, MSM5XXX_AUDIO_CHUNK_FRAMES,
                    NULL, NULL, NULL) == MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(memcmp(pcm,
                              (int16_t[MSM5XXX_AUDIO_CHUNK_FRAMES][2]){{0}},
                              sizeof(pcm)) != 0);

                msm5xxx_audio_synth_reset(&synth);
                assert(synth.epoch == 2 && synth.sequence == 0);
                assert(synth.underflow_frames == 0 && synth.ring_count == 0);
                assert(synth.late_events == 0 && synth.collapsed_events == 0 &&
                       synth.max_lateness_ns == 0);
                assert(msm5xxx_audio_synth_event(&synth, 0, &event));
                assert(msm5xxx_audio_synth_advance(&synth, 1000000000));
                assert(synth.ring_count == MSM5XXX_AUDIO_TARGET_FRAMES);
                assert(synth.overflow_frames == 40572);
                epoch = synth.epoch;
                for (unsigned chunk = 1; chunk <= 17; chunk++) {
                    assert(msm5xxx_audio_synth_advance(
                        &synth, 1000000000 +
                                (uint64_t)chunk * 10000000));
                    assert(synth.epoch == epoch);
                }
                assert(synth.ring_count == MSM5XXX_AUDIO_MAX_FRAMES);
                assert(msm5xxx_audio_synth_advance(&synth, 1180000000));
                assert(synth.ring_count == MSM5XXX_AUDIO_TARGET_FRAMES);
                assert(synth.epoch == epoch + 1);
                assert(synth.overflow_frames == 48510);
                epoch = synth.epoch;
                assert(msm5xxx_audio_synth_advance(&synth, 1190000000));
                assert(synth.ring_count == MSM5XXX_AUDIO_TARGET_FRAMES +
                                           MSM5XXX_AUDIO_CHUNK_FRAMES);
                assert(synth.epoch == epoch);
                return 0;
            }
            """
        )
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "test.c"
            binary = Path(directory) / "test"
            source.write_text(harness, encoding="utf-8")
            subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-I", str(core.parent), str(source), str(core), str(waveform),
                 "-lm", "-o", str(binary)],
                check=True,
            )
            subprocess.run([str(binary)], check=True)

    def test_frames_keep_one_offset_from_absolute_time(self):
        """Sample streams are mixed in by absolute frame; a moving offset drops or doubles one."""
        native = Path(__file__).resolve().parents[1] / "native" / "qemu"
        harness = r"""
#include <assert.h>
#include "msm5xxx-audio-synth.h"
int main(void)
{
    static MSM5xxxAudioSynth synth;
    static int16_t pcm[MSM5XXX_AUDIO_MAX_FRAMES][2];
    for (uint64_t start = 0; start < 3000000000u; start += 123456789u) {
        uint64_t now = start, first = now * 44100u / 1000000000u;
        msm5xxx_audio_synth_init(&synth);
        synth.external_active = true;
        assert(msm5xxx_audio_synth_advance(&synth, now));
        for (unsigned i = 0; i < 2000; i++) {
            now += 1000u + i * 7919u % 90000u;
            assert(msm5xxx_audio_synth_advance(&synth, now));
            assert(now * 44100u / 1000000000u - synth.generated_frame == first);
            if (synth.ring_count) {
                msm5xxx_audio_synth_read(&synth, pcm, synth.ring_count,
                                         NULL, NULL, NULL);
            }
        }
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            source, binary = Path(directory) / "test.c", Path(directory) / "test"
            source.write_text(harness)
            subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                            "-I", str(native), str(source),
                            str(native / "msm5xxx-audio-synth.c"),
                            str(native / "msm5xxx-ma5-waveform.c"),
                            "-lm", "-o", str(binary)], check=True, timeout=30)
            subprocess.run([str(binary)], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
