/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-ma-hw-translate.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint64_t ns; unsigned port, value; } Event;
typedef struct { Event e[8192]; unsigned n; FILE *trace; } Capture;
static void emit(void *opaque, uint64_t ns, unsigned port, unsigned size,
                 unsigned value, bool write)
{
    Capture *c = opaque;
    assert(c->n < sizeof(c->e) / sizeof(c->e[0]));
    assert(size == 1 && write && value < 256);
    assert(port == 0 || port == 0x80);
    c->e[c->n++] = (Event){ns, port, value};
    if (c->trace) { fprintf(c->trace, "%llu\tW\t0x%x\t1\t0x%x\t1\n",
                            (unsigned long long)ns, port, value); }
}
static void event(Capture *c, unsigned i, unsigned port, unsigned value)
{
    assert(i < c->n);
    assert(c->e[i].ns == 100);
    assert(c->e[i].port == port && c->e[i].value == value);
}
static void packet(Capture *c, unsigned start, const uint8_t *data, unsigned n)
{
    event(c, start, 0, 2);
    for (unsigned i = 0; i < n; i++) { event(c, start + i + 1, 0x80, data[i]); }
}
int main(int argc, char **argv)
{
    Capture c = {0};
    if (argc > 1) { c.trace = fopen(argv[1], "w"); assert(c.trace); }
    MSM5xxxMAHwTranslate t;
    static const uint8_t init[][2] = {
        {4,128},{4,0},{17,76},{18,12},{57,16},{55,188},{39,248},{40,248},
        {12,6},{14,6},{35,57},{36,144},{37,4},{38,2},{56,1},
        {41,248},{42,250},{43,250},{38,1}
    };
    static const uint8_t voice[16] = {
        1,0, 0,0xf0,0xf0,0x30,0,0x10,0, 0,0xf0,0xf0,0,0,0x10,0
    };
    msm5xxx_ma_hw_translate_init(&t, emit, &c);
    assert(msm5xxx_ma_hw_translate_start(&t, 100));
    assert(c.n == 166 && t.initialized && !t.failed);
    for (unsigned i = 0; i < sizeof(init)/sizeof(init[0]); i++) {
        event(&c, 2*i, 0, init[i][0]);
        event(&c, 2*i+1, 0x80, init[i][1]);
    }
    assert(msm5xxx_ma_hw_translate_start(&t, 100) && c.n == 166);
    c.n = 0;
    assert(msm5xxx_ma_hw_translate_fm_voice(&t, 100, 17, voice, sizeof(voice)));
    static const uint8_t upload_header[] = {0x20,0x04,0x81,0x90};
    packet(&c, 0, upload_header, sizeof(upload_header));
    for (unsigned i = 0; i < sizeof(voice); i++) { event(&c, 5+i, 0x80, voice[i]); }
    static const uint8_t pointer_hi[] = {0x16,0x82,0xc2};
    static const uint8_t pointer_lo[] = {0x17,0x82,0x90};
    packet(&c, 21, pointer_hi, 3);
    packet(&c, 25, pointer_lo, 3);
    assert(c.n == 29 && t.voice_uploads == 1);
    c.n = 0;
    assert(msm5xxx_ma_hw_translate_fm_voice(&t, 100, 17, voice, sizeof(voice)));
    assert(c.n == 8 && t.voice_uploads == 1);
    uint8_t four_operator[30] = {1, 5};
    for (unsigned op = 0; op < 4; op++) {
        four_operator[2 + 7*op + 1] = 0xf0;
        four_operator[2 + 7*op + 2] = 0xf0;
        four_operator[2 + 7*op + 5] = 0x10;
    }
    assert(msm5xxx_ma_hw_translate_fm_voice(&t, 100, 31, four_operator, sizeof(four_operator)));
    assert(t.fm_voice_size[31] == 30 && t.voice_uploads == 2);
    c.n = 0;
    assert(msm5xxx_ma_hw_translate_fm_pitch(&t, 100, 17, 0x2ab, 5, false));
    static const uint8_t pitch_hi[] = {0x19,0x82,0xad};
    static const uint8_t pitch_lo[] = {0x1a,0x82,0xab};
    packet(&c, 0, pitch_hi, 3); packet(&c, 4, pitch_lo, 3);
    assert(msm5xxx_ma_hw_translate_fm_level(&t, 100, 17, 31));
    static const uint8_t level[] = {0x18,0x82,0xfc}; packet(&c, 8, level, 3);
    assert(msm5xxx_ma_hw_translate_fm_key(&t, 100, 17, 7, true));
    static const uint8_t on[] = {0x1b,0x82,0xc7}; packet(&c, 12, on, 3);
    assert(msm5xxx_ma_hw_translate_fm_key(&t, 100, 17, 7, false));
    static const uint8_t off[] = {0x1b,0x82,0x87}; packet(&c, 16, off, 3);
    assert(c.n == 20 && t.note_on == 1 && t.note_off == 1);
    assert(msm5xxx_ma_hw_translate_fm_pitch(&t, 100, 31, 600, 4, false));
    assert(msm5xxx_ma_hw_translate_fm_level(&t, 100, 31, 31));
    assert(msm5xxx_ma_hw_translate_fm_key(&t, 100, 31, 1, true));
    c.n = 0;
    assert(msm5xxx_ma_hw_translate_reg(&t, 100, 127, 127));
    const uint8_t boundary127[] = {0xff,0xff}; packet(&c, 0, boundary127, 2);
    assert(msm5xxx_ma_hw_translate_reg(&t, 100, 128, 127));
    const uint8_t boundary128[] = {0,0x81,0xff}; packet(&c, 3, boundary128, 3);
    assert(msm5xxx_ma_hw_translate_reg(&t, 100, 0x233, 0));
    const uint8_t boundary563[] = {0x33,0x84,0x80}; packet(&c, 7, boundary563, 3);
    unsigned before = c.n;
    assert(!msm5xxx_ma_hw_translate_reg(&t, 100, 0x234, 0));
    assert(!msm5xxx_ma_hw_translate_reg(&t, 100, 0, 128));
    assert(!msm5xxx_ma_hw_translate_fm_pitch(&t, 100, 32, 0, 0, false));
    assert(!msm5xxx_ma_hw_translate_host(&t, 100, 4, 1));
    assert(c.n == before && t.invalid == 4);
    c.n = 0;
    uint8_t memory[121]; for (unsigned i = 0; i < sizeof(memory); i++) { memory[i] = (uint8_t)(i ^ 0xa5); }
    assert(msm5xxx_ma_hw_translate_memory(&t, 100, 0x4000, memory, sizeof(memory)));
    const uint8_t h0[] = {0,0,0x81,0xbc}; packet(&c, 0, h0, 4);
    const uint8_t h1[] = {60,0,0x81,0xbc}; packet(&c, 65, h1, 4);
    const uint8_t h2[] = {120,0,0x81,0x81}; packet(&c, 130, h2, 4);
    for (unsigned i = 0; i < 121; i++) {
        event(&c, i < 60 ? 5+i : i < 120 ? 70+i-60 : 135, 0x80, memory[i]);
    }
    assert(c.n == 136 && t.max_packet_bytes == 64);
    assert(!msm5xxx_ma_hw_translate_memory(&t, 100, 0x5fff, memory, 2));
    assert(msm5xxx_ma_hw_translate_memory(&t, 100, 0x5fff, memory, 1));
    const uint8_t descriptor[13] = {0x78,0,8,0xf0,0xf0,0,0,0x50,0,0,2,0,2};
    assert(msm5xxx_ma_hw_translate_wt_voice(&t, 100, 31, 0x4400, descriptor));
    assert(msm5xxx_ma_hw_translate_wt_level(&t, 100, 31, 31));
    assert(msm5xxx_ma_hw_translate_wt_pitch(&t, 100, 31, 341, 2, false));
    assert(msm5xxx_ma_hw_translate_wt_key(&t, 100, 31, 15, true));
    assert(msm5xxx_ma_hw_translate_wt_key(&t, 100, 31, 15, false));
    assert(t.adpcm_starts == 1 && t.adpcm_stops == 1);
    before = c.n;
    assert(msm5xxx_ma_hw_translate_all_off(&t, 100));
    const uint8_t damp_fm0[] = {0x85,0x90}; packet(&c, before, damp_fm0, 2);
    const uint8_t damp_wt0[] = {0xe5,0x90}; packet(&c, before+3, damp_wt0, 2);
    uint64_t uploads = t.voice_uploads;
    assert(msm5xxx_ma_hw_translate_reset(&t, 100));
    assert(msm5xxx_ma_hw_translate_fm_voice(&t, 100, 17, voice, sizeof(voice)));
    assert(t.voice_uploads == uploads + 1);
    before = c.n;
    assert(!msm5xxx_ma_hw_translate_reg(&t, 99, 0, 1));
    assert(t.failed && t.timestamp_regressions == 1 && c.n == before);
    assert(!msm5xxx_ma_hw_translate_reg(&t, 101, 0, 1) && c.n == before);
    if (c.trace) { assert(fclose(c.trace) == 0); }
    puts("MA5 translator golden tests passed");
    return 0;
}
