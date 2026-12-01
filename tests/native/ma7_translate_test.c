/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-ma7-hw-translate.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct Target {
    uint8_t ram[0x14000], mode[256], slot[64][11], channel[64][24], extra[16][8];
    unsigned main_index, cursor, address, remaining, select, ch, ex;
    uint64_t writes, last_ns, key_ns;
    unsigned keys;
} Target;
static MSM5xxxMA7HwTranslate t;
static Target target;

/* Independent receiver implements MA7 port3 and ctrl dispatch, not the source
 * helper's logic. A wrong port, framing byte or slot selection fails here. */
static void receiver(void *p, uint64_t ns, unsigned port, unsigned v)
{
    Target *s = p;
    assert(port <= 14 && v <= 255 && ns >= s->last_ns);
    s->last_ns = ns; s->writes++;
    if (port == 1) { s->main_index = v; return; }
    if (port == 2) {
        s->mode[s->main_index] = v;
        if (s->main_index == 1 && (v & 128)) { s->cursor = 3; }
        return;
    }
    if (port != 3) { return; }
    switch (s->cursor) {
    case 3: s->address = v & 127; s->cursor = v & 128 ? 8 : 4; break;
    case 4: s->address |= (v & 127) << 7; s->cursor = v & 128 ? 8 : 5; break;
    case 5: s->address |= (v & 127) << 14; s->cursor = 6; break;
    case 6: s->remaining = v & 127; s->cursor = v & 128 ? (s->remaining ? 9 : 3) : 7; break;
    case 7: s->remaining |= (v & 127) << 7; s->cursor = s->remaining ? 9 : 3; break;
    case 8:
        assert(s->address < 128);
        if (s->address == 0) { s->select = (v & 31) + (v & 64 ? 32 : 0); }
        else if (s->address <= 10) {
            s->slot[s->select][s->address] = v & 127;
            if (s->address == 10 && (v & 64)) { s->keys++; s->key_ns = ns; }
        } else if (s->address == 11) { s->ch = v & 63; }
        else if (s->address <= 23) { s->channel[s->ch][s->address] = v & 127; }
        else if (s->address == 0x72) { s->ex = v & 15; }
        else if (s->address <= 0x79 && s->address > 0x72) {
            s->extra[s->ex][s->address - 0x73] = v & 127;
        }
        s->address++;
        if (v & 128) { s->cursor = 3; }
        break;
    case 9:
        assert(s->address >= 0x10000 && s->address < 0x14000 && s->remaining);
        s->ram[s->address++] = v;
        if (!--s->remaining) { s->cursor = 3; }
        break;
    default: assert(!"invalid MA7 packet state");
    }
}

static void start(void)
{
    memset(&target, 0, sizeof(target)); target.cursor = 3;
    msm5xxx_ma7_hw_translate_init(&t, receiver, &target);
    assert(msm5xxx_ma7_hw_translate_start(&t, 0));
}
static void bus(uint64_t ns, unsigned port, unsigned v)
{ assert(msm5xxx_ma7_hw_translate_bus(&t, ns, port, 1, v, true)); }
static void h(uint64_t ns, unsigned r, unsigned v)
{ bus(ns, 0, r); bus(ns, 0x80, v); }
static void reg(uint64_t ns, unsigned a, unsigned v)
{
    bus(ns, 0, 2);
    if (a < 128) { bus(ns, 0x80, a | 128); }
    else { bus(ns, 0x80, a & 127); bus(ns, 0x80, (a >> 7) | 128); }
    bus(ns, 0x80, v | 128);
}
static void mem(uint64_t ns, unsigned a, const uint8_t *data, unsigned n)
{
    assert(n && n <= 127);
    bus(ns, 0, 2); bus(ns, 0x80, a & 127); bus(ns, 0x80, (a >> 7) & 127);
    bus(ns, 0x80, (a >> 14) | 128); bus(ns, 0x80, n | 128);
    for (unsigned i = 0; i < n; i++) { bus(ns, 0x80, data[i]); }
}
static void synthetic_voice(uint64_t ns, unsigned slot)
{
    uint8_t v[30] = {0x81, 0x20, 0x09, 0xc3, 0xa4, 0x28, 0x11, 0xb2, 0x31,
                    0x00, 0xb2, 0xc1, 0x04, 0x00, 0x10, 0x00};
    unsigned b = slot < 16 ? slot * 6 : 0x110 + (slot - 16) * 6;
    mem(ns, 0x4000, v, 16); reg(ns, b, 0x40); reg(ns, b + 1, 0);
}

int main(void)
{
    start();
    assert(msm5xxx_ma7_hw_translate_can_idle(&t));
    assert(target.mode[0x18] == 124 && target.mode[0x19] == 124);
    assert(target.mode[0x1a] == 124 && target.mode[0x1b] == 124 && target.mode[0x30] == 0);
    assert(target.channel[0][23] == 124);
    puts("PASS reset, unmuted dry path, low-power mode");

    uint64_t before = target.writes;
    assert(msm5xxx_ma7_hw_translate_bus(&t, 5, 0, 1, 0xff, false));
    assert(target.writes == before && t.ignored_reads == 1);
    puts("PASS reads have no target side effects");

    synthetic_voice(10, 0);
    assert(t.voice_size[0] == 38 && t.multiplier_remaps == 1);
    assert(target.slot[0][1] == 2 && target.slot[0][2] == 0 && target.slot[0][3] == 0);
    assert(target.ram[0x10000] == 0x81 && target.ram[0x1000b] == 0xa2);
    assert(target.ram[0x10002] == 9 && target.ram[0x10007] == 8);
    assert(target.ram[0x12000] == 0x81);
    puts("PASS FM expansion, runtime SRAM mirror, MULTI equivalence");

    reg(20, 2, 124); reg(20, 3, 27); reg(20, 4, 127); reg(20, 5, 0x45);
    assert(target.slot[0][6] == 124 && target.slot[0][7] == 27 && target.slot[0][8] == 127);
    assert(target.slot[0][9] == 5 && target.slot[0][10] == 64 && target.keys == 1);
    assert(!msm5xxx_ma7_hw_translate_can_idle(&t));
    reg(21, 5, 5); reg(22, 5, 0x15);
    assert(!msm5xxx_ma7_hw_translate_can_idle(&t));
    puts("PASS pitch/channel/key, release and pending-DAMP cannot idle");

    reg(23, 3, 64 | 27); reg(23, 4, 127);
    assert(target.slot[0][9] == 16);
    reg(24, 0xf0, 8); reg(24, 0xf1, 1);
    assert(target.channel[0][16] == 8 && target.channel[0][17] == 0);
    puts("PASS EXCH bypass and MA5 pitch-ratio low-bit rule");

    h(30, 4, 128); h(30, 4, 0);
    assert(!msm5xxx_ma7_hw_translate_can_idle(&t) && t.resets == 1);
    h(30, 0x38, 1);
    synthetic_voice(31, 31);
    assert(target.slot[31][1] == 2 && target.slot[31][2] == 7 && target.slot[31][3] == 96);
    puts("PASS reset keeps pending-DAMP service and upper-bank slot31 addressing");

    start(); synthetic_voice(0, 0);
    h(0, 0x23, 57); h(0, 0x24, 144); h(0, 0x26, 3);
    h(100, 1, 0x82); h(100, 1, 0x85); h(100, 1, 0xc1);
    assert(target.keys == 0 && t.next_event_ns > 100 && t.next_event_ns < 9000000);
    uint64_t due = t.next_event_ns;
    assert(msm5xxx_ma7_hw_translate_advance(&t, due - 1)); assert(target.keys == 0);
    assert(msm5xxx_ma7_hw_translate_advance(&t, due)); assert(target.keys == 1 && target.key_ns == due);
    uint64_t counter = t.sequencer_q16;
    assert(msm5xxx_ma7_hw_translate_advance(&t, due + 1000000000));
    assert(t.sequencer_q16 == counter && t.delayed_count == 0);
    puts("PASS delayed FIFO due time and counter pause on starvation");

    start();
    h(0, 1, 0x80); h(0, 1, 0x85); h(0, 1, 0xc0);
    assert(target.keys == 0 && t.delayed_count == 3 && !msm5xxx_ma7_hw_translate_can_idle(&t));
    h(1, 0x26, 1); assert(target.keys == 1 && t.missing_voice == 1);
    h(2, 4, 0x20); assert(t.fifo_resets == 1);
    puts("PASS stopped FIFO waits, source-less voice is counted, reset is explicit");

    start();
    uint8_t samples[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    uint8_t wt[13] = {0x80, 2, 0xf8, 0, 0xc0, 0, 0, 0x41, 0, 0, 8, 0, 8};
    mem(0, 0x4100, samples, 8); mem(0, 0x4000, wt, 13);
    reg(0, 0x60, 0x40); reg(0, 0x61, 0);
    assert(t.voice_size[32] == 39 && !t.missing_samples);
    assert(target.ram[0x10808] == 0x90 && target.ram[0x10809] == 0x80);
    assert(target.ram[0x1080b] == 8);
    reg(1, 0x65, 64);
    assert(t.wt_note_on == 1 && target.slot[32][10] == 64);
    puts("PASS WT descriptor and exact sample-byte relocation");

    start(); h(0, 0x38, 2);
    wt[0] |= 2; wt[9] = wt[10] = 0;
    mem(0, 0x4100, samples, 8); mem(0, 0x4000, wt, 13);
    reg(0, 0x1a6, 0x40); reg(0, 0x1a7, 0); reg(1, 0x1ab, 64);
    assert(t.stream_note_on == 1 && t.stream_approximations == 1);
    assert(target.slot[57][10] == 64 && target.ram[0x10e4b] == 0 && target.ram[0x10e4d] == 8);
    puts("PASS MA5 stream alias uses the live mirrored WT ring with explicit approximation");
    wt[0] &= ~2u; wt[10] = 8;

    start();
    uint8_t *rom = calloc(1, 0x4000); assert(rom);
    msm5xxx_ma7_hw_translate_init(&t, receiver, &target);
    assert(msm5xxx_ma7_hw_translate_set_rom(&t, rom, 0x4000));
    assert(msm5xxx_ma7_hw_translate_start(&t, 0)); free(rom);
    wt[7] = 0x14; wt[8] = 0;
    mem(0, 0x4000, wt, 13); reg(0, 0x60, 0x40); reg(0, 0x61, 0);
    assert(t.rom_sample_bytes == 8 && t.rom_sample_uploads == 1 && !t.missing_samples);
    reg(0, 0x67, 0); /* deliberately not another ROM description */
    puts("PASS optional ROM bytes copied at runtime, no embedded sample data");

    start(); synthetic_voice(0, 0);
    wt[7] = 0x41;
    mem(0, 0x4100, samples, 8); mem(0, 0x4200, wt, 13);
    reg(0, 0x60, 0x42); reg(0, 0x61, 0);
    reg(1, 0x219, 0x10); reg(1, 0x21a, 20);
    assert((target.ram[0x10001] & 8) && !(target.ram[0x10801] & 8));
    assert(target.ram[0x10016] == 20 && t.filter_approximations);
    static const unsigned fc_source[5] = {0, 7, 1000, 8191, 16383};
    static const unsigned fc_offset3[5] = {8, 10, 1003, 8184, 8184};
    for (unsigned i = 0; i < 5; i++) {
        reg(1, 0x21b + 2 * i, fc_source[i] >> 7);
        reg(1, 0x21c + 2 * i, fc_source[i] & 127);
    }
    reg(1, 0x229, 0x31); reg(1, 0x219, 0x12);
    assert(target.ram[0x10017] == 0x61); /* WT mode bit is not LPF reset */
    reg(1, 0x232, 0x40); reg(1, 0x233, 3);
    assert(target.ram[0x10017] == 0x69);
    for (unsigned i = 0; i < 5; i++) {
        unsigned a = 0x10018 + 2 * i;
        assert(((unsigned)target.ram[a] << 8 | target.ram[a + 1]) == fc_offset3[i]);
    }
    reg(1, 0x229, 0x39);
    assert(target.ram[0x10017] == 0x71); /* doubled rate inhibits source reset */
    reg(1, 0x229, 0x31); reg(1, 0x232, 0x7f); reg(1, 0x233, 127);
    for (unsigned i = 0; i < 5; i++) {
        unsigned a = 0x10018 + 2 * i;
        assert(((unsigned)target.ram[a] << 8 | target.ram[a + 1]) == 8184);
    }
    reg(2, 0x219, 0x18);
    assert(!(target.ram[0x10001] & 8) && (target.ram[0x10801] & 8));
    assert(target.ram[0x1080e] == 20 && target.ram[0x1080f] == 0x69);
    for (unsigned i = 0; i < 5; i++) {
        unsigned a = 0x10810 + 2 * i;
        assert(((unsigned)target.ram[a] << 8 | target.ram[a + 1]) == 8184);
    }
    reg(3, 0x219, 0x10);
    assert((target.ram[0x10001] & 8) && !(target.ram[0x10801] & 8));
    reg(4, 0x219, 0);
    assert(!(target.ram[0x10001] & 8) && !(target.ram[0x10801] & 8));
    puts("PASS LPF engine selection, phase reset, unsigned cutoff offset and clamps");

    start();
    assert(!msm5xxx_ma7_hw_translate_bus(&t, 0, 0x80, 4, 0, true) && t.failed);
    start(); assert(msm5xxx_ma7_hw_translate_advance(&t, 100));
    assert(!msm5xxx_ma7_hw_translate_advance(&t, 99) && t.timestamp_regressions == 1);
    start(); h(0, 2, 0x7f); h(0, 2, 0x8f);
    assert(!msm5xxx_ma7_hw_translate_bus(&t, 0, 0x80, 1, 0xff, true));
    puts("PASS malformed width, time regression and out-of-range control fail closed");

    start(); synthetic_voice(0, 0);
    uint8_t four[30] = {0x81, 2};
    for (unsigned i = 0; i < 4; i++) { four[2 + i * 7 + 2] = 0xf0; four[2 + i * 7 + 5] = 0x10; }
    for (unsigned alg = 0; alg < 8; alg++) {
        four[1] = alg; mem(1 + alg, 0x4000, four, alg < 2 ? 16 : 30);
        reg(1 + alg, 1, 0);
        assert((target.ram[0x10001] & 7) == alg && t.voice_size[0] == (alg < 2 ? 38 : 58));
    }
    puts("PASS all 8 FM algorithms retain 2/4 operator shape");
    start(); bus(0, 0, 1);
    for (unsigned i = 0; i < MSM5XXX_MA7_DELAY_CAPACITY; i++) { bus(0, 0x80, 0); }
    assert(msm5xxx_ma7_hw_translate_bus(&t, 0, 0x80, 1, 0, true));
    assert(t.fifo_overflow == 1 && !t.failed && t.delayed_count == 512);
    puts("PASS full source FIFO drops the byte like hardware and counts it");

    start();
    assert(target.extra[0][0] == 124 && target.extra[0][1] == 64);
    h(1, 4, 128); h(1, 4, 0);
    assert(target.extra[0][0] == 124 && target.extra[0][1] == 64);
    puts("PASS extra volume is unity on initialization and guest reset");

    start();
    uint8_t voice[16] = {1, 0, 8, 0xc0, 0xf0, 0, 0, 0x10, 0,
                        8, 0xc0, 0xf0, 0, 0, 0x10, 0};
    mem(0, 0x4000, voice, sizeof(voice)); reg(0, 0, 0x40); reg(0, 1, 0);
    assert(target.ram[0x10000] == 0x81 && !(target.ram[0x10001] & 0x30));
    voice[0] = (23 << 3) | 1; voice[1] = 0x20;
    mem(1, 0x4000, voice, sizeof(voice)); reg(1, 1, 0);
    assert(target.ram[0x10000] == 0xb9 && (target.ram[0x10001] & 0x30) == 0x20);
    voice[1] = 0x10;
    mem(2, 0x4000, voice, sizeof(voice)); reg(2, 1, 0);
    assert(target.ram[0x10000] == 0x81 && (target.ram[0x10001] & 0x30) == 0x30);
    puts("PASS FM channel/fixed/bypass pan modes have independent golden bytes");

    static const uint8_t ar_cases[][5] = {
        /* source AR, BLOCK, KSR, target AR nibble, extension bit */
        {0, 0, 0, 0, 0}, {1, 0, 0, 1, 0}, {2, 0, 0, 1, 8},
        {8, 0, 0, 7, 8}, {8, 2, 0, 8, 0}, {13, 0, 0, 13, 0},
        {14, 6, 0, 13, 8}, {15, 0, 0, 15, 0}, {15, 7, 1, 15, 0},
        {10, 2, 1, 9, 8}, {12, 2, 1, 12, 0}
    };
    for (unsigned i = 0; i < sizeof(ar_cases) / sizeof(ar_cases[0]); i++) {
        start(); const uint8_t *c = ar_cases[i];
        voice[0] = 0x81; voice[1] = 0x20;
        voice[2] = 8 | c[2]; voice[4] = (c[0] << 4) | 6;
        mem(0, 0x4000, voice, sizeof(voice)); reg(0, 0, 0x40); reg(0, 1, 0);
        reg(1, 3, c[1] << 3); reg(1, 4, 0);
        assert(target.ram[0x10004] == (unsigned)((c[3] << 4) | 6));
        assert((target.ram[0x10007] & 8) == c[4]);
    }
    /* A pitch update must use the committed source voice, not newer SRAM. */
    start(); voice[2] = 8; voice[4] = 0x86;
    mem(0, 0x4000, voice, sizeof(voice)); reg(0, 0, 0x40); reg(0, 1, 0);
    voice[4] = 0x26; mem(1, 0x4000, voice, sizeof(voice));
    reg(2, 3, 2 << 3); reg(2, 4, 0);
    assert(target.ram[0x10004] == 0x86 && !(target.ram[0x10007] & 8));
    puts("PASS attack nearest-rate golden boundaries and committed-voice pitch refresh");

    start(); voice[4] = 0xf0; voice[8] = (7 << 3) | 3; voice[5] = 0;
    mem(0, 0x4000, voice, sizeof(voice)); reg(0, 0, 0x40); reg(0, 1, 0);
    assert(target.ram[0x10008] == ((28 << 3) | 3) && target.ram[0x10005] == 32);
    voice[5] = 60 << 2;
    mem(1, 0x4000, voice, sizeof(voice)); reg(1, 1, 0);
    assert(target.ram[0x10005] == (63 << 2));
    puts("PASS wave7 nearest spectral substitute, level correction and TL saturation");

    static const uint8_t multi_cases[16] = {0,1,2,3,4,5,6,7,8,9,10,10,12,12,15,15};
    start(); voice[5] = 0; voice[8] = 0;
    for (unsigned i = 0; i < 16; i++) {
        voice[7] = (i << 4) | 5;
        mem(i, 0x4000, voice, sizeof(voice)); reg(i, 0, 0x40); reg(i, 1, 0);
        assert(target.ram[0x1000b] == (unsigned)((multi_cases[i] << 4) | 5));
    }
    puts("PASS all multiplier aliases retain detune with no octave substitution");

    static const uint8_t wt_cases[][5] = {
        /* BLOCK, packed SR/flags, RR/DR, AR/SL, extension */
        {0, 0x38, 0x54, 0x66, 8}, {2, 0x38, 0x54, 0x76, 7},
        {4, 0x38, 0x54, 0x76, 15}, {6, 0x48, 0x65, 0x76, 8}
    };
    start();
    wt[0] = 0x79; wt[1] = 3; wt[2] = 0x38; wt[3] = 0x54; wt[4] = 0x76;
    wt[7] = 0x41; wt[8] = 0;
    mem(0, 0x4100, samples, 8); mem(0, 0x4000, wt, 13);
    reg(0, 0x60, 0x40); reg(0, 0x61, 0);
    assert(target.ram[0x10800] == 0x79 && target.ram[0x10801] == 0x23);
    for (unsigned i = 0; i < sizeof(wt_cases) / sizeof(wt_cases[0]); i++) {
        const uint8_t *c = wt_cases[i];
        reg(i + 1, 0x65, 0);
        reg(i + 1, 0x63, c[0] << 3); reg(i + 1, 0x64, 0);
        reg(i + 1, 0x65, 64);
        assert(target.ram[0x10802] == c[1] && target.ram[0x10803] == c[2]);
        assert(target.ram[0x10804] == c[3] && target.ram[0x10807] == c[4]);
    }
    uint64_t uploads = t.voice_uploads;
    reg(8, 0x63, 0); reg(8, 0x64, 0);
    assert(t.voice_uploads == uploads && t.wt_keyscale_approximations);
    assert(target.ram[0x10802] == 0x48 && target.slot[32][7] == 0);
    reg(9, 0x65, 64);
    assert(t.voice_uploads == uploads); /* same key level is not a new note */
    reg(9, 0x65, 0); reg(9, 0x65, 64);
    assert(target.ram[0x10802] == 0x38 && t.voice_uploads == uploads + 1);
    wt[0] = 0x78; wt[1] = 7; wt[2] = 8; wt[3] = 0xf0; wt[4] = 0xf0;
    mem(10, 0x4000, wt, 13); reg(10, 0x61, 0);
    assert(target.ram[0x10800] == 0x81 && target.ram[0x10801] == 0x33);
    assert(target.ram[0x10804] == 0xf0 && !(target.ram[0x10801] & 4));
    assert(!(target.ram[0x10802] & 1));
    puts("PASS WT rate byte order, key scaling, fixed pan and no-pan is not noise");
    start();
    assert(target.channel[0][14] == 0x10 && target.channel[16][14] == 0x10);
    reg(0, 0xe0, 0x10);
    assert(target.channel[0][14] == 0x11 && target.channel[0][15] == 0);
    reg(1, 0xe0, 0x47);
    assert(target.channel[0][14] == 0x10 && target.channel[0][15] == 7);
    for (unsigned i = 0; i < 8; i++) {
        reg(2 + i, 0xe0, i | 0x40);
        assert(target.channel[0][15] == i && target.channel[0][14] == 0x10);
    }
    puts("PASS HOLD bit0 is separate from voice AM depth and channel modulation");
    puts("22 translator test groups passed");
    return 0;
}
