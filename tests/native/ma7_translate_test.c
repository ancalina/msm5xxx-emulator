/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-ma7-hw-translate.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct Target {
    uint8_t ram[0x14000], mode[256], slot[64][11], channel[64][24];
    unsigned main_index, cursor, address, remaining, select, ch;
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
    assert(target.ram[0x10002] == 9 && target.ram[0x10007] == 0);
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
    reg(1, 0x219, 0x50); reg(1, 0x21a, 20);
    assert(target.ram[0x10001] & 8);
    assert(target.ram[0x10016] == 20 && t.filter_approximations);
    puts("PASS global MA5 slot0 LPF reaches MA7 extension with diagnostics");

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
    assert(!msm5xxx_ma7_hw_translate_bus(&t, 0, 0x80, 1, 0, true));
    assert(t.fifo_overflow == 1 && t.failed && t.delayed_count == 512);
    puts("PASS source FIFO capacity failure is explicit (no silent drop)");
    puts("15 translator test groups passed");
    return 0;
}
