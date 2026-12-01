#!/usr/bin/env python3
"""Compile the actual machine hooks against narrow QEMU/bridge test doubles.

This is an integration gate for the new hooks, not a full QEMU build. The real
source models, adapters, emitter and public type declarations are compiled. Only
QEMU services, the asynchronous bridge and native renderer calls are stubbed.
"""
from pathlib import Path
import os
import re
import shlex
import subprocess
import sys
import tempfile


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from native_source import read_native_source


ROOT = Path(__file__).resolve().parents[2]
QEMU = ROOT / "native/qemu"
SOURCE = read_native_source(QEMU / "msm5xxx-poc.c")


def function(name):
    match = re.search(r"^static [^;{]+?\b" + re.escape(name) +
                      r"\s*\([^;{]*\)\s*\{", SOURCE, re.M)
    if not match:
        raise AssertionError(f"machine function missing: {name}")
    masked = re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                    lambda m: " " * len(m[0]), SOURCE, flags=re.S)
    opening = match.end() - 1
    depth = 0
    for i in range(opening, len(masked)):
        depth += (masked[i] == "{") - (masked[i] == "}")
        if not depth:
            return SOURCE[match.start():i + 1]
    raise AssertionError(f"unclosed machine function: {name}")


# The legacy source ports must never be mirrored into the MA5 helper. Actual
# MMIO guard implementations need the full CPU/device tree and are not stubbed.
for name in ("msm5xxx_poc_audio_opaque_read", "msm5xxx_poc_audio_opaque_write",
             "msm5xxx_poc_audio_read_owned", "msm5xxx_poc_audio_write_owned"):
    body = function(name)
    assert body.count("msm5xxx_ma_hw_bus(") == 1, name
    assert re.search(r"if\s*\(s->audio_ma5\)\s*\{\s*msm5xxx_ma_hw_bus\(", body), name

NAMES = (
    "msm5xxx_poc_ma_hw_emit", "msm5xxx_poc_ma_hw_time",
    "msm5xxx_poc_ma_hw_translation_result", "msm5xxx_poc_ma_hw_translation_log",
    "msm5xxx_poc_ma_hw_tick", "msm5xxx_poc_ma_hw_reset",
    "msm5xxx_poc_ma2_synth_output", "msm5xxx_poc_ma2_direct_update",
    "msm5xxx_poc_ma3_operation",
)

STUBS = r'''
#include "msm5xxx-ma-hw-bridge.h"
#include "msm5xxx-ma2-hw-translate.h"
#include "msm5xxx-ma3-hw-translate.h"
#include "msm5xxx-ma3-render.h"
#include "msm5xxx-ma3-stream.h"
#include <assert.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define MIN(a,b) ((a) < (b) ? (a) : (b))
#define MAX(a,b) ((a) > (b) ? (a) : (b))
#define QEMU_CLOCK_VIRTUAL 0
#define LOG_UNIMP 1
typedef struct QEMUTimer {
    uint64_t expiry;
    bool pending;
    void (*callback)(void *);
    void *opaque;
} QEMUTimer;
struct MSM5xxxMAHwBridge {
    uint64_t origin, last_bus, horizon, writes;
    unsigned rate, generation;
    bool ready, disabled;
    size_t available;
    char dll[64], error[128];
};
typedef struct MSM5xxxPOCMachineState {
    bool audio_ma2, audio_ma3, audio_ma5, audio_enabled, audio_pcm_enabled;
    bool tone_enabled, audio_synth_lock_initialized, ma5_pcm_initialized;
    bool ma_hw_reported, ma_hw_output_started, audio_pcm_failed;
    const char *ma2_hw_dll, *ma3_hw_dll, *ma5_hw_dll, *ma_hw_helper, *ma_hw_wine;
    const char *ma7_hw_so, *ma7_hw_fallback_so, *ma7_ma5_rom;
    const char *audio_stream_chardev;
    void *audio_voice;
    int audio_synth_lock, audio_core_lock;
    uint64_t ma_hw_sequence, ma_hw_horizon_ns, ma_hw_retimed, ma_hw_max_late_ns;
    uint64_t ma_hw_counters_logged;
    MSM5xxxMAHwBridge *ma_hw;
    MSM5xxxMAHwTranslate ma_hw_translate;
    MSM5xxxMA2HwTranslate ma2_hw_translate;
    MSM5xxxMA3HwTranslate ma3_hw_translate;
    QEMUTimer *ma_hw_timer, *ma2_audio_timer, *ma3_audio_timer;
    MSM5xxxMA2Audio ma2_audio;
    MSM5xxxMA2PCM ma2_pcm;
    MSM5xxxMA3Audio ma3_audio;
    MSM5xxxMA3Renderer ma3_renderer;
    MSM5xxxMA3StreamEngine ma3_stream;
    MSM5xxxAudioSynth audio_synth;
} MSM5xxxPOCMachineState;
static uint64_t clock_ns, native_ns, stream_ns, pcm_ns;
static unsigned new_calls, timer_mod_calls, warnings, activated;
static unsigned render_calls, stream_calls, synth_calls, flush_calls;
static bool new_fails, native_accepts = true, pcm_consumes;
static int flush_result;
static MSM5xxxAudioEvent native_event;
uint64_t qemu_clock_get_ns(int clock) { assert(clock == 0); return clock_ns; }
bool timer_pending(QEMUTimer *t) { return t->pending; }
uint64_t timer_expire_time_ns(QEMUTimer *t) { return t->expiry; }
void timer_mod_ns(QEMUTimer *t, uint64_t ns) {
    assert(t); t->expiry = ns; t->pending = true; timer_mod_calls++;
}
void timer_del(QEMUTimer *t) { assert(t); t->pending = false; }
QEMUTimer *timer_new_ns(int clock, void (*callback)(void *), void *opaque) {
    QEMUTimer *t = calloc(1, sizeof(*t)); assert(clock == 0 && t);
    t->callback = callback; t->opaque = opaque; return t;
}
void qemu_mutex_lock(int *lock) { assert(*lock == 0); *lock = 1; }
void qemu_mutex_unlock(int *lock) { assert(*lock == 1); *lock = 0; }
void warn_report(const char *format, ...) { (void)format; warnings++; }
void qemu_log_mask(int mask, const char *format, ...)
    __attribute__((format(printf, 2, 3)));
void qemu_log_mask(int mask, const char *format, ...) { (void)mask; (void)format; }
void AUD_set_active_out(void *voice, bool on) { assert(voice && on); activated++; }
MSM5xxxMAHwBridge *msm5xxx_ma_hw_new(const char *helper, const char *dll,
    const char *wine, unsigned rate, unsigned generation, uint64_t ns) {
    MSM5xxxMAHwBridge *b;
    assert(helper && *helper && wine); new_calls++;
    if (new_fails) return NULL;
    b = calloc(1, sizeof(*b)); assert(b);
    b->origin = b->last_bus = b->horizon = ns;
    b->rate = rate; b->generation = generation;
    snprintf(b->dll, sizeof(b->dll), "%s", dll); return b;
}
MSM5xxxMAHwBridge *msm5xxx_ma_hw_new_ma7(const char *library, const char *fallback,
    const char *rom, unsigned rate, uint64_t ns) {
    assert(library && !strcmp(library, "MA7.so"));
    assert(fallback && !strcmp(fallback, "packaged.so"));
    assert(rom && !strcmp(rom, "voices.bin"));
    return msm5xxx_ma_hw_new("native", library, "", rate, 5, ns);
}
void msm5xxx_ma_hw_free(MSM5xxxMAHwBridge *b) { free(b); }
void msm5xxx_ma_hw_bus(MSM5xxxMAHwBridge *b, uint64_t ns,
    unsigned offset, unsigned size, unsigned value, bool write) {
    if (!b || b->disabled) return;
    assert(ns >= b->last_bus && ns >= b->horizon);
    assert((offset == 0 || offset == 128) && size == 1 && value < 256 && write);
    b->last_bus = b->horizon = ns; b->writes++;
}
void msm5xxx_ma_hw_advance(MSM5xxxMAHwBridge *b, uint64_t ns) {
    assert(b && ns >= b->horizon); b->horizon = ns;
}
void msm5xxx_ma_hw_disable(MSM5xxxMAHwBridge *b, const char *reason) {
    if (b) { b->disabled = true; snprintf(b->error, sizeof(b->error), "%s", reason); }
}
bool msm5xxx_ma_hw_ready(MSM5xxxMAHwBridge *b) {
    return b && b->ready && !b->disabled;
}
size_t msm5xxx_ma_hw_available(MSM5xxxMAHwBridge *b) { return b ? b->available : 0; }
void msm5xxx_ma_hw_error(MSM5xxxMAHwBridge *b, char *out, size_t size) {
    snprintf(out, size, "%s", b ? b->error : "");
}
int msm5xxx_poc_audio_pcm_flush(MSM5xxxPOCMachineState *s) {
    assert(s->audio_core_lock); flush_calls++; return flush_result;
}
bool msm5xxx_ma3_renderer_operation(MSM5xxxMA3Renderer *r,
    const MSM5xxxMA3Audio *a, const MSM5xxxMA3Operation *op, MSM5xxxAudioSynth *s) {
    assert(r && a && s); render_calls++; native_ns = op->timestamp_ns; return true;
}
bool msm5xxx_ma3_stream_operation(MSM5xxxMA3StreamEngine *s,
    const MSM5xxxMA3Audio *a, const MSM5xxxMA3Operation *op) {
    assert(s && a); stream_calls++; stream_ns = op->timestamp_ns; return true;
}
uint64_t msm5xxx_audio_synth_clamp_event_timestamp(MSM5xxxAudioSynth *s, uint64_t ns) {
    return MAX(s->clock_ns, ns);
}
bool msm5xxx_audio_synth_event(MSM5xxxAudioSynth *s, uint64_t ns,
    const MSM5xxxAudioEvent *event) {
    assert(s); native_event = *event; native_ns = ns; synth_calls++;
    return native_accepts;
}
bool msm5xxx_poc_ma2_pcm_advance(MSM5xxxPOCMachineState *s, uint64_t ns) {
    assert(s); pcm_ns = ns;
    return !pcm_consumes || msm5xxx_ma2_pcm_advance(&s->ma2_pcm,
        &s->ma2_audio, ns, NULL, NULL);
}
bool msm5xxx_poc_ma2_timbre(const MSM5xxxPOCMachineState *s,
    const MSM5xxxMA2FMChannel *ch, MSM5xxxAudioEvent *e) {
    assert(s && ch && e); return false;
}
'''

TESTS = r'''
static MSM5xxxPOCMachineState s;
static MSM5xxxMA2Audio before2;
static MSM5xxxMA3Audio before3;
static void setup(unsigned generation) {
    memset(&s, 0, sizeof(s));
    msm5xxx_ma2_reset(&s.ma2_audio); msm5xxx_ma3_reset(&s.ma3_audio);
    s.audio_ma2 = generation == 2; s.audio_ma3 = generation == 3;
    s.audio_ma5 = generation == 5;
    s.audio_enabled = s.audio_pcm_enabled = s.audio_synth_lock_initialized = true;
    s.ma5_pcm_initialized = true; s.ma_hw_helper = "test-helper";
    s.ma2_hw_dll = "ma2/M5_EmuHw.dll"; s.ma3_hw_dll = "ma3/M5_EmuHw.dll";
    s.ma5_hw_dll = "ma5/M5_EmuHw.dll";
    clock_ns = 1000;
    new_fails = pcm_consumes = false; native_accepts = true; flush_result = 0;
    render_calls = stream_calls = synth_calls = flush_calls = 0;
}
static void snapshot(void) { before2 = s.ma2_audio; before3 = s.ma3_audio; }
static void passive(void) {
    assert(!memcmp(&before2, &s.ma2_audio, sizeof(before2)));
    assert(!memcmp(&before3, &s.ma3_audio, sizeof(before3)));
    assert(!s.audio_synth_lock && !s.audio_core_lock);
}
static void cleanup(void) {
    msm5xxx_ma_hw_free(s.ma_hw); free(s.ma_hw_timer);
    free(s.ma2_audio_timer); free(s.ma3_audio_timer);
}
static void reset_tests(void) {
    const unsigned generations[] = {2, 3, 5};
    for (unsigned i = 0; i < 3; i++) {
        unsigned g = generations[i]; setup(g); snapshot();
        msm5xxx_poc_ma_hw_reset(&s); passive();
        assert(s.ma_hw && s.ma_hw->generation == 5);
        assert(s.ma_hw->rate == MSM5XXX_AUDIO_SAMPLE_RATE);
        assert(!strcmp(s.ma_hw->dll, g == 2 ? s.ma2_hw_dll :
                       g == 3 ? s.ma3_hw_dll : s.ma5_hw_dll));
        assert(s.ma_hw->origin == 1000 && s.ma_hw_horizon_ns == 1000);
        assert(s.ma_hw_timer && s.ma_hw_timer->expiry == 10001000);
        assert(s.ma_hw_translate.initialized == (g != 5));
        assert((s.ma_hw->writes > 0) == (g != 5));
        clock_ns = 2000;
        msm5xxx_poc_ma_hw_reset(&s); passive();
        assert(s.ma_hw->origin == 2000 && s.ma_hw_horizon_ns == 2000);
        cleanup();
    }
    for (unsigned i = 0; i < 3; i++) {
        unsigned g = generations[i]; setup(g); snapshot();
        s.ma7_hw_so = "MA7.so"; s.ma7_hw_fallback_so = "packaged.so";
        s.ma7_ma5_rom = "voices.bin"; s.ma_hw_helper = NULL;
        s.ma2_hw_dll = s.ma3_hw_dll = s.ma5_hw_dll = NULL;
        msm5xxx_poc_ma_hw_reset(&s); passive();
        assert(s.ma_hw && !strcmp(s.ma_hw->dll, "MA7.so"));
        assert(s.ma_hw->generation == 5 && s.ma_hw->rate == MSM5XXX_AUDIO_SAMPLE_RATE);
        assert(s.ma_hw_translate.initialized == (g != 5));
        cleanup();
    }
    setup(3); s.ma3_hw_dll = ""; snapshot(); unsigned count = new_calls;
    msm5xxx_poc_ma_hw_reset(&s); passive(); assert(!s.ma_hw && new_calls == count);
    s.ma3_hw_dll = "M5_EmuHw.dll"; s.tone_enabled = true;
    msm5xxx_poc_ma_hw_reset(&s); passive(); assert(!s.ma_hw && new_calls == count);
    s.tone_enabled = false; new_fails = true;
    msm5xxx_poc_ma_hw_reset(&s); passive(); assert(!s.ma_hw && new_calls == count + 1);
    cleanup();
}
static void horizon_tests(void) {
    setup(3); msm5xxx_poc_ma_hw_reset(&s);
    s.ma3_audio.running = true; s.ma3_audio.fifo_count = 1;
    s.ma3_audio.now_ns = 1000; s.ma3_audio.stream_ready_ns = 6000;
    s.ma3_audio_timer = timer_new_ns(0, NULL, NULL);
    timer_mod_ns(s.ma3_audio_timer, 4000); snapshot(); clock_ns = 10000;
    msm5xxx_poc_ma_hw_tick(&s); passive();
    assert(s.ma_hw->horizon == 4000 && s.ma_hw_timer->expiry == 10010000);
    assert(s.ma3_audio_timer->pending && s.ma3_audio_timer->expiry == 4000);
    timer_del(s.ma3_audio_timer); msm5xxx_poc_ma_hw_tick(&s); passive();
    assert(s.ma_hw->horizon == 6000);
    s.ma3_audio.fifo_count = 0; snapshot(); msm5xxx_poc_ma_hw_tick(&s); passive();
    assert(s.ma_hw->horizon == 10000);
    s.ma3_audio.fifo_count = 1; s.ma3_audio.stream_ready_ns = 3000; snapshot();
    clock_ns = 11000; msm5xxx_poc_ma_hw_tick(&s); passive();
    assert(s.ma_hw->horizon == 10000);
    assert(msm5xxx_poc_ma_hw_time(&s, 7000) == 10000);
    assert(s.ma_hw_retimed == 1 && s.ma_hw_max_late_ns == 3000); passive();
    s.ma_hw->ready = true; s.ma_hw->available = MSM5XXX_AUDIO_TARGET_FRAMES;
    s.audio_voice = &s; s.audio_stream_chardev = "test";
    unsigned active_before = activated; msm5xxx_poc_ma_hw_tick(&s); passive();
    assert(activated == active_before + 1 && flush_calls == 1);
    cleanup();
    setup(2); msm5xxx_poc_ma_hw_reset(&s);
    s.ma2_audio.sequence[0].running = s.ma2_audio.sequence[0].pending = true;
    s.ma2_audio.sequence[0].deadline_ns = 5000;
    s.ma2_audio_timer = timer_new_ns(0, NULL, NULL);
    timer_mod_ns(s.ma2_audio_timer, 4000); snapshot(); clock_ns = 10000;
    msm5xxx_poc_ma_hw_tick(&s); passive(); assert(s.ma_hw->horizon == 4000);
    timer_del(s.ma2_audio_timer); msm5xxx_poc_ma_hw_tick(&s); passive();
    assert(s.ma_hw->horizon == 5000); cleanup();
}
static void ma3_hook_tests(void) {
    setup(3); msm5xxx_poc_ma_hw_reset(&s);
    s.ma3_audio.reg[0] = 8; s.ma3_audio.reg[1] = 0x50;
    s.ma3_audio.reg[2] = 0x7c; s.ma3_audio.reg[3] = 0x2a;
    s.ma3_audio.reg[4] = 0x4a; s.ma3_audio.reg[5] = 0x40;
    s.ma3_audio.reg[0x90] = 0x7c; s.ma3_audio.reg[0xa0] = 0x40;
    s.ma3_audio.reg[0xc0] = 8; snapshot();
    MSM5xxxMA3Operation op = {.kind=MSM5XXX_MA3_OP_REGISTER_WRITE,
        .timestamp_ns=500, .address=5, .value=0x40};
    msm5xxx_poc_ma3_operation(&s, &op); passive();
    assert(s.ma_hw_translate.note_on == 1 && s.ma_hw_retimed == 1);
    assert(native_ns == 500 && stream_ns == 500 && op.timestamp_ns == 500);
    assert(render_calls == 1 && stream_calls == 1 && s.ma_hw->last_bus == 1000);
    uint64_t writes = s.ma_hw->writes;
    msm5xxx_poc_ma_hw_translation_result(&s, false); passive();
    assert(s.ma_hw_translate.failed && s.ma_hw->disabled);
    op.timestamp_ns = 1500; msm5xxx_poc_ma3_operation(&s, &op); passive();
    assert(render_calls == 2 && stream_calls == 2 && native_ns == 1500);
    assert(s.ma_hw->writes == writes);
    unsigned mods = timer_mod_calls, warned = warnings;
    clock_ns = 2000; msm5xxx_poc_ma_hw_tick(&s); passive();
    assert(timer_mod_calls == mods && warnings == warned + 1 && s.ma_hw_reported);
    msm5xxx_poc_ma_hw_tick(&s); assert(warnings == warned + 1);
    s.audio_pcm_enabled = false; msm5xxx_poc_ma3_operation(&s, &op); passive();
    assert(render_calls == 2 && stream_calls == 3); cleanup();
}
static void ma2_hook_tests(void) {
    setup(2); msm5xxx_poc_ma_hw_reset(&s);
    s.ma2_audio.fm_voice[0] = (MSM5xxxMA2FMVoice){.valid=true,
        .info=0x30,.operator_count=2,
        .operation={{{0x13,0x82,0xf3,0x25,0xab}},{{0x24,0x71,0xe1,4,5}}}};
    s.ma2_audio.fm_channel[0].active_voice_slot = 0;
    s.ma2_audio.fm_channel[0].volume = 127;
    MSM5xxxMA2Output op = {.kind=MSM5XXX_MA2_OUTPUT_EVENT,
        .timestamp_ns=500,.voice_id=1,.channel=0,.note=69,
        .event={.kind=MSM5XXX_MA2_COMPACT_NOTE}};
    snapshot(); assert(msm5xxx_poc_ma2_synth_output(&s, &op)); passive();
    assert(s.ma_hw_translate.note_on == 1 && s.ma_hw_retimed == 1);
    assert(native_ns == 500 && pcm_ns == 500 && op.timestamp_ns == 500);
    assert(synth_calls == 1 && native_event.kind == MSM5XXX_AUDIO_EVENT_NOTE_ON);
    s.ma2_audio.fm_channel[0].direct_fnum = 600;
    s.ma2_audio.fm_channel[0].direct_block = 4;
    s.ma2_audio.fm_channel[0].key_on = true; snapshot(); clock_ns = 1500;
    assert(msm5xxx_poc_ma2_direct_update(&s, 0xc0, false)); passive();
    assert(s.ma_hw_translate.note_on == 2 && native_ns == 1500);
    assert(native_event.kind == MSM5XXX_AUDIO_EVENT_NOTE_ON && native_event.direct_phase_step);
    msm5xxx_poc_ma_hw_translation_result(&s, false);
    uint64_t writes = s.ma_hw->writes; op.timestamp_ns = 2000;
    assert(msm5xxx_poc_ma2_synth_output(&s, &op)); passive();
    assert(s.ma_hw->writes == writes && native_ns == 2000 && synth_calls == 3);
    native_accepts = false;
    assert(!msm5xxx_poc_ma2_synth_output(&s, &op)); passive();
    assert(s.ma_hw->writes == writes); cleanup();
}
static void adpcm_retrigger_test(void) {
    setup(2); msm5xxx_poc_ma_hw_reset(&s);
    s.ma2_audio.page = MSM5XXX_MA2_PAGE_REG0;
    s.ma2_audio.index = MSM5XXX_MA2_ADPCM_WAVE_DATA;
    for (unsigned i = 0; i < MSM5XXX_MA2_ADPCM_WAVE_CAPACITY; i++)
        assert(msm5xxx_ma2_data_write(&s.ma2_audio, (uint8_t)i));
    s.ma2_audio.control = MSM5XXX_MA2_ADPCM_START;
    s.ma2_audio.adpcm_gate.deadline_ns = 210000000;
    s.ma2_audio.register_shadow[1][0x20] = 31;
    s.ma2_audio.register_shadow[1][0x21] = 31;
    msm5xxx_ma2_pcm_start(&s.ma2_pcm, 0);
    MSM5xxxMA2Audio expected = s.ma2_audio;
    MSM5xxxMA2PCM expected_pcm = s.ma2_pcm;
    assert(msm5xxx_ma2_pcm_advance(&expected_pcm, &expected, 10000000, NULL, NULL));
    assert(expected.fifo_count[MSM5XXX_MA2_FIFO_ADPCM_WAVE] == 364);
    MSM5xxxMA2Output op = {.kind=MSM5XXX_MA2_OUTPUT_EVENT,
        .timestamp_ns=10000000, .stream=MSM5XXX_MA2_FIFO_ADPCM_SEQUENCE,
        .event={.kind=MSM5XXX_MA2_COMPACT_WAVE}};
    pcm_consumes = true;
    assert(msm5xxx_poc_ma2_synth_output(&s, &op));
    /* New stream data must be copied after old PCM reaches the event time. */
    assert(s.ma2_hw_translate.wave_capacity == 400);
    assert(s.ma2_hw_translate.wave_written == expected.fifo_count[MSM5XXX_MA2_FIFO_ADPCM_WAVE]);
    assert(!memcmp(&s.ma2_audio, &expected, sizeof(expected)));
    assert(s.ma2_pcm.active && s.ma2_pcm.frame == 441);
    cleanup();
}
int main(void) {
    reset_tests(); horizon_tests(); ma3_hook_tests(); ma2_hook_tests(); adpcm_retrigger_test();
    puts("QEMU extracted-hook checks passed: MA7 native selection without helper, generation 5, passive source models, "
         "source timer/model horizon, monotonic audio, original native timestamps, "
         "translation failure fallback, ADPCM retrigger FIFO ordering, MA5-only raw bus guards.");
    return 0;
}
'''


with tempfile.TemporaryDirectory(prefix="ma-hooks-") as directory:
    path = Path(directory)
    unit = path / "hooks.c"
    unit.write_text(STUBS + "\n\n" + "\n\n".join(map(function, NAMES)) + TESTS)
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(QEMU),
        str(unit), *(str(QEMU / name) for name in (
            "msm5xxx-ma-hw-translate.c", "msm5xxx-ma2-hw-translate.c",
            "msm5xxx-ma3-hw-translate.c", "msm5xxx-ma2-audio.c",
            "msm5xxx-ma3-audio.c")), "-lm", "-o", str(path / "hooks")]
    subprocess.run(command, check=True)
    subprocess.run([str(path / "hooks")], check=True)
