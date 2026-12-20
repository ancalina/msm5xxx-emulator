"""Compile the shared LCD/audio aperture and verify register ownership."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


class AudioRegisterOwnershipTests(unittest.TestCase):
    def test_packet_and_audio_registers_are_selected_without_guest_pc(self):
        core = Path(__file__).resolve().parents[1] / "native/qemu"
        audio = (core / "msm5xxx-poc-audio.c").read_text(encoding="utf-8")
        display = (core / "msm5xxx-poc-display.c").read_text(encoding="utf-8")

        def function(source, name):
            matches = list(re.finditer(
                r"(?m)^(?:static\s+)?(?:bool|void|uint64_t|MemTxResult)\s+"
                + re.escape(name) + r"\(", source,
            ))
            self.assertTrue(matches, name)
            start = matches[-1].start()
            brace = source.index("{", matches[-1].end())
            depth, end = 1, brace + 1
            while depth:
                depth += (source[end] == "{") - (source[end] == "}")
                end += 1
            return source[start:end]

        functions = "\n".join((
            function(audio, "msm5xxx_poc_audio_packet_gate"),
            function(audio, "msm5xxx_poc_audio_packet_reject"),
            function(audio, "msm5xxx_poc_audio_packet_read"),
            function(audio, "msm5xxx_poc_audio_packet_write"),
            function(audio, "msm5xxx_poc_audio_packet_port_read"),
            function(audio, "msm5xxx_poc_audio_packet_port_write"),
            function(display, "msm5xxx_poc_lcd_aperture_read"),
            function(display, "msm5xxx_poc_lcd_aperture_write"),
        ))
        poc = (core / "msm5xxx-poc.c").read_text(encoding="utf-8")
        self.assertIn("&msm5xxx_poc_audio_packet_ops", poc)
        self.assertIn("0x02080000 + byte", poc)
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "msm5xxx-audio-request.h"
#define MSM5XXX_POC_LCD_APERTURE_BASE 0x02000000u
#define MSM5XXX_POC_LCD_APERTURE_SIZE 0x00800000u
typedef uint64_t hwaddr;
typedef int MemTxResult;
typedef struct { int unused; } MemTxAttrs;
#define MEMTX_OK 0
#define MEMTX_ERROR 1
typedef struct { bool running; struct { bool can_do_io; } neg; uint32_t pc; } CPUState;
typedef struct { CPUState parent; } ARMCPU;
#define CPU(p) (&(p)->parent)
typedef struct MSM5xxxPOCMachineState MSM5xxxPOCMachineState;
struct MSM5xxxPOCMachineState {
    ARMCPU *cpu;
    bool audio_packet_sequence, audio_packet_fault, audio_packet_reported;
    bool audio_packet_fifo_empty_known, audio_packet_ready;
    bool audio_packet_reset_armed, audio_packet_clear_pulse;
    bool audio_packet_clear_armed;
    uint8_t audio_packet_index, audio_packet_control, audio_packet_mode;
    uint8_t audio_packet_init[4][2], audio_packet_init_valid;
    unsigned audio_packet_trace_count;
    MSM5xxxAudioPacketSink audio_packet_sink;
    bool audio_enabled;
    uint32_t audio_base, audio_data_offset;
    uint64_t lcd_aperture_reads, lcd_aperture_writes;
    uint8_t *lcd_aperture_backing;
};
static ARMCPU arm;
static CPUState *current_cpu;
static MSM5xxxPOCMachineState state;
static bool in_vcpu = true;
static unsigned audio_reads, audio_writes, traces;
static bool qemu_in_vcpu_thread(void) { return in_vcpu; }
static void warn_report(const char *format, ...) { (void)format; }
static void msm5xxx_poc_backing_write(uint8_t *backing, hwaddr offset,
                                      uint64_t value, unsigned size) {
    for (unsigned i = 0; i < size; i++) backing[offset + i] = value >> (8 * i);
}
static uint64_t msm5xxx_poc_backing_read(const uint8_t *backing,
                                         hwaddr offset, unsigned size) {
    uint64_t value = 0;
    for (unsigned i = 0; i < size; i++) value |= (uint64_t)backing[offset + i] << (8 * i);
    return value;
}
static bool msm5xxx_poc_audio_read_owned(MSM5xxxPOCMachineState *s,
                                         hwaddr offset, unsigned size,
                                         uint64_t *value) {
    if (size != 1 || (offset != 0 && offset != s->audio_data_offset)) return false;
    audio_reads++;
    *value = 0xa0 + offset;
    return true;
}
static bool msm5xxx_poc_audio_write_owned(MSM5xxxPOCMachineState *s,
                                          hwaddr offset, uint64_t value,
                                          unsigned size) {
    (void)value;
    if (size != 1 || (offset != 0 && offset != s->audio_data_offset)) return false;
    audio_writes++;
    return true;
}
static void msm5xxx_poc_lcd_trace_write(MSM5xxxPOCMachineState *s,
                                        hwaddr address, uint64_t value,
                                        unsigned size) {
    (void)s; (void)address; (void)value; (void)size;
    traces++;
}
''' + functions + r'''
static void select_index(uint8_t index, uint32_t pc) {
    arm.parent.pc = pc;
    msm5xxx_poc_lcd_aperture_write(&state, 0x80000, index, 1);
}
static void data(uint8_t value, uint32_t pc) {
    arm.parent.pc = pc;
    msm5xxx_poc_lcd_aperture_write(&state, 0x80002, value, 1);
}
int main(void) {
    state.lcd_aperture_backing = calloc(1, MSM5XXX_POC_LCD_APERTURE_SIZE);
    assert(state.lcd_aperture_backing);
    state.cpu = &arm;
    state.audio_packet_sequence = true;
    arm.parent.running = arm.parent.neg.can_do_io = true;
    current_cpu = CPU(&arm);
    arm.parent.pc = 0x1234;
    assert(msm5xxx_poc_audio_packet_gate(&state, 0x02080000, 1, false));
    arm.parent.pc = 0xfedcba98;
    assert(msm5xxx_poc_audio_packet_gate(&state, 0x02080002, 1, true));
    assert(!msm5xxx_poc_audio_packet_gate(&state, 0x02080001, 1, true));
    assert(!msm5xxx_poc_audio_packet_gate(&state, 0x02080000, 2, false));
    in_vcpu = false;
    assert(!msm5xxx_poc_audio_packet_gate(&state, 0x02080000, 1, false));
    in_vcpu = true;

    select_index(4, 0x1010);
    data(0x80, 0xdeadbeef);
    data(0, 0x22222222);
    uint64_t value = msm5xxx_poc_lcd_aperture_read(&state, 0x80000, 1);
    assert(value == 3 && !state.lcd_aperture_reads && !traces);
    select_index(2, 0x31415926);
    const uint8_t packet[] = {0x5e, 0x82, 0x1b, 0, 0x84};
    for (unsigned i = 0; i < sizeof(packet); i++) data(packet[i], 0xabcdef01 + i);
    assert(state.audio_packet_sink.sequence_parameter_valid);
    assert(state.audio_packet_sink.sequence_parameter == 3456);
    assert(state.audio_packet_sink.sequence_config_valid);
    assert(state.audio_packet_sink.sequence_config == 4);

    unsigned packet_lcd_writes = state.lcd_aperture_writes;
    select_index(3, 0xabcdef10);
    assert(state.audio_packet_index == UINT8_MAX && !state.audio_packet_fault);
    data(0x5e, 0xabcdef11);
    assert(state.lcd_aperture_writes == packet_lcd_writes + 2);
    assert(!state.audio_packet_fault);
    state.lcd_aperture_backing[0x80002] = 0x6d;
    unsigned packet_lcd_reads = state.lcd_aperture_reads;
    uint64_t packet_read = 0;
    MemTxResult packet_read_result = msm5xxx_poc_audio_packet_port_read(
        &state, 2, &packet_read, 1, (MemTxAttrs){0});
    assert(packet_read_result == MEMTX_OK && packet_read == 0x6d);
    assert(state.lcd_aperture_reads == packet_lcd_reads + 1);

    packet_lcd_writes = state.lcd_aperture_writes;
    assert(msm5xxx_poc_audio_packet_port_write(
        &state, 0, 1, 1, (MemTxAttrs){0}) == MEMTX_OK);
    assert(msm5xxx_poc_audio_packet_port_write(
        &state, 2, 0x44, 1, (MemTxAttrs){0}) == MEMTX_OK);
    assert(state.lcd_aperture_writes == packet_lcd_writes + 2);
    assert(!state.audio_packet_fault);

    packet_lcd_writes = state.lcd_aperture_writes;
    assert(msm5xxx_poc_audio_packet_port_write(
        &state, 0, 4, 1, (MemTxAttrs){0}) == MEMTX_OK);
    assert(msm5xxx_poc_audio_packet_port_write(
        &state, 2, 0x80, 1, (MemTxAttrs){0}) == MEMTX_OK);
    assert(msm5xxx_poc_audio_packet_port_write(
        &state, 2, 0, 1, (MemTxAttrs){0}) == MEMTX_OK);
    assert(state.lcd_aperture_writes == packet_lcd_writes);
    assert(state.audio_packet_ready && !state.audio_packet_fault);
    packet_read_result = msm5xxx_poc_audio_packet_port_read(
        &state, 0, &packet_read, 1, (MemTxAttrs){0});
    assert(packet_read_result == MEMTX_OK && packet_read == 3);

    state.audio_enabled = true;
    state.audio_base = 0x02100000;
    state.audio_data_offset = 2;
    unsigned lcd_reads = state.lcd_aperture_reads;
    unsigned lcd_writes = state.lcd_aperture_writes;
    unsigned trace_count = traces;
    value = msm5xxx_poc_lcd_aperture_read(&state, 0x100000, 1);
    assert(value == 0xa0 && audio_reads == 1);
    msm5xxx_poc_lcd_aperture_write(&state, 0x100002, 0x55, 1);
    assert(audio_writes == 1 && state.lcd_aperture_writes == lcd_writes);
    state.lcd_aperture_backing[0x100001] = 0x5a;
    value = msm5xxx_poc_lcd_aperture_read(&state, 0x100001, 1);
    assert(value == 0x5a && state.lcd_aperture_reads == lcd_reads + 1);
    msm5xxx_poc_lcd_aperture_write(&state, 0x100001, 0x77, 1);
    assert(state.lcd_aperture_writes == lcd_writes + 1 &&
           traces == trace_count + 1);
    assert(arm.parent.pc == 0xabcdef11);
    free(state.lcd_aperture_backing);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "check.c").write_text(harness)
            subprocess.run([
                "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-parameter", "-fsanitize=undefined",
                "-fno-sanitize-recover=undefined", "-I", str(core),
                str(path / "check.c"), str(core / "msm5xxx-audio-request.c"),
                "-o", str(path / "check"),
            ], check=True, timeout=30)
            subprocess.run([str(path / "check")], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
