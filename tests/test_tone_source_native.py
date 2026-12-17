"""Synthetic register ownership tests for the native tone block."""
from native_source import read_native_source
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_matrix_wires_native import _function


@unittest.skipUnless(shutil.which(os.environ.get("CC", "cc")), "C compiler unavailable")
class ToneSourceNativeTests(unittest.TestCase):
    def test_register_writes_are_selected_by_address_width_and_tone_state(self):
        source = read_native_source(Path(__file__).resolve().parents[1] /
                                   "native/qemu/msm5xxx-poc.c")
        function = _function(source, "msm5xxx_poc_tone_write")
        program = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#define QEMU_CLOCK_VIRTUAL 0
#define LOG_GUEST_ERROR 0
#define MSM5XXX_TONE_REGISTER_BYTES 40u
typedef uint64_t hwaddr;
typedef struct { int unused; } QemuMutex;
typedef struct QEMUTimer QEMUTimer;
typedef struct { bool enabled; uint32_t period, clock_hz; } MSM5xxxToneChannel;
typedef struct {
    MSM5xxxToneChannel channel[2];
    uint8_t registers[40];
    unsigned ring_count;
} MSM5xxxTone;
typedef struct {
    bool tone_enabled, tone_log_enabled, audio_output_started;
    bool audio_pcm_enabled;
    QemuMutex audio_synth_lock;
    MSM5xxxTone tone;
    QEMUTimer *tone_timer;
    void *audio_voice;
    uint64_t tone_register_writes;
} MSM5xxxPOCMachineState;
static unsigned writes;
static uint64_t qemu_clock_get_ns(int clock) { (void)clock; return 10; }
static void qemu_mutex_lock(QemuMutex *lock) { (void)lock; }
static void qemu_mutex_unlock(QemuMutex *lock) { (void)lock; }
static void msm5xxx_tone_advance(MSM5xxxTone *tone, uint64_t now)
{ (void)tone; (void)now; }
static bool msm5xxx_tone_active(const MSM5xxxTone *tone)
{ return tone->channel[0].enabled || tone->channel[1].enabled; }
static void msm5xxx_tone_resync(MSM5xxxTone *tone) { (void)tone; }
static bool msm5xxx_tone_write(MSM5xxxTone *tone, unsigned offset,
                               unsigned size, uint8_t value)
{
    assert(size == 1 && offset < sizeof(tone->registers));
    tone->registers[offset] = value;
    tone->channel[offset >= 20].enabled = value != 0;
    tone->channel[offset >= 20].period = 100;
    tone->channel[offset >= 20].clock_hz = 1000;
    writes++;
    return true;
}
static void AUD_set_active_out(void *voice, bool active)
{ (void)voice; (void)active; }
static void timer_mod(QEMUTimer *timer, uint64_t deadline)
{ (void)timer; (void)deadline; }
static void qemu_log_mask(int mask, const char *format, ...)
{ (void)mask; (void)format; }
""" + function + r"""
int main(void)
{
    MSM5xxxPOCMachineState s = {0};
    msm5xxx_poc_tone_write(&s, 16, 0x31, 1);
    assert(!writes && !s.tone_register_writes);
    s.tone_enabled = true;
    msm5xxx_poc_tone_write(&s, 16, 0x3131, 2);
    assert(!writes && !s.tone_register_writes);
    msm5xxx_poc_tone_write(&s, 16, 0x31, 1);
    assert(writes == 1 && s.tone_register_writes == 1);
    assert(s.tone.registers[16] == 0x31 && s.audio_output_started);
    msm5xxx_poc_tone_write(&s, 17, 0x32, 1);
    msm5xxx_poc_tone_write(&s, 40, 0x33, 1);
    assert(writes == 1 && s.tone_register_writes == 1);
    msm5xxx_poc_tone_write(&s, 36, 0x41, 1);
    assert(writes == 2 && s.tone_register_writes == 2);
    return 0;
}
"""
        with tempfile.TemporaryDirectory(prefix="tone-source-") as directory:
            root = Path(directory)
            (root / "test.c").write_text(program)
            compiled = subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-O1",
                "-Wall", "-Wextra", "-Werror", str(root / "test.c"), "-o", str(root / "test")],
                capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(root / "test")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
