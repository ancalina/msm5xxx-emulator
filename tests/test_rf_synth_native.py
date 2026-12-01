"""Exercise the serial RF lock producer with synthetic GPIO transactions."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class RFSynthNativeTests(unittest.TestCase):
    def test_serial_commit_power_retune_and_reset(self):
        native = Path(__file__).resolve().parents[1] / 'native/qemu'
        source = r'''
#include <assert.h>
#include "msm5xxx-rf-synth.h"
static void pulse(MSM5xxxRFSynth *s, unsigned data) {
    msm5xxx_rf_synth_lines(s, 0x200 | data);
    msm5xxx_rf_synth_lines(s, data);
    msm5xxx_rf_synth_lines(s, 0x200 | data);
}
static void frame(MSM5xxxRFSynth *s, unsigned word, unsigned count) {
    msm5xxx_rf_synth_lines(s, 0x700);
    msm5xxx_rf_synth_lines(s, 0x600);
    pulse(s, 0x400); /* Start clock. */
    for (unsigned i = 0; i < count; i++) {
        unsigned data = word & (1u << (23 - i)) ? 0x400 : 0;
        pulse(s, data);
        if (i % 8 == 7) { msm5xxx_rf_synth_lines(s, data); }
    }
    msm5xxx_rf_synth_lines(s, 0x600);
    msm5xxx_rf_synth_lines(s, 0x700);
}
static void write_reg(MSM5xxxRFSynth *s, unsigned reg, unsigned value) {
    frame(s, 0x440000 | reg << 8 | value, 24);
}
int main(void) {
    MSM5xxxRFSynth s;
    msm5xxx_rf_synth_reset(&s);
    assert(!s.locked);
    for (unsigned i = 0; i < 10000; i++) { assert(!s.locked); }
    write_reg(&s, 0x0a, 0x10);
    write_reg(&s, 0x12, 1);
    write_reg(&s, 0x13, 0x23);
    assert(!s.locked);
    frame(&s, 0x441445, 23); /* A truncated write cannot complete tuning. */
    assert(!s.locked);
    frame(&s, 0x451445, 24); /* Another slave cannot produce our lock. */
    assert(!s.locked);
    write_reg(&s, 0x14, 0x45);
    assert(s.locked && s.divider == 0x12345);
    write_reg(&s, 0x0a, 0);
    assert(!s.locked);
    write_reg(&s, 0x0a, 0x90);
    assert(!s.locked);
    write_reg(&s, 0x0a, 0x10);
    assert(s.locked);
    write_reg(&s, 0x12, 2);
    assert(!s.locked);
    write_reg(&s, 0x13, 0x34);
    assert(!s.locked);
    write_reg(&s, 0x14, 0x56);
    assert(s.locked && s.divider == 0x23456);
    msm5xxx_rf_synth_reset(&s);
    assert(!s.locked && !s.fields);
    write_reg(&s, 0x0a, 0x10);
    write_reg(&s, 0x12, 1);
    write_reg(&s, 0x14, 0x45);
    write_reg(&s, 0x13, 0x23);
    assert(!s.locked); /* Out-of-order fields do not form a transaction. */
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'check.c').write_text(source)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-fsanitize=undefined', '-I', str(native),
                            str(path / 'check.c'), str(native / 'msm5xxx-rf-synth.c'),
                            '-o', str(path / 'check')], check=True, capture_output=True)
            subprocess.run([str(path / 'check')], check=True, capture_output=True)
