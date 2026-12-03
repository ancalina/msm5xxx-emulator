"""Exercise split-bank GPIO sense reads without CPU or scanner-PC state."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from native_source import read_native_source


class MatrixGpioNativeTests(unittest.TestCase):
    def test_every_physical_row_in_three_banks(self):
        source = read_native_source(Path(__file__).resolve().parents[1] /
                                    'native/qemu/msm5xxx-poc.c')
        reader = source[source.index('static uint64_t msm5xxx_poc_matrix_gpio_read('):
                        source.index('static uint64_t msm5xxx_poc_matrix_input_read(')]
        harness = r'''
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#define MSM5XXX_POC_MSM_BASE 0x3000000
#define MSM5XXX_POC_MSM_SIZE 0x1000
#define MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW 255
 typedef uint64_t hwaddr;
 typedef struct {
    unsigned matrix_input_address, matrix_input_gpio_port[3];
    unsigned matrix_input_gpio_mask[3], matrix_input_sideband_mask;
    unsigned matrix_input_row, matrix_input_rows, matrix_input_sense, matrix_input_active_reads;
    bool matrix_input_pressed;
    uint8_t backing[0x1000];
 } MSM5xxxPOCMachineState;
 static uint64_t msm5xxx_poc_halfword_backing_read(
     MSM5xxxPOCMachineState *s, unsigned offset, unsigned size) {
    assert(size == 1); return s->backing[offset];
 }
''' + reader + r'''
int main(void) {
    MSM5xxxPOCMachineState s = {0};
    s.matrix_input_address = 0x3000694;
    s.backing[0x694] = 0xa0;
    for (unsigned bank = 0; bank < 3; bank++) {
        s.matrix_input_gpio_port[bank] = 0x3000660 + bank * 4;
        s.matrix_input_gpio_mask[bank] = 0x81;
        s.backing[0x660 + bank * 4] = 0xff;
    }
    s.matrix_input_rows = 7;
    s.matrix_input_gpio_mask[0] = 0x83;
    s.matrix_input_pressed = true;
    unsigned ports[] = {0x660,0x660,0x660,0x664,0x664,0x668,0x668};
    unsigned bits[] = {1,2,128,1,128,1,128};
    for (unsigned row = 0; row < 7; row++) {
        unsigned port = ports[row];
        unsigned bit = bits[row];
        s.matrix_input_row = row;
        for (unsigned column = 0; column < 4; column++) {
            s.matrix_input_sense = 15 ^ (1 << column);
            assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) == 0xaf);
            s.backing[port] &= ~bit;
            assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) ==
                   (0xa0 | s.matrix_input_sense));
            s.backing[port] |= bit;
        }
    }
    s.matrix_input_pressed = false;
    for (unsigned bank = 0; bank < 3; bank++) s.backing[0x660+bank*4] = 0;
    assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) == 0xaf);
    s.matrix_input_sideband_mask = 0x10;
    s.matrix_input_row = 255;
    assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) == 0xbf);
    s.matrix_input_pressed = true;
    assert(msm5xxx_poc_matrix_gpio_read(&s, 0, 1) == 0xaf);
    assert(msm5xxx_poc_matrix_gpio_read(&s, 0x1001, 1) == 0);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'gpio.c'
            path.write_text(harness)
            executable = Path(directory) / 'gpio'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            str(path), '-o', str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
