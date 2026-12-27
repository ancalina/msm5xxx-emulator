"""GPIO PMIC frame boundaries, reset values and read/write clocking."""
import subprocess
import tempfile
import unittest
from pathlib import Path


class PmicSerialNativeTests(unittest.TestCase):
    def test_protocol(self):
        native = Path(__file__).resolve().parents[1] / 'native/qemu'
        program = r'''
#include "msm5xxx-pmic-serial.h"
#include <assert.h>
#include <stddef.h>
static void bit(MSM5xxxPmicSerial *s, bool value) {
    msm5xxx_pmic_serial_step(s, false, true, true, true, value, true);
    msm5xxx_pmic_serial_step(s, true, false, true, true, value, true);
}
static void command(MSM5xxxPmicSerial *s, unsigned reg, bool read) {
    unsigned value = (reg << 1) | read;
    for (int n = 6; n >= 0; n--) bit(s, (value >> n) & 1);
}
static unsigned read_byte(MSM5xxxPmicSerial *s, unsigned reg) {
    command(s, reg, true);
    msm5xxx_pmic_serial_step(s, false, false, true, false, false, true);
    unsigned value = 0;
    for (int n = 0; n < 8; n++) {
        bool a, b;
        assert(msm5xxx_pmic_serial_input(s, &a));
        assert(msm5xxx_pmic_serial_input(s, &b) && a == b);
        value = (value << 1) | a;
        msm5xxx_pmic_serial_step(s, false, true, false, false, false, true);
        msm5xxx_pmic_serial_step(s, true, false, false, false, false, true);
    }
    bool level;
    assert(!msm5xxx_pmic_serial_input(s, &level));
    return value;
}
static void send_byte(MSM5xxxPmicSerial *s, unsigned value) {
    for (int n = 7; n >= 0; n--) bit(s, (value >> n) & 1);
}
static void paired_frame(void) {
    MSM5xxxPmicSerial s;
    bool high;
    msm5xxx_pmic_serial_reset(&s, NULL);
    s.paired_command = true;
    send_byte(&s, (12 << 2) | 1);
    send_byte(&s, 0xa5);
    assert(s.registers[12] == 0xa5 && s.writes == 1);
    send_byte(&s, (12 << 2) | 3);
    assert(!s.read && !s.command_bits);
    send_byte(&s, (12 << 2) | 2);
    msm5xxx_pmic_serial_step(&s, false, false, true, false, false, true);
    assert(!msm5xxx_pmic_serial_input(&s, &high));
    for (int i = 7; i >= 0; i--) {
        msm5xxx_pmic_serial_step(&s, false, true, false, false, false, true);
        msm5xxx_pmic_serial_step(&s, true, false, false, false, false, true);
        assert(msm5xxx_pmic_serial_input(&s, &high) && high == ((0xa5 >> i) & 1));
    }
    assert(s.reads == 1);
    msm5xxx_pmic_serial_step(&s, false, false, false, false, false, false);
    assert(!msm5xxx_pmic_serial_input(&s, &high));
}
int main(void) {
    MSM5xxxPmic pmic = { .adc_value = 194, .dc0_value = 255,
                         .dc0_input_mux = 3, .dc0_battery_mux = 256 };
    assert(msm5xxx_pmic_adc(&pmic, MSM5XXX_PMIC_DC0, 3) == 255);
    pmic.dc0_value = 175;
    assert(msm5xxx_pmic_adc(&pmic, MSM5XXX_PMIC_DC0, 3) == 175);
    assert(msm5xxx_pmic_adc(&pmic, MSM5XXX_PMIC_DC0, 0x33) == 194);
    assert(msm5xxx_pmic_adc(&pmic, MSM5XXX_PMIC_DC0, 256) == 194);
    pmic.dc0_input_mux = 256;
    assert(msm5xxx_pmic_adc(&pmic, MSM5XXX_PMIC_DC0, 0x33) == 175);
    msm5xxx_pmic_boot_reset(&pmic);
    assert(msm5xxx_pmic_boot_command(&pmic, 2, 0x1020000) == 0x20);
    assert(msm5xxx_pmic_boot_command(&pmic, 2, 0x1410000) == 8);
    msm5xxx_pmic_boot_key(&pmic);
    msm5xxx_pmic_boot_command(&pmic, 1, 0x330008);
    msm5xxx_pmic_boot_command(&pmic, 2, 0x330004);
    assert(msm5xxx_pmic_boot_command(&pmic, 2, 0x1300000) == 8);
    msm5xxx_pmic_boot_command(&pmic, 2, 0x330008);
    assert(msm5xxx_pmic_boot_command(&pmic, 2, 0x1300000) == 0);
    assert(msm5xxx_pmic_boot_command(&pmic, 2, 0x1330000) == 0);
    assert(msm5xxx_pmic_boot_command(&pmic, 1, 0x1330000) == 8);
    msm5xxx_pmic_boot_reset(&pmic);
    assert(msm5xxx_pmic_boot_command(&pmic, 1, 0x1330000) == 0);
    assert(msm5xxx_pmic_boot_command(&pmic, 2, 0x1330000) == 8);
    paired_frame();
    MSM5xxxPmicSerial s;
    const uint8_t defaults[8] = {21,24,3,24,28,26,24,24};
    msm5xxx_pmic_serial_reset(&s, defaults);
    for (unsigned reg = 1; reg <= 8; reg++) assert(read_byte(&s, reg) == defaults[reg-1]);
    for (unsigned reg = 0; reg < 64; reg++) {
        command(&s, reg, false);
        unsigned value = (reg * 37 + 0x53) & 255;
        for (int n = 7; n >= 0; n--) bit(&s, (value >> n) & 1);
        assert(read_byte(&s, reg) == value);
    }
    assert(s.writes == 64 && s.reads == 72);
    /* First/last data bits and all upper control bits survive a transaction. */
    const unsigned bytes[] = {0x00, 0x80, 0xa5, 0xff};
    for (unsigned i = 0; i < sizeof(bytes) / sizeof(bytes[0]); i++) {
        command(&s, 0x3f, false);
        for (int n = 7; n >= 0; n--) bit(&s, (bytes[i] >> n) & 1);
        assert(read_byte(&s, 0x3f) == bytes[i]);
    }
    /* Deselect discards partial commands and partial writes. */
    for (unsigned count = 1; count < 15; count++) {
        msm5xxx_pmic_serial_reset(&s, defaults);
        for (unsigned n = 0; n < count; n++) bit(&s, false);
        msm5xxx_pmic_serial_step(&s, false, false, true, true, false, false);
        assert(!s.command_bits && !s.writes && s.registers[0] == 0);
        assert(read_byte(&s, 4) == 24);
    }
    /* Direction reversal aborts a partial frame; deselected clocks do nothing. */
    command(&s, 4, false);
    bit(&s, true);
    msm5xxx_pmic_serial_step(&s, false, false, true, false, false, true);
    assert(!s.command_bits && !s.writes);
    for (int n = 0; n < 20; n++)
        msm5xxx_pmic_serial_step(&s, false, true, true, true, true, false);
    assert(!s.command_bits);
    msm5xxx_pmic_serial_reset(&s, defaults);
    assert(s.registers[4] == 24 && !s.reads && !s.writes);
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(program)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-fsanitize=undefined', '-fno-sanitize-recover=undefined',
                            '-I', str(native), str(path / 'test.c'),
                            str(native / 'msm5xxx-pmic-serial.c'), '-o', str(path / 'test')], check=True)
            subprocess.run([str(path / 'test')], check=True)
