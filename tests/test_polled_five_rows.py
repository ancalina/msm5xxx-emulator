"""Synthetic polled five-by-five scanner with its end key on the drive port."""
import re
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.input.event_projection import _evidenced_matrix_position
from msm5xxx_emulator.detection.devices.input.status_port_rows import status_port_row_property
from native_source import read_native_source
from test_matrix_gpio_native import _function

NAMED = {0: 0x5b, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0x0c, 6: 0x0b, 8: 0x88, 9: 0x55, 10: 0x87, 24: 0x57}
KEYS = bytes((*NAMED.values(), *b'0123456789*#', 0xc0, 0xc1, 0xc2))
COLUMNS = (3, 0, 4, 1, 2)
PROPERTY = ('matrix-gpio-five-senses=3000694:3000660:1f,board-status-input=3000660:20:20,'
            'board-status-input-peer=3000664:20:20')


def image(keys=KEYS, columns=COLUMNS, drive=0x03000660, sense=0x03000660, port=0x03000660, end=0x6f):
    data = bytearray(0x800)

    def place(at, code, *literals):
        data[at:at + len(bytes.fromhex(code))] = bytes.fromhex(code)
        for index, (offset, register, value) in enumerate(literals):
            pool = at + 0x100 + index * 4
            struct.pack_into('<H', data, at + offset, 0x4800 | register << 8 | (pool - (at + offset + 4 & ~3)) // 4)
            struct.pack_into('<I', data, pool, value)

    place(0x1e0, f'2078261c800901d2{end:02x}27')
    place(0x200, '2978 4909 4901 0122 a240 1206 120e d243 3240 1143 2970 2978 0000 1170 0028 01d1 00000000 0000 3030 0079 0049 c006 c97d c00e'
          '0029 01d1 1821 0843 1f28 00d0 0000 085c 8300 1818 1939 4018 075d 0000 0134 2406 240e 052c',
          (0x18, 2, drive), (0x24, 0, sense), (0x3e, 1, 0x619))
    place(0x400, '0000 0120 0979 8909 00d2 0020' + '00' * 14 + 'c875' + '00' * 26 + '8420', (0, 1, port))
    data[0x600:0x619] = keys
    for column, pattern in zip(columns, (30, 29, 27, 23, 15)):
        data[0x619 + pattern] = column
    return bytes(data)


class PolledFiveRowTests(unittest.TestCase):
    def test_wiring_and_key_mapping(self):
        value, profile = status_port_row_property(image())
        self.assertEqual(value, PROPERTY)
        owner = SimpleNamespace(matrix_input_profile=profile)
        for bit, event in {**NAMED, 21: 0x30, 11: 0x31, 20: 0x2a}.items():
            # The handset reads table[column value * 5 + drive line].
            cell = KEYS.index(event)
            self.assertEqual(_evidenced_matrix_position(owner, bit, None),
                             (event, cell % 5, COLUMNS.index(cell // 5)))

    def test_function_keys_need_the_whole_set(self):
        value, profile = status_port_row_property(image(keys=KEYS[:9] + b'\xc3' + KEYS[10:]))
        self.assertEqual(value, PROPERTY)
        self.assertEqual(profile['handset_key_events'], {})

    def test_other_wiring_is_rejected(self):
        for changes in ({'drive': 0x03000664}, {'sense': 0x03000664}, {'port': 0x03000664}, {'end': 0x6e},
                        {'columns': (0, 1, 2, 3, 3)}):
            with self.subTest(changes):
                self.assertEqual(status_port_row_property(image(**changes)), (None, None))
        self.assertEqual(status_port_row_property(image() + image()), (None, None))
        self.assertEqual(status_port_row_property(image()[:0x260]), (None, None))

    def test_native_matrix_shares_its_drive_port_with_a_contact(self):
        source = read_native_source(Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc.c')
        functions = '\n'.join(_function(source, 'msm5xxx_poc_' + name) for name in (
            'set_matrix_gpio_five_senses', 'matrix_gpio_conflict'))
        fields = sorted({name for name in re.findall(r's->(\w+)', functions)} -
                        {'msm', 'matrix_input_gpio_port', 'matrix_input_gpio_mask',
                         'matrix_input_wire_port', 'matrix_input_wire_mask'})
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define MSM5XXX_POC_MSM_BASE 0x03000000
#define MSM5XXX_POC_MSM_SIZE 0x1000
#define MSM5XXX_POC_EEPROM_GPIO_SIZE 0x20
typedef struct {
    struct { const char *name; } msm;
    uint32_t matrix_input_gpio_port[3], matrix_input_wire_port[3];
    uint32_t matrix_input_gpio_mask[3], matrix_input_wire_mask[3];
    uint32_t ''' + ', '.join(fields) + r''';
} MSM5xxxPOCMachineState;
typedef MSM5xxxPOCMachineState Object;
typedef int Error;
#define MSM5XXX_POC_MACHINE(value) (value)
#define ctpop32(value) __builtin_popcount(value)
#define error_setg(err, ...) (**(err) = 1)
''' + functions + r'''
int main(void)
{
    const char *bad[] = {"", "3000694:3000660", "3000694:3000660:0", "3000694:3000660:100",
        "3000660:3000660:1f", "3000694:3001000:1f", "2000694:3000660:1f", "3000694:3000660:1f:0",
        "3000694:3000660:3f", "3000694:3000660:1f:3000664", "3000694:3000660:1f:3000664:0",
        "3000694:3000660:1f:3000664:100", "3000694:3000660:1f:3000660:20", "3000694:3000660:1f:3000694:8",
        "3000694:3000660:1f:2000664:8", "3000694:3000660:1f:3000664:8:0"};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        MSM5xxxPOCMachineState s = {0};
        Error error = 0, *errp = &error;
        s.board_status_input_enabled = 1;
        s.board_status_input_address = 0x03000660;
        s.board_status_input_mask = 0x20;
        msm5xxx_poc_set_matrix_gpio_five_senses(&s, bad[i], &errp);
        assert(error && !s.matrix_input_enabled);
    }
    MSM5xxxPOCMachineState s = {0};
    Error error = 0, *errp = &error;
    s.board_status_input_enabled = 1;
    s.board_status_input_address = 0x03000660;
    s.board_status_input_mask = 0x20;
    msm5xxx_poc_set_matrix_gpio_five_senses(&s, "3000694:3000660:1f", &errp);
    assert(!error && s.matrix_input_enabled && s.matrix_input_rows == 5 && s.matrix_input_no_key == 0x1f);
    for (unsigned column = 0; column < 5; column++) {
        assert(s.matrix_input_sense_bitmap & 1U << (31 ^ 1U << column));
    }
    assert(!msm5xxx_poc_matrix_gpio_conflict(&s));
    s.board_status_input_mask = 0x10;
    assert(msm5xxx_poc_matrix_gpio_conflict(&s));
    MSM5xxxPOCMachineState two = {0};
    msm5xxx_poc_set_matrix_gpio_five_senses(&two, "3000694:3000660:1f:3000664:8", &errp);
    assert(!error && two.matrix_input_rows == 6 && two.matrix_input_wire_port[1] == 0x03000664 &&
           two.matrix_input_wire_mask[1] == 8);
    two.board_status_input_enabled = 1;
    two.board_status_input_address = 0x03000664;
    two.board_status_input_mask = 0x80;
    assert(!msm5xxx_poc_matrix_gpio_conflict(&two));
    two.board_status_input_mask = 8;
    assert(msm5xxx_poc_matrix_gpio_conflict(&two));
    s.board_status_input_address = 0x03000694;
    s.board_status_input_mask = 0x20;
    assert(msm5xxx_poc_matrix_gpio_conflict(&s));
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'matrix.c'
            path.write_text(harness)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Werror', str(path), '-o', str(path.with_suffix(''))], check=True)
            subprocess.run([str(path.with_suffix(''))], check=True)


if __name__ == '__main__':
    unittest.main()
