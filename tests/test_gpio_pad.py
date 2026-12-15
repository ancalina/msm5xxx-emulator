import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.input.block import machine_properties


def synthetic_reader(no_key=31, base=0x03000660):
    # Independent Thumb program: write row/direction, test an input, return zero.
    width = 5
    shift = 32 - width
    words = [
        0x4a07,                        # ldr r2, literal
        0x2300,                        # movs r3, 0
        0x8000 | (4 << 6) | (2 << 3) | 3,
        0x2300 | ((1 << width) - 1),
        0x8000 | (10 << 6) | (2 << 3) | 3,
        0x8800 | (6 << 6) | (2 << 3) | 1,
        (shift << 6) | (1 << 3) | 1,
        0x0800 | (shift << 6) | (1 << 3) | 1,
        0x2900 | no_key,
        0xd003,                        # beq done
        0x2903,                        # cmp r1, 3
        0xd0f8,                        # beq loop
        0x2909,                        # cmp r1, 9
        0xd1f6,                        # bne loop
        0x2000,                        # movs r0, 0
        0x4770,                        # bx lr
    ]
    return struct.pack('<16HI', *words, base)


class GPIOPadTest(unittest.TestCase):
    def test_pad_latch_direction_and_inputs(self):
        source = (Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc-gpio-pad.c').read_text()
        logic = source[source.index('typedef struct {'):source.index('static const MemoryRegionOps')]
        program = r'''
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t hwaddr;
typedef int Object;
typedef int MemoryRegion;
''' + logic + r'''
int main(void) {
    PadGPIO s = {0};
    s.input_mask = 0x1f;
    s.input_level = 0x1f;
    assert(pad_gpio_read(&s, 0, 2) == 0x1f);
    pad_gpio_write(&s, 0, 1, 2);
    assert(pad_gpio_read(&s, 0, 2) == 0x1f);
    pad_gpio_direction_write(&s, 0, 3, 2);
    assert(pad_gpio_read(&s, 0, 2) == 0x1d);
    pad_gpio_write(&s, 0, 0, 2);
    assert(pad_gpio_read(&s, 0, 2) == 0x1c);
    pad_gpio_write(&s, 1, 0x80, 1);
    pad_gpio_direction_write(&s, 1, 0x80, 1);
    assert(pad_gpio_read(&s, 1, 1) == 0x80);
    assert(pad_gpio_direction_read(&s, 0, 2) == 0x8003);
    pad_gpio_write(&s, 0, 0xabcd1234, 4);
    assert(s.output == 0x1234);
    assert(pad_gpio_read(&s, 0, 1) == 0x1c);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'test.c').write_text(program)
            subprocess.run(['cc', '-std=c11', str(root / 'test.c'), '-o', str(root / 'test')], check=True)
            subprocess.run([str(root / 'test')], check=True)

    def test_source_wiring_and_negative_cases(self):
        config = SimpleNamespace()
        self.assertEqual(machine_properties(synthetic_reader(), config),
                         ['gpio-pad-input=300066c:1f:1f'])
        altered_return = bytearray(synthetic_reader())
        struct.pack_into('<H', altered_return, 28, 0x2001)
        unrelated_value = bytearray(synthetic_reader())
        struct.pack_into('<H', unrelated_value, 12, (27 << 6) | 1)
        for image in (synthetic_reader(no_key=30), synthetic_reader(base=0x03000664),
                      bytes(altered_return), bytes(unrelated_value),
                      synthetic_reader()[:14], b''):
            with self.subTest(length=len(image)):
                self.assertEqual(machine_properties(image, config), [])
