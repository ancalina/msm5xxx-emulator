"""Boot-table loader evidence for a C54x host port, and the actual native port model."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from msm5xxx_emulator.detection.devices.external_bus.c54x_hpi import c54x_hpi_base

NATIVE = Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc-hpi.c'


def strb(source, offset, base=5):
    return 0x7000 | offset << 6 | base << 3 | source


def loader(base_high=0xA1, shift=18, key=0x10AA, order=None):
    """r5 = port, r6 = XHPIA; the stores open one section and write a word."""
    stores = order or [(1, 0), (1, 2), (1, 8), (1, 10), (6, 0), (6, 2), (0, 8), (0, 10),
                       (1, 0), (1, 2), (0, 8), (0, 10), (2, 4), (0, 6)]
    words = [0x4B00, 0x4298, 0xD000, 0x2610, 0x2000 | 5 << 8 | base_high, shift << 6 | 5 * 9, 0x2100]
    for register, offset in stores:
        if register == 0:
            words.append(0x8800 | 3 << 3)  # ldrh r0,[r3]
        words.append(strb(register, offset))
    words += [0x4770] * (2 - len(words) % 2)
    code = bytearray(struct.pack(f'<{len(words)}H', *words))
    code[0] = (len(code) - 4) // 4
    return b'\xc0\x46' * 0x80 + bytes(code) + struct.pack('<I', key) + bytes(64)


class C54xHostPortTests(unittest.TestCase):
    def test_finds_the_port_of_a_boot_table_loader(self):
        self.assertEqual(c54x_hpi_base(loader()), 0x02840000)
        self.assertEqual(c54x_hpi_base(loader(0xA8)), 0x02A00000)

    def test_rejects_other_code(self):
        swapped = [(1, 0), (1, 2), (1, 8), (1, 10), (6, 0), (6, 2), (0, 10), (0, 8),
                   (1, 0), (1, 2), (0, 8), (0, 10), (2, 4), (0, 6)]
        image = loader()
        for data in (loader(key=0x10AB), loader(order=swapped), loader(0x10, 18), image[:0x120], b'', None,
                     loader() + loader(0xA8)):
            self.assertIsNone(c54x_hpi_base(data))

    def test_native_port(self):
        source = NATIVE.read_text()
        start, end = source.index('#define HPI_WINDOW'), source.index('static const MemoryRegionOps')
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
typedef uint64_t hwaddr;
typedef struct { int unused; } MemoryRegion;
''' + source[start:end] + r'''
static MSM5xxxPOCHpi *const h = &msm5xxx_poc_hpi;
static void put(unsigned reg, uint16_t value) {
    msm5xxx_poc_hpi_write(h, reg * 4, value >> 8, 1);
    msm5xxx_poc_hpi_write(h, reg * 4 + 2, value & 0xff, 1);
}
static uint16_t get(unsigned reg) {
    uint16_t high = msm5xxx_poc_hpi_read(h, reg * 4, 1);
    return high << 8 | msm5xxx_poc_hpi_read(h, reg * 4 + 2, 1);
}
static void control(uint8_t value) {
    msm5xxx_poc_hpi_write(h, 0, value, 1);
    msm5xxx_poc_hpi_write(h, 2, value, 1);
}
int main(void) {
    h->memory = calloc(HPI_WORDS, 2);
    /* Extension first, then the address before the first word. */
    control(HPI_HPIC_XHPIA); put(HPI_HPIA, 3); assert(get(HPI_HPIA) == 3);
    control(0); put(HPI_HPIA, 0x3fff);
    put(HPI_HPID_INCREMENT, 0x1234); put(HPI_HPID_INCREMENT, 0xabcd);
    assert(h->memory[0x34000] == 0x1234 && h->memory[0x34001] == 0xabcd);
    /* Reads increment afterwards, so they start at the programmed address. */
    put(HPI_HPIA, 0x4000);
    assert(get(HPI_HPID_INCREMENT) == 0x1234 && get(HPI_HPID_INCREMENT) == 0xabcd && h->address == 0x34002);
    /* Without increment the address stays. */
    put(HPI_HPIA, 0x4001); assert(get(HPI_HPID) == 0xabcd && get(HPI_HPID) == 0xabcd);
    put(HPI_HPID, 0x55aa); assert(h->memory[0x34001] == 0x55aa && h->address == 0x34001);
    /* BOB swaps the byte order; the last word wraps to the first. */
    control(HPI_HPIC_BOB);
    assert(msm5xxx_poc_hpi_read(h, 12, 1) == 0xaa && msm5xxx_poc_hpi_read(h, 14, 1) == 0x55);
    control(0); h->address = HPI_WORDS - 1; put(HPI_HPID_INCREMENT, 7); assert(h->memory[0] == 7);
    puts("PASS");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / 'check.c').write_text(harness)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-fsanitize=undefined', '-fno-sanitize-recover=undefined',
                            str(path / 'check.c'), '-o', str(path / 'check')], check=True, timeout=30)
            result = subprocess.run([str(path / 'check')], capture_output=True, text=True, timeout=10)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, 'PASS'), result.stderr)


if __name__ == '__main__':
    unittest.main()
