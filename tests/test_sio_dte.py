import struct
import unittest
from types import SimpleNamespace
from unittest import mock

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input import sio_dte
from msm5xxx_emulator.detection.devices.input.sio_dte import find_sio_dte_input


def fixture():
    image = bytearray(0x600)
    def h(at, *ops):
        struct.pack_into('<' + 'H' * len(ops), image, at, *ops)
    def call(at, target):
        disp = target - at - 4
        h(at, 0xf000 | ((disp >> 12) & 0x7ff), 0xf800 | ((disp >> 1) & 0x7ff))
    # Synthetic jump table, case, wrapper and ioctl caller.
    entry, table, case, read, wrapper = 0x100, 0x118, 0x280, 0x28e, 0x400
    h(entry, 0xb5f0, 0x1c16, 0x1c1f, 0x2200, 0x008d, 0x2e12,
      0x4c00, 0xd200, 0xa301, 0x5d9b, 0x005b, 0x449f)
    image[table + 10] = 0x7f
    # Table entries are halfword branches relative to the PC of ADD PC.
    jump = entry + 26 + image[table + 10] * 2
    h(jump, 0xe000 | (((case - jump - 4) // 2) & 0x7ff))
    h(case, 0x2900, 0xd004, 0x2901, 0xd000, 0x4900, 0x4800, 0xe000)
    literal = 0x2e0
    h(read, 0x4800 | ((literal - ((read + 4) & ~3)) // 4),
      0x7a00, 0x2304, 0x4018, 0x2804, 0xd103,
      0x6839, 0x2001, 0x7008, 0xe001, 0x6838, 0x7002,
      0x6839, 0x2001, 0x780a, 0x2a00, 0xd000, 0x2000, 0x7008)
    struct.pack_into('<I', image, literal, 0x03000620)
    h(wrapper, 0xb5f0, 0x1c14, 0x1c0d, 0x1c07)
    h(wrapper + 12, 0x1c2a, 0x1c23)
    call(wrapper + 16, entry)
    h(0x500, 0x210a)
    call(0x502, wrapper)
    return image


def latched_fixture(count=7, pointer=0x14):
    image = bytearray(0x600)
    def h(at, *ops):
        struct.pack_into('<' + 'H' * len(ops), image, at, *ops)
    def call(at, target):
        disp = target - at - 4
        h(at, 0xf000 | ((disp >> 12) & 0x7ff), 0xf800 | ((disp >> 1) & 0x7ff))
    entry, case, wrapper, literal = 0x100, 0x180, 0x300, 0x1e0
    h(entry, 0xb5f0, 0x1c05, 0x1c08, 0x1c1f, 0x0084, 0x2a15, 0x4900, 0x4e00,
      0xd204, 0xa303, 0x189b, 0x5a9b, 0x18db, 0x449f)
    h(entry + 0x20 + 20, (case - entry - 0x1e) // 2)
    h(case, 0x2800, 0xd003, 0x2801, 0xd0b9, 0x482b, 0xe048,
      0x4800 | (literal - ((case + 16) & ~3)) // 4, 0x6800 | pointer // 4 << 6, 0x8800, 0x0800 | count << 6,
      0xd301, 0x2001, 0xe000, 0x2000, 0x6839, 0x7008, 0x6839, 0x2001, 0x780a, 0x2a00, 0xd000, 0x2000, 0x7008)
    struct.pack_into('<I', image, literal, 0x01000000)
    h(wrapper, 0xb5f0)
    call(wrapper + 8, entry)
    h(0x400, 0x210a)
    call(0x402, wrapper)
    struct.pack_into('<I', image, 0x500 + pointer, 0x03000724)
    return image


class LatchedSioDteTest(unittest.TestCase):
    def find(self, image):
        copy = SimpleNamespace(source_address=lambda address, size: address - 0x01000000 + 0x500)
        config = SimpleNamespace(ram_base=0x01000000, ram_size=0x100000, flash_size=0x600)
        with mock.patch.object(sio_dte, 'reset_linked_copy', return_value=copy):
            return sio_dte.find_latched_sio_dte_input(bytes(image), config)

    def test_bit_and_port_follow_the_case(self):
        self.assertEqual(self.find(latched_fixture()), BoardStatusInput(0x03000724, 0x40, 0x40))
        self.assertEqual(self.find(latched_fixture(11)), BoardStatusInput(0x03000725, 4, 4))

    def test_open_paths_are_rejected(self):
        for offset in (0x10b, 0x134, 0x194, 0x1a0, 0x1a6, 0x400, 0x514):
            broken = latched_fixture()
            broken[offset] ^= 1
            self.assertIsNone(self.find(broken), hex(offset))
        for size in (0, 0x110, 0x130, 0x190, 0x401):
            self.assertIsNone(self.find(latched_fixture()[:size]))


class SioDteTest(unittest.TestCase):
    def test_complete_path_and_rejections(self):
        image = fixture()
        self.assertEqual(find_sio_dte_input(bytes(image)),
                         BoardStatusInput(0x03000628, 4, 4))
        alternate = image.copy()
        struct.pack_into('<H', alternate, 0x502, 0x5ec0)
        disp = 0x400 - 0x504 - 4
        struct.pack_into('<HH', alternate, 0x504,
                         0xf000 | ((disp >> 12) & 0x7ff),
                         0xf800 | ((disp >> 1) & 0x7ff))
        self.assertEqual(find_sio_dte_input(bytes(alternate)),
                         BoardStatusInput(0x03000628, 4, 4))
        for offset in (0x10f, 0x112, 0x122, 0x280, 0x296, 0x40c, 0x500):
            broken = image.copy()
            broken[offset] ^= 1
            self.assertIsNone(find_sio_dte_input(bytes(broken)), hex(offset))
        for size in (0, 0x118, 0x290, 0x405, 0x504):
            self.assertIsNone(find_sio_dte_input(bytes(image[:size])))


def direct_fixture(add=0x10, offset=8, shift=2):
    """ioctl whose stream-0 case reads the GPIO port address directly."""
    image = bytearray(0x800)
    def h(at, *ops):
        struct.pack_into('<' + 'H' * len(ops), image, at, *ops)
    def call(at, target):
        disp = target - at - 4
        h(at, 0xf000 | ((disp >> 12) & 0x7ff), 0xf800 | ((disp >> 1) & 0x7ff))
    entry, case, stream0, literal = 0x100, 0x200, 0x210, 0x260
    h(entry, 0xb5f0, 0x1c06, 0x1c08, 0x1c1f, 0x008c, 0x2101, 0x2a15, 0x4d00, 0xd204, 0xa303, 0x189b, 0x5a9b, 0x18db, 0x449f)
    table = ((entry + 0x16) & ~3) + 0xc
    struct.pack_into('<H', image, table + 20, (case - entry - 0x1e) // 2)
    h(case, 0x2800, 0xd000 | (stream0 - case - 6) // 2, 0x2801, 0xd0ff)
    ops = [0x4800 | (literal - ((stream0 + 4) & ~3)) // 4]
    if add:
        ops.append(0x3000 | add)
    ops += [0x7800 | offset << 6, 0x0800 | shift << 6, 0xd302, 0x6838, 0x7001, 0xe002, 0x683a, 0x2000, 0x7010,
            0x6838, 0x7802, 0x2a00, 0xd000, 0x2100, 0x7001]
    h(stream0, *ops)
    struct.pack_into('<I', image, literal, 0x03000670)
    h(0x400, 0xb5f0)
    call(0x408, entry)
    h(0x500, 0x210a)
    call(0x502, 0x400)
    return image


class DirectSioDteTest(unittest.TestCase):
    def test_port_and_bit_follow_the_case(self):
        self.assertEqual(find_sio_dte_input(bytes(direct_fixture())), BoardStatusInput(0x03000688, 2, 2))
        self.assertEqual(find_sio_dte_input(bytes(direct_fixture(0, 4, 1))), BoardStatusInput(0x03000674, 1, 1))

    def test_open_links_are_rejected(self):
        for name, offset, value in (("table too small", 0x10c, 0x2a09), ("stream 0 is not inverted", 0x22e, 0x2101),
                                    ("not ioctl 10", 0x500, 0x210b), ("no ioctl call", 0x408, 0)):
            image = direct_fixture()
            struct.pack_into('<H', image, offset, value)
            self.assertIsNone(find_sio_dte_input(bytes(image)), name)
        image = direct_fixture()
        struct.pack_into('<I', image, 0x260, 0x02000670)
        self.assertIsNone(find_sio_dte_input(bytes(image)))
        for size in (0, 0x110, 0x214, 0x404):
            self.assertIsNone(find_sio_dte_input(bytes(direct_fixture()[:size])))

if __name__ == '__main__':
    unittest.main()
