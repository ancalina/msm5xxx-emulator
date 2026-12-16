"""Instruction-built lid callback/initializer linkage, independent of placement."""
import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.registry import device_domain

seven = device_domain('input.seven_row')


class SevenRowStatusSearchTests(unittest.TestCase):
    def fixture(self, reader=0x400, init=0x800):
        image = bytearray(0x1800)
        descriptor, state, sink, notify = 0x01002000, 0x01003000, 0x100, 0x1400

        def half(at, word):
            struct.pack_into('<H', image, at, word)

        def literal(at, register, pool, value):
            half(at, 0x4800 | register << 8 | ((pool - ((at + 4) & ~3)) // 4))
            struct.pack_into('<I', image, pool, value)

        def call(at):
            delta = notify - at - 4
            struct.pack_into('<2H', image, at, 0xf000 | ((delta >> 12) & 0x7ff),
                             0xf800 | ((delta >> 1) & 0x7ff))

        half(sink + 4, 0x28ff)  # CMP r0,#255
        half(sink + 8, 0x2f60)  # CMP r7,#96
        literal(sink + 0x10, 0, sink + 0x40, state)
        literal(reader, 0, reader + 0x40, descriptor)
        literal(reader + 0xc, 2, reader + 0x44, reader | 1)
        for offset, word in ((2, 0xb500), (4, 0x6840), (6, 0x8800), (8, 0x2304),
                             (0xa, 0x4018), (0xe, 0xd001), (0x10, 0x2100),
                             (0x12, 0xe000), (0x14, 0x2101), (0x16, 0x2002),
                             (0x1c, 0xbc08), (0x1e, 0x4718)):
            half(reader + offset, word)
        call(reader + 0x18)
        for offset, word in ((0, 0xb5f0), (6, 0x2201), (0x106, 0x6878),
                             (0x108, 0x8800), (0x10a, 0x2304), (0x10c, 0x4018),
                             (0x112, 0x75ac), (0x114, 0x2100), (0x118, 0x2001),
                             (0x11a, 0x75a8), (0x11c, 0x2101), (0x11e, 0x2002)):
            half(init + offset, word)
        literal(init + 0x66, 7, init + 0x140, descriptor)
        literal(init + 0xd2, 5, init + 0x144, state)
        literal(init + 0x10e, 2, init + 0x148, reader | 1)
        call(init + 0x120)
        profile = {'descriptor': descriptor, 'queue_sink': hex(sink)}
        return image, profile

    def detect(self, image, profile):
        with patch.object(seven, 'find_seven_row_scanners', return_value=[profile]):
            return seven.find_seven_row_board_status(bytes(image))

    def test_relocation_and_both_sources_must_agree(self):
        for reader, init in ((0x400, 0x800), (0x600, 0xa00)):
            image, profile = self.fixture(reader, init)
            status = self.detect(image, profile)
            self.assertEqual((status.address, status.mask, status.default), (0x03000720, 4, 4))
            for at in (reader + 8, reader + 0x44, reader + 0x18,
                       init + 6, init + 0x144, init + 0x148, init + 0x120):
                changed = bytearray(image)
                changed[at] ^= 1
                self.assertIsNone(self.detect(changed, profile), hex(at))
            self.assertIsNone(self.detect(image[:init + 0x120], profile))
            self.assertIsNone(self.detect(bytes(len(image)), profile))
