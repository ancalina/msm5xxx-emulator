"""Sparse NOR layouts with intact reset code and a displaced second region."""
import unittest

from msm5xxx_emulator.detection.layout_queries.tables import (
    _BOOT_REGISTER_TABLE_LOOP, restore_sparse_nor_gap,
)
from test_external_devices import _arm_ldr_literal, _thumb_bl, ldr_literal, put16, put32


def branch(at, dest):
    return 0xEA000000 | ((dest - at - 8) // 4 & 0xFFFFFF)


def loader():
    image = bytearray(b'\xff' * 0x9000)
    put32(image, 0, branch(0, 0x200), *(branch(at, 0x5000 + at) for at in range(4, 32, 4)))
    image[0x300:0x300 + len(_BOOT_REGISTER_TABLE_LOOP)] = _BOOT_REGISTER_TABLE_LOOP
    for pc, reg in ((0x302, 2), (0x312, 3)):
        put16(image, pc, ldr_literal(reg, pc, 0x380))
    put32(image, 0x380, 0x1000)
    put32(image, 0x1000, 0x048000A0, 2, 0x03000738, 3, 0x0300073C, 4, 0, 0)
    return image


def dispatch(image, pc, entry):
    put32(image, pc, _arm_ldr_literal(4, pc, pc + 24), 0xE3140001,
          0x159FE00C, 0x059FE00C, 0xE12FFF14)
    put32(image, pc + 24, entry, pc + 25, pc + 28)


class SparseStartupTests(unittest.TestCase):
    def check_gap(self, image, offset, length, mutations):
        sparse = bytes(image[:offset] + image[offset + length:])
        self.assertEqual(restore_sparse_nor_gap(sparse), (bytes(image), (offset, length)))
        self.assertIsNone(restore_sparse_nor_gap(bytes(image))[1])
        for at in mutations:
            broken = bytearray(sparse)
            broken[at if at < offset else at - length] ^= 1
            self.assertIsNone(restore_sparse_nor_gap(bytes(broken))[1], hex(at))
        self.assertIsNone(restore_sparse_nor_gap(sparse[:0x4200])[1])

    def test_forwarded_vectors_need_a_second_stack_and_thumb_entry(self):
        image = loader()
        put32(image, 0x200, branch(0x200, 0x5000))
        put32(image, 0x5000, branch(0x5000, 0x5400),
              *(branch(at, 0x5800) for at in range(0x5004, 0x5020, 4)))
        for index, mode in enumerate((0xD7, 0xDB, 0xD3)):
            pc = 0x5400 + index * 8
            put32(image, pc, 0xE321F000 | mode, _arm_ldr_literal(13, pc + 4, 0x5500))
        put32(image, 0x5500, 0x01200000)
        dispatch(image, 0x5418, 0x5801)
        put16(image, 0x5800, 0xB510, 0xBD10)
        self.check_gap(image, 0x4FE8, 24, (8, 0x200, 0x5400, 0x5801))

    def test_scatter_gap_needs_the_copied_interworking_target(self):
        image = loader()
        dispatch(image, 0x200, 0x401)
        row, source, ram = 0x3800, 0x6000, 0x03804000
        put16(image, 0x400, ldr_literal(0, 0x400, 0x480), ldr_literal(7, 0x402, 0x484),
              0x6803, 0x683F, 0x19DE, ldr_literal(3, 0x40A, 0x488), 0x681D, 0x6804,
              0xE001, 0xCD01, 0xC401, 0x42B4, 0xD3FB, 0x4770)
        put32(image, 0x480, row + 4, row + 8, row)
        put32(image, row, source, ram, 0x400)
        put16(image, 0x600, 0xB084, 0x2210, 0x4668, ldr_literal(1, 0x606, 0x680),
              *_thumb_bl(0x608, 0x700))
        put32(image, 0x680, 0x1800)
        put32(image, 0x700, 0x46C04778, 0xE59FC000, 0xE12FFF1C, ram + 0x101)
        put32(image, 0x1800, 1, 2, 3, 4)
        put16(image, source + 0x100, 0x4778, 0)
        self.check_gap(image, 0x17E0, 32, (0x218, 0x480, 0x602, 0x70C, row, source + 0x100))
