"""Only source-proved table copies may initialize a scanner's local lookups."""
import struct
import unittest
from test_sparse_rows import _bl, _put16, _put32
from msm5xxx_emulator.detection.devices.input.stack_lookup import stack_lookup_tables


def fixture():
    image = bytearray(0x500)
    for pc, word in ((0x100, 0xb510), (0x102, 0xb08e),
                     (0x104, 0x491e), (0x106, 0x2218), (0x108, 0xa808),
                     (0x10e, 0x4668), (0x110, 0x2220), (0x112, 0x491c),
                     (0x118, 0x46c0), (0x11a, 0xb00e), (0x11c, 0xbd10)):
        _put16(image, pc, word)
    _bl(image, 0x10a, 0x200); _bl(image, 0x114, 0x200)
    _put32(image, 0x180, 0x301); _put32(image, 0x184, 0x330)
    struct.pack_into('<7H', image, 0x200, 0x780b, 0x7003, 0x3001,
                     0x3101, 0x3a01, 0xd1f9, 0x46f7)
    return image


class StackLookupTests(unittest.TestCase):
    def test_leaf_copy_closes_bytes_bounds_and_nonoverlapping_frame(self):
        image = fixture()
        proof = stack_lookup_tables(image, 0x100, 0x118)
        self.assertIsNotNone(proof)
        self.assertEqual(proof[0], ((32, 0x301, 24), (0, 0x330, 32)))
        self.assertIn((0x301, 24), proof[1])
        for site, word in ((0x108, 0xa801),  # overlapping local tables
                           (0x108, 0xa80d),  # table extends into saved registers
                           (0x202, 0x8003),  # copy widens an opaque byte
                           (0x104, 0x4621)):  # source depends on caller R4
            bad = bytearray(image)
            _put16(bad, site, word)
            self.assertIsNone(stack_lookup_tables(bad, 0x100, 0x118))
