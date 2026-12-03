"""Reset copy closure through a conditional interworking call veneer."""
import unittest

from msm5xxx_emulator.detection.arm import arm_b_target
from msm5xxx_emulator.detection.startup_reset_copy import reset_linked_copy
from test_sparse_rows import _linked_copy_reset_fixture, _put16, _put32


def fixture(*, bad_return=False, orphan=False, bypass=False, mmio_target=False):
    image = _linked_copy_reset_fixture()
    original = arm_b_target(bytes(image), 0)
    _put32(image, 0, 0xea000000 | ((0x2000 - 8) // 4))
    for address, word in (
        (0x2000, 0xe59f4038),  # R4 starts at one valid Thumb callee.
        (0x2004, 0xe3500000),  # Unknown entry R0 selects the other callee.
        (0x2008, 0x159f4034),
        (0x200c, 0xe3140001),
        (0x2010, 0x159fe030),
        (0x2014, 0x059fe030),
        (0x2018, 0xe12fff14),
        (0x201c, 0x00004778),  # Thumb BX PC joins the ARM return.
        (0x2020, 0xea000000 | (((original - 0x2028) // 4) & 0xffffff)),
        (0x2040, 0x2081), (0x2044, 0x03000660 if mmio_target else 0x2091),
        (0x2048, 0x201f if bad_return else 0x201d), (0x204c, 0x2020),
    ):
        _put32(image, address, word)
    _put16(image, 0x2080, 0x4770)
    _put16(image, 0x2090, 0x4770)
    if orphan:
        _put32(image, 0, 0xeafffffe)
    if bypass:
        _put32(image, 0x2000, 0xea000004)  # Jump to BX without defining LR.
    return bytes(image)


class ConditionalInterworkTests(unittest.TestCase):
    def test_reset_continuation_closes_copy_without_guessing_the_callee(self):
        for options in ({}, {'bad_return': True}, {'orphan': True}, {'bypass': True}, {'mmio_target': True}):
            with self.subTest(options=options):
                result = reset_linked_copy(fixture(**options), ((0x01000100, 0x38),),
                    ram_base=0x01000000, ram_size=0x800000, flash_size=0x5000)
                if options:
                    self.assertIsNone(result)
                else:
                    self.assertIsNotNone(result)
                    self.assertEqual(result.source_address(0x01000100, 0x38), 0x1100)
