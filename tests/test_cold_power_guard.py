"""Synthetic external power-allow GPIO recognition."""
import struct
import unittest

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.registry import device_domain
find_cold_power_guard = device_domain('external_bus.cold_power_guard').find_cold_power_guard
from msm5xxx_emulator.detection.registry import device_domain
find_board_status_input = device_domain('input.rules').find_board_status_input


class ColdPowerGuardTests(unittest.TestCase):
    def test_reset_requires_high_branch_past_stop(self):
        pin = BoardStatusInput(0x03040e20, 0x20, 0x20)
        for alternate in (False, True):
            image = bytearray(0x100)
            # Reset branches to a relocated LDR/LDRH, using r3 for data and r5 for mask.
            struct.pack_into('<I', image, 0, 0xea000006)
            code = [0xe59f0058, 0xe1d030b0, 0xe3a05020, 0xe0033005, 0xe1530005,
                    0x0a000006 if alternate else 0x0a000000]
            if alternate:
                code += [0xe59f0044, 0xe1d030b0, 0xe3a05010, 0xe0033005, 0xe3530000, 0x1a000000]
            code += [0xeafffffe, 0xe12fff1e]
            struct.pack_into(f'<{len(code)}I', image, 0x20, *code)
            struct.pack_into('<II', image, 0x80, pin.address, 0x03040c3c)
            self.assertEqual(find_board_status_input(bytes(image)), pin)
            for offset in (0, 0x28, 0x30, 0x34, 0x20 + 4 * (len(code) - 2), 0x80):
                altered = image.copy()
                altered[offset] ^= 1
                self.assertIsNone(find_cold_power_guard(altered))
            self.assertIsNone(find_cold_power_guard(image[:0x83]))

    def test_reset_wake_sample_requires_the_high_return(self):
        from test_external_devices import _reset_helper, ldr_literal, put16, put32

        for bank in (0x03000660, 0x03000720):
            image = bytearray(0x300)
            put32(image, 0, 0xea000006)
            _reset_helper(image, 0x20, 0x101, 0x80)
            put32(image, 0x200, bank)
            if bank == 0x03000660:
                # High returns before the resample and service loop.
                put16(image, 0x100, ldr_literal(1, 0x100, 0x200), 0x8988, 0x0940, 0xd20a,
                      0x8988, 0x8908, 0x2000, 0x8208,
                      0x2301, ldr_literal(2, 0x112, 0x204), 0x461b, 0x7013,
                      0x2300, 0x7013, 0xe7f8, 0x4770)
                put32(image, 0x204, 0x03000600)
                change = 0x106
            else:
                # A saved high bit changes the return value from one to zero.
                put16(image, 0x100, 0xb490, 0x2004, ldr_literal(1, 0x104, 0x200),
                      0x8188, 0x8008, 0x8988, 0x2410, 0x4004, 0x8808, 0x2c00,
                      0xd102, 0x2001, 0xbc90, 0x4770, 0x2000, 0xe7fb)
                change = 0x10c
            self.assertEqual(find_cold_power_guard(bytes(image)),
                             BoardStatusInput(bank + 12, 0x10, 0x10))
            for offset in (0, change, 0x200):
                altered = image.copy()
                altered[offset] ^= 1
                self.assertIsNone(find_cold_power_guard(bytes(altered)))
            self.assertIsNone(find_cold_power_guard(bytes(image[:0x202])))

    def test_guard_requires_instructions_and_literals(self):
        image = bytearray(0x800)
        guard = bytes.fromhex(
            'b0b40020134901220a7000220a70114fbc89102323402024002b08d1'
            '3888c00814d2bc813a80012008700a70fce73d88eb080bd2094b1b88'
            '5b0807d2bc813a8001230b700a700130ff28fad3b0bc7047')
        def place(at):
            image[at:at + len(guard)] = guard
            for offset, value in ((0x52, 0x03001080), (0x56, 0x03000720),
                                  (0x5a, 0x04800020)):
                struct.pack_into('<I', image, at + offset, value)
        place(0x102)
        place(0x302)
        self.assertEqual(find_cold_power_guard(image), BoardStatusInput(0x03000720, 4, 4))
        self.assertEqual(find_board_status_input(bytes(image)), BoardStatusInput(0x03000720, 4, 4))
        for offset in (0x102, 0x154, 0x158, 0x15c):
            altered = bytearray(image)
            altered[offset] ^= 1
            self.assertIsNone(find_cold_power_guard(altered))
        place(0x502)
        self.assertIsNone(find_cold_power_guard(image))
