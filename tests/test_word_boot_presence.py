from __future__ import annotations

import struct
import unittest

from msm5xxx_emulator.detection.devices.external_bus.boot_presence import (
    find_word_boot_presence,
)
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def _sample(*, linked=True, setup=True, compare=31, shift_register=2,
            absent_value=0, unresolved_handoff=False, pull=3,
            board_setup=True):
    image = bytearray(0x600)
    if linked:
        # ARM BLX-immediate to the Thumb reset helper at 0x20, then return.
        struct.pack_into('<2I', image, 0, 0xFA000006,
                         0xE12FFF14 if unresolved_handoff else 0xE12FFF1E)
        helper = 0x20
    else:
        # Direct Thumb reset at 0x20 is deliberately unreachable from address 0.
        helper = 0x20
    words = [
        0xB500,                    # PUSH {lr}
        0x4C0A,                    # Selected board GPIO register descriptor.
        0x4B07,                    # LDR r3, [pc, #0x1c] -> 0x48000000
        0x2200,                    # MOVS r2, #0
        0x601A if setup else 0x46C0,  # STR r2, [r3] / NOP
        0x4B07,                    # LDR r3, [pc, #0x1c] -> 0x48000050
        0x681A,                    # LDR r2, [r3]
        (shift_register << 3) | (shift_register << 0) | (27 << 6),
        0x0800 | (27 << 6) | (2 << 3) | 2,  # LSRS r2, r2, #27
        0x2A00 | compare,          # CMP r2, #31
        0xD002,                    # BEQ 0x3a
        0x2001,                    # MOVS r0, #1
        0xBD00,                    # POP {pc}
        0x46C0,                    # NOP
        0x2000 | absent_value,    # Absent-interface return value
        0xBD00,                    # POP {pc}
    ]
    struct.pack_into(f'<{len(words)}H', image, helper, *words)
    struct.pack_into('<2I', image, 0x44, 0x48000000, 0x48000050)
    struct.pack_into('<I', image, 0x4c, 0x300)
    # Board initializer: index packed pin records, program mux/pull, and
    # accumulate output-enable bits in the five GPIO banks.
    if board_setup:
        code = bytes.fromhex(
            '4f4e810071580e04360eff2e3ed0ce03f70f0e072ed1012f2cd1202805d201268640'
            '67463743bc4624e0272807d2061ce03637063f0e0126be4032431ae0372807d2061c'
            '273e37043f0c0126be40334310e0432807d2061c373e37043f0c0126be40344306e0'
            '061c433e37043f0c0126be403543272801d3432808d3314f38620e07b60e4903890f'
            '3143796208e00927ff0638630e07b60e4903890f3143796301306328acd327486746'
            'c76002610921c9060b604c604561f0bd')
        image[0x100:0x100 + len(code)] = code
        struct.pack_into('<2I', image, 0x240, 0x354, 0x80002200)
    struct.pack_into('<I', image, 0x31c, 0x48000040)
    struct.pack_into('<I', image, 0x340, 0x48000050)
    image[0x3d4:0x3d8] = bytes((0x10, 32, pull << 1, 0))
    for pin, bank in ((62, 3), (63, 3), (46, 2), (47, 2), (48, 2)):
        image[0x354 + pin * 4:0x354 + (pin + 1) * 4] = bytes((bank << 4, pin, 6, 0))
    return bytes(image)


class WordBootPresenceTests(unittest.TestCase):
    def _query(self, image, *, root=0, isa='arm', source=0x4000):
        facts = facts_for(image)
        reset = facts.function(CodeAddress(root, isa), budget=128)
        return find_word_boot_presence(facts, reset, source)

    def test_reset_linked_inactive_interface_is_proven(self):
        found = self._query(_sample())
        self.assertIsNotNone(found)
        self.assertEqual(found['value'], 31)
        self.assertEqual(found['read_mask'], 31)
        self.assertEqual(found['address'], 0x48000050)
        self.assertTrue(any(span[0] >= 0x4000 for span in found['extra_spans']))

    def test_linked_helper_survives_unresolved_later_handoff(self):
        image = _sample(unresolved_handoff=True)
        facts = facts_for(image)
        reset = facts.function(CodeAddress(0, 'arm'), budget=128)
        self.assertFalse(reset.complete)
        self.assertIsNotNone(find_word_boot_presence(facts, reset, 0x4000))

    def test_direct_reset_helper_remains_supported(self):
        image = bytearray(_sample(linked=False))
        struct.pack_into('<2H', image, 0, 0xE7FE, 0x46C0)
        found = self._query(bytes(image), root=0x20, isa='thumb')
        self.assertIsNotNone(found)

    def test_unlinked_helper_does_not_prove_reset_presence(self):
        image = bytearray(_sample())
        struct.pack_into('<I', image, 0, 0xE1A00000)  # ARM NOP, no helper call.
        self.assertIsNone(self._query(bytes(image)))

    def test_wrong_compare_register_and_absent_return_are_rejected(self):
        cases = (
            _sample(compare=30),
            _sample(shift_register=1),
            _sample(absent_value=1),
        )
        for image in cases:
            with self.subTest(image=image[0x32:0x34]):
                self.assertIsNone(self._query(image))

    def test_gpio_setup_before_presence_read_is_required(self):
        self.assertIsNone(self._query(_sample(setup=False)))

    def test_linked_absence_test_needs_qualified_board_and_key_pullups(self):
        self.assertIsNotNone(self._query(_sample(pull=3)))
        self.assertIsNone(self._query(_sample(pull=2)))  # Unqualified board reset setup.
        self.assertIsNone(self._query(_sample(board_setup=False)))
        image = bytearray(_sample())
        image[0x354 + 62 * 4 + 2] = 4  # Key sense pull-up is not established.
        self.assertIsNone(self._query(bytes(image)))
        image = bytearray(_sample())
        struct.pack_into('<I', image, 0x240, 0x358)  # Unrelated pin table.
        self.assertIsNone(self._query(bytes(image)))


if __name__ == '__main__':
    unittest.main()
