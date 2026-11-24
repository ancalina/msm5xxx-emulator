from __future__ import annotations

import struct
import unittest

from msm5xxx_emulator.detection.devices.external_bus.boot_presence import (
    find_word_boot_presence,
)
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def _sample(*, linked=True, setup=True, compare=31, shift_register=2,
            absent_value=0, unresolved_handoff=False):
    image = bytearray(0x60)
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
        0x4B08,                    # LDR r3, [pc, #0x20] -> 0x48000000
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


if __name__ == '__main__':
    unittest.main()
