"""Synthetic start-up code that reports the fold level of the display task."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input.descriptor import DESCRIPTOR_MMIO_ROLES
from msm5xxx_emulator.detection.devices.input import flip_contacts
from msm5xxx_emulator.qemu.transport import TransportInput
from test_external_devices import _thumb_bl, put16, put32

DESCRIPTOR, CODE = 0x100, 0x200


def fixture(shift=0, *, events=(0x600,) * 4, roles=True, shift_bit=0x07C0, copies=1):
    image = bytearray(0x1000)
    for offset, value in DESCRIPTOR_MMIO_ROLES.items():
        put32(image, DESCRIPTOR + offset, value if roles else 0)
    put32(image, DESCRIPTOR + 4, 0x03000720)
    for copy in range(copies):
        at = CODE + shift + copy * 0x100
        image[at:at + len(flip_contacts._DISPLAY_INIT)] = flip_contacts._DISPLAY_INIT
        put16(image, at + 6, shift_bit)
        for offset, target in zip((0x1C, 0x22, 0x32, 0x38, 0x42), (*events, 0x700)):
            put16(image, at + offset, *_thumb_bl(at + offset, target))
        for offset, value in ((0, DESCRIPTOR), (0x0C, 0x01A61D6C), (0x14, 0x901)):
            pool = at + 0x60 + offset
            image[at + offset] = (pool - (at + offset + 4 & ~3)) // 4
            put32(image, pool & ~3, value)
    return bytes(image)


class DisplayFoldTests(unittest.TestCase):
    def test_level_is_open_by_default(self):
        for shift in (0, 0x40):
            self.assertEqual(flip_contacts.find_descriptor_flip(fixture(shift), display_task=True), BoardStatusInput(0x03000720, 1, 1))

    def test_display_task_does_not_claim_the_pin_before_keypad_admission(self):
        self.assertIsNone(flip_contacts.find_flip_status(fixture()))

    def test_other_code_rejects(self):
        for changes in ({'events': (0x600, 0x600, 0x600, 0x640)}, {'roles': False}, {'shift_bit': 0x0780}, {'copies': 2},
                        {'copies': 0}):
            with self.subTest(changes):
                self.assertIsNone(flip_contacts.find_descriptor_flip(fixture(**changes), display_task=True))

    def test_level_without_its_interrupt_is_not_a_control(self):
        state = dict(_fold_peer=lambda: None, config=SimpleNamespace(board_status_input=BoardStatusInput(0x03000720, 1, 1)),
                     board_status_snapshot={'address': 0x03000720, 'mask': 1, 'level': 1},
                     _auxiliary_input_profile=lambda: None)
        self.assertTrue(TransportInput.can_set_fold(SimpleNamespace(**state)))
        self.assertFalse(TransportInput.can_set_fold(SimpleNamespace(**state, _fold_level_only=True)))


if __name__ == '__main__':
    unittest.main()
