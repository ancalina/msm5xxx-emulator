from __future__ import annotations

import struct
import unittest

from msm5xxx_emulator.detection.devices.storage.boot_nand_fixed_windows import (
    find_fixed_row_main_windows,
)


def _sample(*, linked=True, called=True, read=True, address=0x30010000):
    image = bytearray(0x10000)
    # Reset-linked owner at 0x1020.
    struct.pack_into('<4H', image, 0x1000, 0xB500, 0xF000,
                     0xF80D if linked else 0x46C0, 0xBD00)
    struct.pack_into('<7H', image, 0x1020,
                     0xB500, 0x4807,
                     0x6800 if read else 0x6000,
                     0xF000 if called else 0x46C0,
                     0xF813, 0xBD00, 0x46C0)
    struct.pack_into('<H', image, 0x1050, 0x4770)
    struct.pack_into('<I', image, 0x1040, address)
    return bytes(image)


def _clock_sample(*, linked=True, address=0x65800840, value=6, write=True):
    image = bytearray(0x10000)
    struct.pack_into('<4H', image, 0x1000, 0xB500, 0xF000,
                     0xF80D if linked else 0x46C0, 0xBD00)
    struct.pack_into('<8H', image, 0x1020, 0xB500, 0x4907,
                     0x2000 | value, 0x6008 if write else 0x6808,
                     0xF000, 0xF812, 0xBD00, 0x46C0)
    struct.pack_into('<H', image, 0x1050, 0x4770)
    struct.pack_into('<I', image, 0x1040, address)
    return bytes(image)


class FixedRowMainWindowTests(unittest.TestCase):
    def test_linked_read_proves_only_its_page(self):
        result = find_fixed_row_main_windows(_sample())
        self.assertIsNotNone(result)
        self.assertEqual(result['windows'], [
            {'base': 0x30010000, 'length': 0x1000},
        ])
        self.assertGreaterEqual(len(result['evidence']), 2)
        guarded = {tuple(item['span']) for item in result['evidence']}
        self.assertIn((0x1020, 12), guarded)
        self.assertIn((0x1000, 8), guarded)

    def test_unlinked_owner_does_not_select_page(self):
        self.assertIsNone(find_fixed_row_main_windows(_sample(linked=False)))

    def test_owner_must_link_a_caller_and_perform_a_read(self):
        self.assertIsNone(find_fixed_row_main_windows(_sample(called=False)))
        self.assertIsNone(find_fixed_row_main_windows(_sample(read=False)))

    def test_other_literal_does_not_select_30010000(self):
        self.assertIsNone(find_fixed_row_main_windows(
            _sample(address=0x30011000)))

    def test_called_clock_mode_write_selects_its_register_page(self):
        result = find_fixed_row_main_windows(_clock_sample())
        self.assertEqual(result['windows'], [
            {'base': 0x65800000, 'length': 0x1000}])
        self.assertGreaterEqual(len(result['evidence']), 2)

    def test_clock_control_requires_linked_typed_mode_write(self):
        for changes in ({'linked': False}, {'address': 0x65801840},
                        {'value': 5}, {'write': False}):
            with self.subTest(changes=changes):
                self.assertIsNone(find_fixed_row_main_windows(_clock_sample(**changes)))


if __name__ == '__main__':
    unittest.main()
