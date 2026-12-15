"""Synthetic sleep routine that waits on the 0x03000740 counter."""
import unittest
import struct
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.rex.block import machine_properties

from msm5xxx_emulator.detection.devices.rex.sleep_counter import find_sleep_counter_wait


def image(counter=0x03000740, retry='00ab0220185e0028f8d0'):
    reader = bytearray.fromhex('90b5104b071c18780f4c01222270197822701a78')
    reader = reader.ljust(0x44, bytes(1))
    reader[0x44:] = counter.to_bytes(4, 'little')
    # bl back to the reader at offset 0, then the retry test
    caller = bytes.fromhex('fff7daff' + retry)
    return bytes(reader) + caller


class SleepCounterTests(unittest.TestCase):
    def test_needs_the_counter_literal_and_the_zero_retry(self):
        self.assertEqual(find_sleep_counter_wait(image()), 0)
        self.assertIsNone(find_sleep_counter_wait(image(counter=0x03000744)))
        self.assertIsNone(find_sleep_counter_wait(image(retry='00ab0220185e0028f8d1')))

    def test_counter_requires_c80_code_and_unclaimed_address(self):
        firmware = bytearray(image().ljust(0x124, bytes(1)))
        # Synthetic Thumb literal load, two status reads, two ACKs, two masks.
        struct.pack_into('<8H', firmware, 0x100, 0x4f07, 0x8838, 0x88b8,
                         0x8038, 0x80b8, 0x82b8, 0x8338, 0x4770)
        struct.pack_into('<I', firmware, 0x120, 0x03000c80)
        config = SimpleNamespace()
        self.assertEqual(machine_properties(bytes(firmware), config), ['chip-sleep-counter=on'])
        struct.pack_into('<I', firmware, 0x120, 0x03000620)
        self.assertEqual(machine_properties(bytes(firmware), config), [])
        struct.pack_into('<I', firmware, 0x120, 0x03000c80)
        struct.pack_into('<H', firmware, 0x10c, 0x46c0)
        self.assertEqual(machine_properties(bytes(firmware), config), [])
        struct.pack_into('<H', firmware, 0x10c, 0x8338)
        config.board_revision_register = 0x03000740
        self.assertEqual(machine_properties(bytes(firmware), config), [])


if __name__ == '__main__':
    unittest.main()
