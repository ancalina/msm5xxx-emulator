"""Boot metadata positions come from synthetic instructions."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.external_bus.boot_contact import _marker_source
from msm5xxx_emulator.detection.devices.uart_console.legacy_half_ff import _ff_header_address, _HalfFFUnclosed
from msm5xxx_emulator.detection.fact_patterns import mov, lsl
from msm5xxx_emulator.detection.facts import fact_scope


class BootMarkerOperandTests(unittest.TestCase):
    def test_marker_address_follows_moved_constant_builder(self):
        for helper in (0x40, 0x200):
            image = bytearray(0x2000)
            struct.pack_into('<3H', image, helper + 0xa, mov(2, 7), lsl(2, 2, 9), mov(1, 0))
            with fact_scope():
                self.assertEqual(_marker_source(bytes(image), helper), 7 << 9)
                self.assertIsNone(_marker_source(bytes(image[:helper + 0xc]), helper))
                struct.pack_into('<H', image, helper + 0xa, mov(0, 7))
                self.assertIsNone(_marker_source(bytes(image), helper))
            struct.pack_into('<2H', image, helper + 0xa, mov(2, 255), lsl(2, 2, 24))
            with fact_scope():
                self.assertIsNone(_marker_source(bytes(image), helper))

    def test_header_read_uses_the_encoded_base_and_displacement(self):
        for entry in (0x80, 0x100):
            image = bytearray(0x200)
            struct.pack_into('<I', image, 0x30, 0x12345678)
            struct.pack_into('<4H', image, entry, mov(0, 1), mov(1, 0x10), 0x6a09, 0x46c0)
            with fact_scope():
                self.assertEqual(_ff_header_address(bytes(image), entry), 0x30)
                struct.pack_into('<H', image, entry + 2, mov(1, 1))
                with self.assertRaises(_HalfFFUnclosed):
                    _ff_header_address(bytes(image), entry)
                struct.pack_into('<H', image, entry + 2, mov(2, 0x10))
                with self.assertRaises(_HalfFFUnclosed):
                    _ff_header_address(bytes(image), entry)
