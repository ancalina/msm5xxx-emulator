"""Synthetic pairing checks for descriptor-backed EEPROM code shapes."""
import struct
import unittest
from msm5xxx_emulator.detection.devices.eeprom import (
    EEPROM_24LCXX_HALFWORD_READ_PREFIX,
    EEPROM_24LCXX_SPLIT_BANK_WRITE_PREFIX,
    EEPROM_24LCXX_INIT_SIGNATURE,
    find_24lcxx_descriptor_halfword_driver,
)


class DescriptorHalfwordEEPROMTests(unittest.TestCase):
    def synthetic(self):
        image = bytearray(0x3000)
        image[0x40:0x4b] = b'nv24lcxx.c\0'
        read, write, init, geometry = 0x1000, 0x400, 0x2000, 0x1000400
        for at, code in ((read, EEPROM_24LCXX_HALFWORD_READ_PREFIX),
                         (write, EEPROM_24LCXX_SPLIT_BANK_WRITE_PREFIX),
                         (init, EEPROM_24LCXX_INIT_SIGNATURE)):
            image[at:at + len(code)] = code
        for at in (read + 0x3e8, write + 0x3e8, init + 0x14):
            struct.pack_into('<I', image, at, geometry)
        return image, (read, write, geometry), init

    def test_pair_uses_shared_initialized_geometry(self):
        image, expected, init = self.synthetic()
        self.assertEqual(find_24lcxx_descriptor_halfword_driver(bytes(image)), expected)
        for at in (expected[0] + 0x3e8, expected[1] + 0x3e8, init + 0x14):
            changed = bytearray(image)
            struct.pack_into('<I', changed, at, expected[2] + 4)
            self.assertIsNone(find_24lcxx_descriptor_halfword_driver(bytes(changed)))

    def test_duplicate_evidence_rejected(self):
        image, expected, init = self.synthetic()
        for code in (EEPROM_24LCXX_HALFWORD_READ_PREFIX,
                     EEPROM_24LCXX_SPLIT_BANK_WRITE_PREFIX,
                     EEPROM_24LCXX_INIT_SIGNATURE):
            changed = bytearray(image)
            changed[0x2500:0x2500 + len(code)] = code
            self.assertIsNone(find_24lcxx_descriptor_halfword_driver(bytes(changed)))

    def test_missing_or_unsupported_initializer_rejected(self):
        image, _, init = self.synthetic()
        image[init + 4] ^= 1
        self.assertIsNone(find_24lcxx_descriptor_halfword_driver(bytes(image)))
