"""Preview admission uses bounded synthetic source contracts."""
import hashlib
import struct
import unittest
from unittest import mock

from msm5xxx_emulator.detection.devices.display import legacy_lcd


class LCDSourceAdmissionTests(unittest.TestCase):
    def test_code_contract_replaces_whole_image_identity(self):
        code = struct.pack('<2H', 0xb510, 0xbd10)
        image = bytearray(0x80)
        image[0x20:0x24] = code
        rows = [(0x20, len(code), hashlib.sha256(code).hexdigest(), (), ())]
        with mock.patch.object(legacy_lcd, '_SPECS', {'byte565_boot': rows}):
            self.assertEqual(legacy_lcd.find_legacy_lcd_profile(bytes(image), 0x1000000, 0x4000),
                             'byte565_boot')
            image[0x70] = 1
            self.assertEqual(legacy_lcd.find_legacy_lcd_profile(bytes(image), 0x1000000, 0x4000),
                             'byte565_boot')
            self.assertIsNone(legacy_lcd.find_legacy_lcd_profile(bytes(image), 0x1000000, 0x2000))
            self.assertIsNone(legacy_lcd.find_legacy_lcd_profile(bytes(image[:0x22]), 0x1000000, 0x4000))
            image[0x20] ^= 1
            self.assertIsNone(legacy_lcd.find_legacy_lcd_profile(bytes(image), 0x1000000, 0x4000))
