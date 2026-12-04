"""A separate GPIO bit must reach the same candidate byte as the matrix."""
import struct
import unittest

from msm5xxx_emulator.detection.facts import CodeAddress, FirmwareFacts
from msm5xxx_emulator.detection.devices.input.sparse_presence import direct_auxiliary_contact


class DirectAuxiliaryContactTests(unittest.TestCase):
    def fixture(self, event_register=7):
        image = bytearray(0x400)
        words = (0xb590, 0x4c0f, 0x4d0f, 0x2310, 0x7b20, 0x4018,
                 0xd101, 0x276f, 0xe007, 0x7b20, 0x0700, 0x0f00,
                 0x280f, 0x780f, 0xf000, 0xf8f0, 0x46c0, 0x736f, 0xbd90)
        struct.pack_into('<' + 'H' * len(words), image, 0x100, *words)
        struct.pack_into('<H', image, 0x10e, 0x2000 | event_register << 8 | 111)
        struct.pack_into('<H', image, 0x11a, 0x7808 | event_register)
        struct.pack_into('<H', image, 0x122, 0x7368 | event_register)
        struct.pack_into('<II', image, 0x140, 0x03000660, 0x01001000)
        image[0x300:0x318] = bytes.fromhex('7847000000000fe1c01080e301f021e1c00000e21eff2fe1')
        return image

    def detect(self, image, event_register=7):
        facts = FirmwareFacts(bytes(image))
        function = facts.function(CodeAddress(0x100), budget=512)
        return direct_auxiliary_contact(bytes(image), facts, function,
            0x01002000, 0x180, 0x0300066c, 0x112, 0x11a, event_register,
            0x01000000, 0x02000000)

    def test_input_branch_and_numeric_path_share_a_source_preserved_candidate(self):
        for register in (2, 3, 7):
            with self.subTest(register=register):
                profile = self.detect(self.fixture(register), register)
                self.assertIsNotNone(profile)
                self.assertEqual((profile['address'], profile['mask'], profile['level'],
                                  profile['active_level'], profile['event_codes']),
                                 (0x0300066c, 16, 16, 0, [111]))
                self.assertEqual(profile['read_sites'], [0x108])
                self.assertEqual(profile['event_store_sites'], [0x122])
                self.assertIn((0x300, 24), profile['dependencies'])

    def test_rejects_changed_polarity_mask_address_or_candidate_preservation(self):
        for offset, data in ((0x106, b'\x08\x23'), (0x10c, b'\x01\xd0'),
                             (0x140, struct.pack('<I', 0x03000690)),
                             (0x120, b'\x00\x27'), (0x305, b'\x70')):
            with self.subTest(offset=hex(offset)):
                image = self.fixture()
                image[offset:offset + len(data)] = data
                self.assertIsNone(self.detect(image))


if __name__ == '__main__':
    unittest.main()
