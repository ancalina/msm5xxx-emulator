"""Synthetic packed table reader that depends on unaligned word loads."""
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.memory.unaligned_word import find_unaligned_word_loads, runtime_address

READER = bytes.fromhex('e900491b081800900178013 0021d00900092931c006800931788'.replace(' ', ''))


HEADER = bytes.fromhex('131d0b931768' '0368b2689342')
PALETTE = bytes.fromhex('8c9b9b68839dad005d592e1c1f23db042b40')
IMAGE = READER.ljust(0x40, bytes(1)) + HEADER.ljust(0x20, bytes(1)) + PALETTE


class UnalignedWordReaderTests(unittest.TestCase):
    def test_admits_the_load_of_each_routine(self):
        self.assertEqual(find_unaligned_word_loads(IMAGE), (20, 0x44, 0x68))
        for offset in (20, 0x44, 0x68):
            self.assertIn(IMAGE[offset:offset + 2], (b'\x00\x68', b'\x17\x68', b'\x5d\x59'))

    def test_copied_code_runs_at_its_overlay_target(self):
        overlays = [SimpleNamespace(source=0x100, target=0x03800000, size=0x40)]
        self.assertEqual(runtime_address(0x118, 0, overlays), 0x03800018)
        self.assertEqual(runtime_address(0x140, 0, overlays), 0x140)

    def test_rejects_other_code(self):
        for image in (bytes(128), bytes(1) + IMAGE, IMAGE[:-1], READER, IMAGE + READER,
                      IMAGE.replace(HEADER, bytes(len(HEADER))),
                      IMAGE.replace(PALETTE, bytes(len(PALETTE)))):
            self.assertIsNone(find_unaligned_word_loads(image))


if __name__ == '__main__':
    unittest.main()
