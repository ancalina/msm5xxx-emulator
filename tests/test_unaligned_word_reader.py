"""Synthetic packed table reader that depends on unaligned word loads."""
import unittest

from msm5xxx_emulator.detection.devices.memory.unaligned_word import find_unaligned_word_reader

READER = bytes.fromhex('e900491b081800900178013 0021d00900092931c006800931788'.replace(' ', ''))


class UnalignedWordReaderTests(unittest.TestCase):
    def test_only_the_halfword_aligned_reader_is_admitted(self):
        self.assertEqual(find_unaligned_word_reader(bytes(4) + READER), 4)
        self.assertIsNone(find_unaligned_word_reader(bytes(3) + READER))
        # A word read at an aligned stride is not evidence.
        self.assertIsNone(find_unaligned_word_reader(bytes(4) + READER[4:]))


if __name__ == '__main__':
    unittest.main()
