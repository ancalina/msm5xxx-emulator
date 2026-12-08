"""Synthetic packed table reader that depends on unaligned word loads."""
import unittest

from msm5xxx_emulator.detection.devices.memory.unaligned_word import find_unaligned_word_load

READER = bytes.fromhex('e900491b081800900178013 0021d00900092931c006800931788'.replace(' ', ''))


class UnalignedWordReaderTests(unittest.TestCase):
    def test_only_the_load_of_one_reader_is_admitted(self):
        self.assertEqual(find_unaligned_word_load(bytes(4) + READER), 24)
        self.assertEqual(READER[20:22], bytes.fromhex('0068'))

    def test_rejects_other_code(self):
        for image in (bytes(64), bytes(3) + READER, READER[4:], READER[:-1],
                      READER.replace(bytes.fromhex('0068'), bytes.fromhex('0078')),
                      READER + READER):
            self.assertIsNone(find_unaligned_word_load(image))


if __name__ == '__main__':
    unittest.main()
