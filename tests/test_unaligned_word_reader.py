"""Synthetic copied reader with header and table word loads."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.memory import unaligned_word as reader
from msm5xxx_emulator.detection.devices.memory.unaligned_word import find_unaligned_word_reader

HEADER = bytes.fromhex('131d009317680368b2689342')
READER = bytes.fromhex('e900491b0818009001780130021d00900092931c006800931788')


def image(separate=False):
    data = bytearray(0x200)
    data[0x20:0x3a] = bytes.fromhex(
        '2748284f03683f68de19274b1d68046801e001cd01c4b442fbd3')
    struct.pack_into('<3I', data, 0x80, 0x100, 0x02000000, 0x80)
    struct.pack_into('<3I', data, 0xc0, 0x84, 0x88, 0x80)
    split = bytes.fromhex('00bd00b5') if separate else b''
    code = bytes.fromhex('00b5') + HEADER + split + READER + bytes.fromhex('00bd')
    data[0x100:0x100 + len(code)] = code
    return bytes(data)


def lz_image():
    """The decoder's fixed code, with its refills spread through the body."""
    body = bytearray(reader._LZ_HEAD.ljust(reader._LZ_SIZE - len(reader._LZ_TAIL), b'\xc0') + reader._LZ_TAIL)
    for index in range(reader._LZ_REFILLS):
        body[0x40 + index * 8:0x44 + index * 8] = b'\x04\x37\x3a\x68'
    data = bytearray(image()[:0x100].ljust(0x400, b'\0'))
    struct.pack_into('<3I', data, 0x80, 0x100, 0x03800000, 0x200)
    data[0x120:0x120 + len(body)] = body
    return data


class UnalignedWordReaderTests(unittest.TestCase):
    def test_lz_decoder_range(self):
        self.assertEqual(find_unaligned_word_reader(bytes(lz_image())), (0x03800020, 0x03800020 + reader._LZ_SIZE))
        for at in (0x122, 0x163, 0x120 + reader._LZ_SIZE - 1):
            changed = lz_image()
            changed[at] ^= 1
            with self.subTest(at=hex(at)):
                self.assertIsNone(find_unaligned_word_reader(bytes(changed)))
        self.assertIsNone(find_unaligned_word_reader(bytes(lz_image()[:0x200])))

    def test_reader_range_follows_the_startup_copy(self):
        self.assertEqual(find_unaligned_word_reader(image()), (0x02000006, 0x02000024))
        changed = bytearray(image())
        struct.pack_into('<I', changed, 0x84, 0x03000000)
        self.assertEqual(find_unaligned_word_reader(bytes(changed)), (0x03000006, 0x03000024))

    def test_requires_one_reachable_reader_and_linked_copy(self):
        self.assertIsNone(find_unaligned_word_reader(b'\0' + image()))
        self.assertIsNone(find_unaligned_word_reader(image(separate=True)))
        changed = bytearray(image())
        struct.pack_into('<I', changed, 0x80, 0x180)
        self.assertIsNone(find_unaligned_word_reader(bytes(changed)))
        self.assertIsNone(find_unaligned_word_reader(image()[:0xc8]))
        changed = bytearray(image())
        struct.pack_into('<I', changed, 0x84, 0xffffff80)
        self.assertIsNone(find_unaligned_word_reader(bytes(changed)))


if __name__ == '__main__':
    unittest.main()
