"""Synthetic byte-port roles; no firmware data is embedded."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.audio.rules.ma5_strobe import _accessor, _block_writer
from test_shifted_ma2 import _literal, _put16


def _program(stride):
    image = bytearray(b'\xc0\x46' * 0x500)
    base, direction, dummy = 0x02040000, 0x01000100, 0x01000204
    for entry, kind, port in ((0x100, 'write', base), (0x200, 'read', base),
            (0x300, 'write', base + stride), (0x400, 'read', base + stride)):
        words = (0, 0x680a, 0x2a00, 0xd102, 0, 0x2201, 0x701a,
                 0, 0x2201, 0x701a, 0x2200 if kind == 'write' else 0x2201,
                 0x600a, 0, 0x7008 if kind == 'write' else 0x7808, 0x4770)
        for index, word in enumerate(words):
            _put16(image, entry + index * 2, word)
        for at, register, pool, value in ((0, 1, 0x40, direction),
                (8, 3, 0x44, dummy), (14, 3, 0x44, dummy),
                (24, 1, 0x48, port)):
            _literal(image, entry + at, register, entry + pool, value)
    block = 0x44c
    words = (0, 0x2900, 0xd004, 0x7802, 0x3001, 0x701a, 0x3901, 0xd1fa, 0x4770)
    for index, word in enumerate(words):
        _put16(image, block + index * 2, word)
    _literal(image, block, 3, block + 0x20, base + stride)
    return image


class MA5StrobeTests(unittest.TestCase):
    def test_byte_ports_and_block_writer_keep_forwarding_and_memory_guards(self):
        for stride in (4, 8, 128):
            with self.subTest(stride=stride):
                image = _program(stride)
                index = _accessor(bytes(image), 0x100)
                status = _accessor(bytes(image), 0x200)
                write = _accessor(bytes(image), 0x300)
                read = _accessor(bytes(image), 0x400)
                self.assertEqual((index['kind'], status['kind']), ('write', 'read'))
                self.assertEqual(read['address'] - index['address'], stride)
                self.assertEqual(write['ram'], read['ram'])
                block = _block_writer(bytes(image), read['end'], write['address'], write['ram'])
                self.assertEqual(block['site'], 0x456)
                for at, value in ((0x100 + 26, 0x700a),  # Store a constant, not the byte argument.
                                  (0x400 + 26, 0x8808),  # Halfword data read.
                                  (0x100 + 16, 0x2202)):  # Non-strobe RAM value.
                    changed = bytearray(image)
                    _put16(changed, at, value)
                    self.assertIsNone(_accessor(bytes(changed), at & ~0xff))
                changed = bytearray(image)
                _put16(changed, 0x400 + 28, 0x2000)
                _put16(changed, 0x400 + 30, 0x4770)
                self.assertIsNone(_accessor(bytes(changed), 0x400))
                changed = bytearray(image)
                struct.pack_into('<I', changed, 0x100 + 0x44, index['direction'] + 1)
                self.assertIsNone(_accessor(bytes(changed), 0x100))
                changed = bytearray(image)
                _put16(changed, 0x454, 0x3000)
                self.assertIsNone(_block_writer(bytes(changed), read['end'], write['address'], write['ram']))


if __name__ == '__main__':
    unittest.main()
