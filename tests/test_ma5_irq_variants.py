import struct
import unittest

from msm5xxx_emulator.detection.devices.audio.ma5_gpio_irq import _Reject, _SPANS, _span


ENTRY = 0x100


def fixture(code, calls, literals, pins=()):
    image = bytearray(0x4000)
    image[ENTRY:ENTRY + len(code)] = code
    for index, offset in enumerate(calls):
        target = 0x1200 + index * 4
        delta = target - (ENTRY + offset + 4)
        struct.pack_into('<HH', image, ENTRY + offset, 0xf000 | ((delta >> 12) & 0x7ff), 0xf800 | ((delta >> 1) & 0x7ff))
        image[target:target + 2] = bytes.fromhex('7047')
    pools = {}
    for index, offset in enumerate(literals):
        pool = ENTRY + 0x200 + index * 4
        pc = (ENTRY + offset + 4) & ~3
        image[ENTRY + offset] = (pool - pc) // 4
        struct.pack_into('<I', image, pool, 0x01000100 + index * 0x100)
        pools[offset] = pool
    for offset in pins:
        image[ENTRY + offset] = 5
    return image, pools


def shift(right, dst, source, amount):
    return struct.pack('<H', (0x0800 if right else 0) | amount << 6 | source << 3 | dst)


class MA5IRQVariants(unittest.TestCase):
    def test_assertion_argument_does_not_relax_parent_bounds_or_mmio_path(self):
        encoded, calls, literals, _ = next(row for row in _SPANS['parent_register'] if bytes.fromhex(row[0])[:2] == bytes.fromhex('f0b5'))
        image, pools = fixture(bytes.fromhex(encoded), calls, literals)
        image[ENTRY + 0x20:ENTRY + 0x24] = struct.pack('<H', 0x2035) + shift(False, 0, 0, 3)
        struct.pack_into('<I', image, pools[0x24], 0x2800)
        image[0x2800:0x2807] = b'assert\0'
        parent = _span(bytes(image), ENTRY, 'parent_register')
        self.assertEqual(parent['parent_offsets'], (0x2c, 0x76, 0x24))
        for offset in (0x18, 0x48):
            changed = bytearray(image);changed[ENTRY + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(_Reject):
                _span(bytes(changed), ENTRY, 'parent_register')
        # Another compiler passes the index to the assertion with ADD #0.
        code = bytearray(bytes.fromhex(encoded))
        code[0x20:0x24] = struct.pack('<H', 0x2035) + shift(False, 0, 0, 3)
        code[0x20:0x20] = struct.pack('<H', 0x1c22)
        code[0x1a] += 1
        moved = lambda offsets: tuple(x + (2 if x >= 0x20 else 0) for x in offsets)
        image, pools = fixture(code, moved(calls), moved(literals))
        struct.pack_into('<I', image, pools[0x26], 0x2800)
        image[0x2800:0x2807] = b'assert\0'
        self.assertEqual(_span(bytes(image), ENTRY, 'parent_register')['parent_offsets'], (0x2e, 0x78, 0x26))
        image[ENTRY + 0x20] ^= 0x40
        with self.assertRaises(_Reject):
            _span(bytes(image), ENTRY, 'parent_register')

    def test_unsigned_irq_capture_casts_remain_exact(self):
        encoded, _, literals, _ = next(row for row in _SPANS['chip_isr'] if len(bytes.fromhex(row[0])) == 84)
        base = bytes.fromhex(encoded)
        code = (base[:0x1e] + shift(False, 4, 0, 24) + shift(True, 4, 4, 24)
                + base[0x20:0x2a] + shift(False, 0, 0, 24) + shift(True, 0, 0, 16) + base[0x2c:])
        image, _ = fixture(code, (0x14, 0x1a, 0x24, 0x28, 0x3e, 0x4e), literals)
        result = _span(bytes(image), ENTRY, 'chip_isr')
        self.assertEqual(result['irq_offsets'], (2, (0x14, 0x24, 0x4e), (0x1a, 0x28), 0x3e))
        image[ENTRY + 0x2e:ENTRY + 0x30] = shift(True, 0, 0, 15)
        with self.assertRaises(_Reject):
            _span(bytes(image), ENTRY, 'chip_isr')

    def test_install_cleanup_only_zeroes_proven_ram(self):
        encoded, calls, literals, pins = _SPANS['install_conditional'][0]
        code = bytearray(bytes.fromhex(encoded)[:0x5c])
        code.extend(struct.pack('<HHH', 0x2010, 0x1840, 0x7004))
        branch_pc = ENTRY + len(code)
        code.extend(struct.pack('<H', 0xe000 | (((ENTRY + 0x2e - branch_pc - 4) // 2) & 0x7ff)))
        image, pools = fixture(code, calls, tuple(x for x in literals if x < 0x5c), pins)
        result = _span(bytes(image), ENTRY, 'install_conditional')
        self.assertEqual(result['zero_writes'], [[0x01000710, 1]])
        for entry in (-0x200, 1, len(image)):
            with self.subTest(entry=entry), self.assertRaises(_Reject):
                _span(bytes(image), entry, 'install_conditional')
        changed = bytearray(image);struct.pack_into('<I', changed, pools[0x58], 0x03000000)
        with self.assertRaises(_Reject):
            _span(bytes(changed), ENTRY, 'install_conditional')
        word = bytearray(image);struct.pack_into('<H', word, ENTRY + 0x60, 0x6004)
        self.assertEqual(_span(bytes(word), ENTRY, 'install_conditional')['zero_writes'], [[0x01000710, 4]])
        struct.pack_into('<I', word, pools[0x58], 0x01000701)
        with self.assertRaises(_Reject):
            _span(bytes(word), ENTRY, 'install_conditional')
        image[ENTRY + 0x60] ^= 1
        with self.assertRaises(_Reject):
            _span(bytes(image), ENTRY, 'install_conditional')


if __name__ == '__main__':
    unittest.main()
