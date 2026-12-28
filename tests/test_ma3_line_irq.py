"""Synthetic handler registration for an MA-3 interrupt on the controller itself."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.audio.ma3_line_irq import find_ma3_line_irq

REGISTRAR, CALL, HANDLER, WRITE, READ, TABLE = 0x200, 0x100, 0x400, 0x600, 0x640, 0x01000100
SITES = {'write_0': [WRITE + 4], 'read_2': [READ + 4]}


def image(*, line=10, status=0x03000624, enable=0x0300062c, mask=2, bound='1d2c', handler=HANDLER + 1, read=READ,
          registrations=1, linked=True):
    data = bytearray(0x2000)

    def place(at, code):
        data[at:at + len(bytes.fromhex(code))] = bytes.fromhex(code)

    def call(at, target):
        offset = target - at - 4 & 0x7fffff
        struct.pack_into('<2H', data, at, 0xf000 | offset >> 12, 0xf800 | offset >> 1 & 0x7ff)

    place(REGISTRAR, 'f0b5041c0f1c00000000051c002f004e00d1371c002c01db' + bound + '05db' + '00' * 12
          + '1c200749604340184761')
    literal = REGISTRAR + 42
    struct.pack_into('<I', data, (literal + 4 & ~3) + 28, TABLE)
    for index in range(registrations):
        at = CALL + index * 0x20
        place(at, '0249')
        data[at + 2:at + 4] = bytes((line + index, 0x20))
        call(at + 4, REGISTRAR)
        struct.pack_into('<I', data, at + 12, handler)
    place(HANDLER, 'f0b50020')
    call(HANDLER + 4, WRITE)
    call(HANDLER + 8, read)
    # Startup copies the table to RAM; its row words are loaded one by one.
    struct.pack_into('<5I', data, 0x1000, 0x1100, 0x01000000, 0x800, 0x01000800, 0)
    for index in range(3 * linked):
        struct.pack_into('<H', data, 0x40 + index * 2, 0x4800 | (0x80 + index * 4 - (0x40 + index * 2 + 4 & ~3)) // 4)
        struct.pack_into('<I', data, 0x80 + index * 4, 0x1000 + index * 4)
    struct.pack_into('<3I', data, 0x1200 + line * 0x1c, status, enable, mask)
    return bytes(data)


class Ma3LineIrqTests(unittest.TestCase):
    def test_line_comes_from_the_registered_descriptor(self):
        self.assertEqual(find_ma3_line_irq(image(), SITES), (1, 2))
        self.assertEqual(find_ma3_line_irq(image(line=4, status=0x03000620, enable=0x03000628, mask=0x100), SITES),
                         (0, 0x100))

    def test_other_code_is_rejected(self):
        for changes in ({'mask': 3}, {'mask': 0}, {'status': 0x03000c80}, {'enable': 0x03000628}, {'bound': '1e2c'},
                        {'handler': HANDLER}, {'read': 0x700}, {'registrations': 2}, {'registrations': 0},
                        {'linked': False}):
            with self.subTest(changes):
                self.assertIsNone(find_ma3_line_irq(image(**changes), SITES))
        self.assertIsNone(find_ma3_line_irq(image(), {}))

    def test_truncated_images_are_rejected(self):
        good = image()
        for length in (0, CALL + 6, REGISTRAR + 0x30, HANDLER + 6, 0x1010, 0x1210):
            self.assertIsNone(find_ma3_line_irq(good[:length], SITES), length)


if __name__ == '__main__':
    unittest.main()
