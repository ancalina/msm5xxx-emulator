"""Synthetic 42/43 window panel that is filled from a RAM picture."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.display.shadow_window43 import find_shadow_window43

SETUP, WRITER, CALLER = 0x200, 0x400, 0x600


def _bl(source, target):
    offset = (target - source - 4) & 0x7fffff
    return struct.pack('<2H', 0xf000 | offset >> 12, 0xf800 | offset >> 1 & 0x7ff)


def image(*, width=128, height=128, shift=8, port=0x0649, display_on=0x51, data=0x804a, load=0x880a, called=True):
    data_image = bytearray(0x1000)

    def place(at, *words):
        struct.pack_into(f'<{len(words)}H', data_image, at, *words)

    # movs r1,#1; lsls r1,#25, then every value to the command port
    values = [0x2c, 2, 0x42, 0, height - 1, 0x43, 0, width - 1, 0x2a, 0xcc, display_on]
    place(SETUP, 0x2101, port, *(word for value in values for word in (0x2000 | value, 0x8008)), 0x4770)
    # The RAM pointer lives at state + 0x10 and moves by one row per line.
    place(WRITER,
          0xb4f8, 0x4e1c, 0x1c1f, 0x7a33, 0x2b00, 0xd02e,
          0x4d1a, 0x4b1a, 0x4005, 0x2003, 0x4302, 0x1c14, 0x1b60, 0x3001, 0x2280, 0x1a10,
          shift << 6 | 0x000a, 0x18d2, 0x006b, 0x18d2, 0x6132,
          0x2342, 0x2201, 0x0652, 0x8013, 0x8011, 0x8017, 0x2343, 0x8013, 0x8015, 0x8014,
          0x1c0b, 0x0040, 0x9000, 0xe010,
          0x1c28, 0xe007,
          0x6931, load, 0x3102, 0x6131, 0x2101, 0x0649, data, 0x3001, 0x42a0, 0xddf5,
          0x9800, 0x6931, 0x3301, 0x1840, 0x6130, 0x42bb, 0xddec,
          0xbcf8, 0x4770)
    for index, (register, value) in enumerate(((6, 0x01001000), (5, 0xffc0), (3, 0x01002000))):
        at = WRITER + (2, 12, 14)[index]
        pool = WRITER + 0x80 + index * 4
        place(at, 0x4800 | register << 8 | (pool - (at + 4 & ~3)) // 4)
        struct.pack_into('<I', data_image, pool, value)
    if called:
        place(CALLER, 0xb500)
        data_image[CALLER + 2:CALLER + 10] = _bl(CALLER + 2, SETUP) + _bl(CALLER + 6, WRITER)
        place(CALLER + 10, 0xbd00)
    return bytes(data_image)


class ShadowWindow43Tests(unittest.TestCase):
    def test_setup_window_and_row_length_name_the_panel(self):
        profile = find_shadow_window43(image())
        self.assertEqual([profile[key] for key in ('protocol', 'width', 'height', 'x_origin', 'y_origin')],
                         ['shadow-window43', 128, 128, 0, 0])
        self.assertEqual([item['span'][0] for item in profile['evidence']], [SETUP, WRITER])
        self.assertEqual(find_shadow_window43(image(height=160))['height'], 160)

    def test_other_code_is_rejected(self):
        for name, data in (
                ('rows of another length', image(shift=9)), ('panel of another width', image(width=120)),
                ('other command port', image(port=0x0609)), ('display stays off', image(display_on=0x50)),
                ('pixels to the command port', image(data=0x800a)), ('byte pixels', image(load=0x780a)),
                ('never called', image(called=False)), ('small window', image(width=32, height=32)), ('empty', b'')):
            with self.subTest(name):
                self.assertIsNone(find_shadow_window43(data))

    def test_truncated_images_are_rejected(self):
        good = image()
        for length in (SETUP + 0x10, WRITER + 0x10, WRITER + 0x60, CALLER, CALLER + 6):
            self.assertIsNone(find_shadow_window43(good[:length]), length)


if __name__ == '__main__':
    unittest.main()
