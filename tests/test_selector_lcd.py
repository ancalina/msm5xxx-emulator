"""Synthetic controller-window and selector/data bridge evidence."""
import struct
import unittest

from msm5xxx_emulator.detection.registry import device_domain
find_selector_lcd_profile = device_domain('display.selector_lcd').find_selector_lcd_profile


def selector_image(width=64, height=80):
    image = bytearray(0x400)
    struct.pack_into('<3H', image, 0x80, 0x2407, 0x2000, 0x06a4)
    struct.pack_into('<17H', image, 0x90,
                     0x2000, 0x8020, 0x2044, 0x8060, 0x2001, 0x8020,
                     0x2100 | (width - 1), 0x0209, 0x8061, 0x2100,
                     0x8021, 0x2145, 0x8061, 0x8020,
                     0x2000 | (height - 1), 0x0200, 0x8060)
    struct.pack_into('<15H', image, 0x100,
                     0x2100, 0x802b, 0x806c, 0x3101, 0x0609, 0x0e09,
                     0x2900 | width, 0xd3f8, 0x703b, 0x703e,
                     0x3201, 0x0612, 0x0e12, 0x2a00 | height, 0xd3f0)
    return bytes(image)


class SelectorLCDTests(unittest.TestCase):
    def test_register_window_and_nested_clear(self):
        words = [0xb590, 0x2407, 0x06a4,
                 0x2000, 0x8020, 0x2044, 0x8060, 0x2001, 0x8020,
                 0x205f, 0x0200, 0x8060, 0x2000, 0x8020,
                 0x2045, 0x8060, 0x2001, 0x8020, 0x204f, 0x0200, 0x8060,
                 0x2700]
        row = len(words)
        words.append(0x2000)
        col = len(words)
        words.extend((0x2101, 0x8021, 0x21ff, 0x0209, 0x31ff,
                      0x8061, 0x3001, 0x2860))
        words.append(0xdb00 | ((col - len(words) - 2) & 0xff))
        words.extend((0x3701, 0x2f50))
        words.append(0xdb00 | ((row - len(words) - 2) & 0xff))
        words.append(0xbd90)
        image = bytearray(struct.pack('<%dH' % len(words), *words))
        image.extend(bytes(0x200 - len(image)))
        delta = -0x104
        struct.pack_into('<2H', image, 0x100, 0xf000 | ((delta >> 12) & 0x7ff),
                         0xf800 | ((delta >> 1) & 0x7ff))
        delta = 0x180 - 0x104 - 4
        struct.pack_into('<2H', image, 0x104, 0xf000 | ((delta >> 12) & 0x7ff),
                         0xf800 | ((delta >> 1) & 0x7ff))
        init = [0xb510, 0x2407, 0x06a4]
        for register, value in ((8, 0x808), (0x61, 0x1a), (0x70, 3)):
            init.extend((0x2000, 0x8020, 0x2000 | register, 0x8060,
                         0x2001, 0x8020))
            if value == 0x808:
                init.extend((0x2008, 0x0200, 0x3008))
            else:
                init.append(0x2000 | value)
            init.append(0x8060)
        init.append(0xbd10)
        struct.pack_into('<%dH' % len(init), image, 0x180, *init)
        profile, reason = find_selector_lcd_profile(bytes(image))
        self.assertEqual(reason, 'accepted')
        self.assertEqual((profile['width'], profile['height']), (96, 80))
        other_init = bytearray(image)
        at = init.index(0x201a)
        struct.pack_into('<H', other_init, 0x180 + at * 2, 0x201b)
        self.assertIsNone(find_selector_lcd_profile(bytes(other_init))[0])
        words[col + 7] ^= 1
        struct.pack_into('<H', image, (col + 7) * 2, words[col + 7])
        self.assertIsNone(find_selector_lcd_profile(bytes(image))[0])

    def test_geometry_requires_matching_window_and_clear(self):
        profile, reason = find_selector_lcd_profile(selector_image())
        self.assertEqual(reason, 'accepted')
        self.assertEqual((profile['width'], profile['height']), (64, 80))
        self.assertEqual(profile['base'], 0x1c000000)
        self.assertEqual(profile['mode'], 'selector-data')

    def test_every_protocol_instruction_is_required(self):
        image = selector_image()
        for at in list(range(0x80, 0x86, 2)) + list(range(0x90, 0xb2, 2)) + list(range(0x100, 0x11e, 2)):
            with self.subTest(at=hex(at)):
                altered = bytearray(image)
                struct.pack_into('<H', altered, at, 0x46c0)
                self.assertIsNone(find_selector_lcd_profile(bytes(altered))[0])

    def test_mismatched_extent_or_loop_target_is_rejected(self):
        for at, value in ((0x10c, 0x2941), (0x11a, 0x2a51),
                          (0x10e, 0xd3f7), (0x11c, 0xd3ef)):
            with self.subTest(at=hex(at)):
                altered = bytearray(selector_image())
                struct.pack_into('<H', altered, at, value)
                self.assertIsNone(find_selector_lcd_profile(bytes(altered))[0])

    def test_ambiguous_complete_bindings_are_rejected(self):
        self.assertIsNone(find_selector_lcd_profile(selector_image() * 2)[0])
