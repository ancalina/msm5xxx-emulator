"""Synthetic VideoCore host driver, its fill calls and its interrupt set-up."""
import re
import struct
import unittest

from msm5xxx_emulator.detection.devices.display.videocore import find_videocore_panels

WRITE, READ, FILL, HANDLER, INSTALL, REGISTER, VENEER, CLEAR = 0x1000, 0x1100, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600, 0x1700
MAIN, OUTSIDE = (0xB0, 0xDC), (0x80, 0x60)


def bl(image, at, target):
    offset = target - at - 4 >> 1
    struct.pack_into('<2H', image, at, 0xF000 | offset >> 11 & 0x7FF, 0xF800 | offset & 0x7FF)


def fixture(base=(5, 0x17), read_base=None, pins=(0x15, 0x15), asleep=(0x01002000, 0x01002000),
            clears=((0, MAIN), (1, OUTSIDE), (0, MAIN)), veneer=FILL | 1):
    image = bytearray(0x4000)

    def put(at, code):
        """Write code whose CC marks are calls."""
        code = bytes.fromhex(code.replace('CC', 'ffffffff'))
        image[at:at + len(code)] = code
        for match in re.finditer(b'\xff{4}', code):
            bl(image, at + match.start(), 0x100)

    def literal(at, value, pool):
        image[at] = (pool - (at + 4 & ~3)) // 4
        struct.pack_into('<I', image, pool, value)

    def port(at, register, value):
        struct.pack_into('<2H', image, at, 0x2000 | register << 8 | value[0], value[1] << 6 | register * 9)

    put(WRITE, '80b40000 0000fa883023fb80b880000cb8803980080c3880f888000afcd3fa8080bc7047')
    port(WRITE + 2, 7, base)
    put(READ, '0000000080b4d9883022da809880000c988018881a1cd088000afcd301204002908000209080'
        '108813881b041843d7883b0afcd3d18080bc7047')
    port(READ, 3, read_base or base)
    put(FILL, '90b587b00a9f0b9c0597004f03920291019004930694 3868CC0048006800280adb0049097800'
        '2906d17a6801ab009218220b21CC3868CC07b090bc08bc00201847')
    literal(FILL + 0x24, asleep[0], FILL + 0x80)
    put(HANDLER, '004800b5007800280cd1004800780128 08d0CC002804d1012189060048CC08bc1847')
    literal(HANDLER + 10, asleep[1], HANDLER + 0x80)
    put(INSTALL, f'0121{pins[0]:02x}20CC0121{pins[1]:02x}20004a')
    literal(INSTALL + 12, HANDLER | 1, INSTALL + 0x80)
    bl(image, INSTALL + 14, REGISTER)
    put(REGISTER, 'f0b5071c0d1c141c002801db2f2f')
    struct.pack_into('<4I', image, VENEER, 0x46C04778, 0xE59FC000, 0xE12FFF1C, veneer)
    for index, (display, (width, height)) in enumerate(clears):
        at = CLEAR + index * 0x20
        put(at, f'{height:02x}210091 0192 00220021{width:02x}23{display:02x}20' if index % 2 else
            f'{height:02x}210091 00220021{width:02x}23{display:02x}200192')
        bl(image, at + 14, VENEER if index == 1 else FILL)
    return bytes(image)


class VideocoreDetectionTests(unittest.TestCase):
    def test_port_pin_and_both_panels(self):
        panel = find_videocore_panels(fixture())
        self.assertEqual({key: panel[key] for key in ('base', 'pin', 'width', 'height', 'outside')},
                         {'base': 0x02800000, 'pin': 0x15, 'width': 0xB0, 'height': 0xDC, 'outside': OUTSIDE})
        self.assertEqual(find_videocore_panels(fixture(base=(4, 0x17), pins=(0x0B, 0x0B)))['base'], 0x02000000)
        self.assertTrue(all(0 <= at < at + size <= 0x4000 for at, size in panel['spans']))

    def test_rejects_open_evidence(self):
        for name, change in {
                'ports differ': dict(read_base=(4, 0x17)), 'port off the bus': dict(base=(3, 0x18)),
                'pins differ': dict(pins=(0x15, 0x16)), 'no such pin': dict(pins=(0x30, 0x30)),
                'other handler': dict(asleep=(0x01002000, 0x01002004)),
                'two main sizes': dict(clears=((0, MAIN), (1, OUTSIDE), (0, OUTSIDE))),
                'no outside panel': dict(clears=((0, MAIN),)), 'odd size': dict(clears=((0, (0xB1, 0xDC)), (1, OUTSIDE))),
                'other call': dict(veneer=0x1801)}.items():
            with self.subTest(name):
                self.assertIsNone(find_videocore_panels(fixture(**change)))

    def test_rejects_missing_parts_and_other_input(self):
        good = fixture()
        for at in (WRITE, READ, FILL, HANDLER, INSTALL, REGISTER):
            image = bytearray(good)
            image[at + 1] ^= 0x40
            self.assertIsNone(find_videocore_panels(bytes(image)), hex(at))
        for size in (0, 1, WRITE + 8, FILL + 0x20, HANDLER + 8, INSTALL + 16, CLEAR + 0x10):
            self.assertIsNone(find_videocore_panels(good[:size]))
        self.assertIsNone(find_videocore_panels(None))


if __name__ == '__main__':
    unittest.main()
