"""Synthetic PMIC ADC reader, channel table and boot power check."""
import struct
import unittest

from msm5xxx_emulator.detection.devices.sbi.mux_battery import find_mux_battery_selector

TABLE = 0x01000020


def call(site, target):
    offset = target - (site + 4)
    return struct.pack('<2H', 0xf000 | offset >> 12 & 0x7ff, 0xf800 | offset >> 1 & 0x7ff)


def image(channel=2, second_channel=2, descriptor=b'\x00\x10'):
    data = bytearray(0x400)
    data[0x100:0x12a] = bytes.fromhex(
        'feb5071c6bf372fa05042d0c01210120cdf08efe3049f8004018406800ab017840782e4c084303210843')
    struct.pack_into('<I', data, ((0x114 + 4) & ~3) + 4 * 0x30, TABLE)
    data[0x200:0x212] = bytes.fromhex('011c0020054bca0000b59a5c002a02d1081c')
    data[0x212:0x216] = call(0x212, 0x100)
    for site, number in ((0x240, channel), (0x24e, second_channel)):
        data[site:site + 10] = bytes((number, 0x20)) + call(site + 2, 0x200) + bytes.fromhex('b82801da')
    # descriptors, then the rows that point at them
    data[0x300:0x310] = bytes(16)
    data[0x304:0x306] = descriptor
    data[0x310:0x330] = b''.join(struct.pack('<II', 0, TABLE - 0x10 + 2 * index) for index in range(4))
    return bytes(data)


def scaled_image(*, last_channel=0, last_gate=0x200, rows=3):
    """Three channels, and one boot check that scales its third reading."""
    data = bytearray(image())
    data[0x100] = 0xbe
    data[0x240:0x260] = bytes(0x20)
    for site, number, gate in ((0x240, 0, 0x200), (0x246, 0, 0x200), (0x24c, last_channel, last_gate)):
        data[site:site + 6] = bytes((number, 0x20)) + call(site + 2, gate)
    data[0x252:0x25c] = bytes.fromhex('071c03025749181a4118')
    data[0x300:0x330] = bytes(0x30)
    data[0x308:0x30e] = bytes.fromhex('001020108010')
    data[0x310:0x310 + 8 * rows] = b''.join(struct.pack('<II', 0, TABLE - 8 + 2 * index) for index in range(rows))
    return bytes(data)


class MuxBatteryTests(unittest.TestCase):
    def test_reads_the_mux_of_the_twice_checked_channel(self):
        self.assertEqual(find_mux_battery_selector(image()), 0x13)
        self.assertEqual(find_mux_battery_selector(image(descriptor=b'\x20\x00')), 0x23)

    def test_needs_both_checks_on_one_channel(self):
        self.assertIsNone(find_mux_battery_selector(image(second_channel=3)))

    def test_reads_the_mux_of_the_scaled_channel(self):
        self.assertEqual(find_mux_battery_selector(scaled_image()), 0x13)
        for changed in (scaled_image(last_channel=1), scaled_image(last_gate=0x100), scaled_image(rows=2),
                        scaled_image()[:0x310], b''):
            self.assertIsNone(find_mux_battery_selector(changed))


if __name__ == '__main__':
    unittest.main()
