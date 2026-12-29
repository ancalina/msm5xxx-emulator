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
    data[0x310:0x350] = b''.join(struct.pack('<II', 0, TABLE - 0x10 + 2 * index) for index in range(8))
    return bytes(data)


def scaled_image(channel=0, gap=0xc):
    """Stack reader, one spare pair less before the rows, and the 0..255 calibration."""
    data = bytearray(image(channel=0))
    data[0x100] = 0xbe
    data[0x240:0x260] = bytes(0x20)
    data[0x240:0x25e] = bytes((channel, 0x20)) + call(0x242, 0x200) + bytes.fromhex(
        'b8717988884203dc0020000000000000401a0102091ab888')
    data[0x300:0x350] = bytes(0x50)
    data[0x300:0x30a] = bytes.fromhex('00102010401060108010')
    data[0x300 + gap:0x320 + gap] = b''.join(
        struct.pack('<II', 0, TABLE - gap + 2 * index) for index in range(4))
    return bytes(data)


def loaded_scale_image(channel=2, gate=0x200):
    """One stored reading, limits chosen by the load, then the 0..255 calibration."""
    data = bytearray(image()) + bytes(0x200)
    data[0x240:0x260] = bytes(0x20)
    data[0x400:0x40a] = bytes((channel, 0x20)) + call(0x402, gate) + bytes.fromhex('071ca071')
    data[0x4a0:0x4b6] = bytes.fromhex('874203dc0020f8bc08bc1847381a0102091aa0880000')
    return bytes(data)


def level_image(channel=2, gate=0x200):
    data = bytearray(image()) + bytes(0x100)
    data[0x100] = 0xbe
    data[0x240:0x260] = bytes(0x20)  # no twice-checked channel
    data[0x400:0x446] = bytes.fromhex('002000000000071ca07100000000002800d0004a004b012019188918c97ab94200dc') + bytes(26) + bytes.fromhex(
        '01300006000e072800db')
    data[0x400:0x406] = bytes((channel, 0x20)) + call(0x402, gate)
    return bytes(data)


def triple_read_image(*, last_channel=0, last_gate=0x200, rows=3):
    """Three channels, and one boot check that scales its third reading."""
    data = bytearray(image())
    data[0x100] = 0xbe
    data[0x240:0x260] = bytes(0x20)
    for site, number, gate in ((0x240, 0, 0x200), (0x246, 0, 0x200), (0x24c, last_channel, last_gate)):
        data[site:site + 6] = bytes((number, 0x20)) + call(site + 2, gate)
    data[0x252:0x25c] = bytes.fromhex('071c03025749181a4118')
    data[0x300:0x350] = bytes(0x50)
    data[0x308:0x30e] = bytes.fromhex('001020108010')
    data[0x310:0x310 + 8 * rows] = b''.join(struct.pack('<II', 0, TABLE - 8 + 2 * index) for index in range(rows))
    return bytes(data)


class MuxBatteryTests(unittest.TestCase):
    def test_reads_the_mux_of_the_twice_checked_channel(self):
        self.assertEqual(find_mux_battery_selector(image()), 0x13)
        self.assertEqual(find_mux_battery_selector(image(descriptor=b'\x20\x00')), 0x23)

    def test_needs_both_checks_on_one_channel(self):
        self.assertIsNone(find_mux_battery_selector(image(second_channel=3)))

    def test_scaled_reading_may_be_stored_twice(self):
        data = bytearray(scaled_image(channel=2))
        data[0x246:0x25e] = bytes.fromhex('3872b870b988884203dc0020000000000000401a0102091a')
        data[0x25e:0x260] = bytes.fromhex('f888')
        data[0x240:0x246] = bytes((2, 0x20)) + call(0x242, 0x200)
        self.assertEqual(find_mux_battery_selector(bytes(data)), 0x53)

    def test_scaled_reading_may_use_the_later_state_fields(self):
        data = bytearray(scaled_image(channel=2))
        data[0x246:0x24a] = bytes.fromhex('b872f988')
        data[0x25c:0x25e] = bytes.fromhex('3889')
        self.assertEqual(find_mux_battery_selector(bytes(data)), 0x53)
        data[0x25c] ^= 1
        self.assertIsNone(find_mux_battery_selector(bytes(data)))

    def test_repeated_channel_tables_must_agree(self):
        data = image() + image()[0x300:0x350]
        self.assertEqual(find_mux_battery_selector(data), 0x13)
        self.assertIsNone(find_mux_battery_selector(image() + image(descriptor=b'\x20\x00')[0x300:0x350]))

    def test_reads_the_mux_of_the_battery_level_channel(self):
        self.assertEqual(find_mux_battery_selector(level_image()), 0x13)
        self.assertIsNone(find_mux_battery_selector(level_image(gate=0x210)))
        self.assertIsNone(find_mux_battery_selector(level_image()[:0x430]))

    def test_calibration_names_the_channel(self):
        self.assertEqual(find_mux_battery_selector(scaled_image()), 0x13)
        self.assertEqual(find_mux_battery_selector(scaled_image(channel=1)), 0x33)
        self.assertIsNone(find_mux_battery_selector(scaled_image(channel=4)))
        self.assertIsNone(find_mux_battery_selector(scaled_image(gap=8)))

    def test_calibration_behind_load_limits_names_the_channel(self):
        self.assertEqual(find_mux_battery_selector(loaded_scale_image()), 0x13)
        self.assertEqual(find_mux_battery_selector(loaded_scale_image(channel=1)), 0x03)
        for changed in (loaded_scale_image(gate=0x210), loaded_scale_image()[:0x4b0]):
            self.assertIsNone(find_mux_battery_selector(changed))

    def test_reads_the_mux_of_the_scaled_channel(self):
        self.assertEqual(find_mux_battery_selector(triple_read_image()), 0x13)
        for changed in (triple_read_image(last_channel=1), triple_read_image(last_gate=0x100), triple_read_image(rows=2),
                        triple_read_image()[:0x310], b''):
            self.assertIsNone(find_mux_battery_selector(changed))


if __name__ == '__main__':
    unittest.main()
