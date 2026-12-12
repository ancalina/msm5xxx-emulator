"""Synthetic compact RF routing and source-bound selector evidence."""
import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.baseband.rf_synth import (
    find_serial_rf_synth, machine_properties,
)


def image(wide=False):
    data = bytearray(0x1200)
    reader, writer, table = 0x20, 0x200, 0x500
    initializer, veneer, wrapper, setter = 0x600, 0x650, 0x680, 0x700
    selector_setter, selector_veneer, selector_init = 0x800, 0x8a0, 0x8c0
    descriptor, selector = 0x14001000, 0x14002000

    def half(at, *values):
        struct.pack_into('<' + 'H' * len(values), data, at, *values)

    def literal(at, register, pool, value):
        half(at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
        struct.pack_into('<I', data, pool, value)

    def call(at, target):
        displacement = (target - at - 4) & 0x7fffff
        half(at, 0xf000 | displacement >> 12,
             0xf800 | (displacement >> 1) & 0x7ff)

    def branch(at, target, condition):
        half(at, 0xd000 | condition << 8 | ((target - at - 4) // 2 & 0xff))

    half(reader, 0xb5f8, 0x1c04)
    literal(reader + 4, 0, 0x180, 0x03000720)
    half(reader + 6, 0x8800 | 8 << 6, 31 << 6, 0x2300, 0x2800)
    half(writer, 0xb5f8, 0x1c0d, 0x1c04, 0x1c16)
    literal(writer + 0xe, 0, 0x3d0, selector)
    half(writer + 0x10, 25 << 6 | 4 << 3 | 1, 0x7800,
         0x0800 | 17 << 6 | 1 << 3 | 1, 0x4000 | 5 << 3 | 6,
         26 << 6, 0x0800 | 10 << 6, 0x4301)
    half(writer + 0x2e, 0x4308, 0x2101, 22 << 6 | 1 << 3 | 1)
    literal(writer + 0x34, 5, 0x3d4, descriptor)
    half(writer + 0x36, 0x4301)
    literal(writer + 0x4e, 0, 0x3d8, table)
    half(writer + 0x50, 0x58c3, 0x601c)
    half(writer + 0xaa, 0x5882, 0x4363, 0x58c0)
    half(writer + 0xb8, 0x4282)
    branch(writer + 0xba, writer + 0x100, 1)
    half(writer + 0xca, 0x2708, 8 << 6 | 1 << 3 | 6, 0xd501)
    half(writer + 0xda, 0x6006, 0x6002, 1 << 6 | 1 << 3 | 1,
         0x6006, 0x3f01, 0xd1f2)
    data[table:table + 36] = bytes(range(36))

    half(initializer, 0x2201, 9 << 6 | 2 << 3 | 2, 0x2102, 0x2000)
    call(initializer + 8, veneer)
    half(initializer + 12, 0x2201, 10 << 6 | 2 << 3 | 2, 0x2102, 0x2001)
    call(initializer + 20, veneer)
    half(initializer + 24, 0x22ff, 0x3201, 0x2102, 0x2002)
    call(initializer + 32, veneer)
    half(veneer, 0x4778, 0x46c0)
    struct.pack_into('<III', data, veneer + 4, 0xe59fc000, 0xe12fff1c, wrapper | 1)
    half(wrapper, 0xb580)
    call(wrapper + 2, setter)
    literal(setter + 6, 3, 0x780, descriptor)
    half(setter, 0xb410, 0x2400, 0x2800)
    branch(setter + 8, setter + 0x1e, 0)
    half(setter + 10, 0x2801)
    branch(setter + 12, setter + 0x28, 0)
    half(setter + 14, 0x2802)
    branch(setter + 16, setter + 0x1a, 1)
    for off, field in ((0x12, 4), (0x1e, 20), (0x28, 36)):
        half(setter + off, 0x6000 | (field // 4) << 6 | 3 << 3 | 1,
             0x6000 | ((field + 4) // 4) << 6 | 3 << 3 | 2,
             0x3300 | (field + 8), 0xc314)

    if wide:
        half(selector_setter, 0xb470, 0x2514, 0x2401, 0x2200, 0x2801)
    else:
        half(selector_setter, 0xb430, 0x2401, 0x2200, 0x2801)
    half(selector_setter + 0x1a, 0x2644 if wide else 0x2544, 0x2800)
    branch(selector_setter + 0x1e, selector_setter + 0x30, 1)
    half(selector_setter + 0x20, 0x700c, 0x705a, 0x701a)
    literal(selector_setter + 0x26, 0, 0x880, selector)
    half(selector_setter + 0x28, 0x709a, 0x7006 if wide else 0x7005,
         0xbc70 if wide else 0xbc30, 0x4770)
    half(selector_veneer, 0x4778, 0x46c0)
    struct.pack_into('<III', data, selector_veneer + 4,
                     0xe59fc000, 0xe12fff1c, selector_setter | 1)
    half(selector_init, 0xb5f8, 0x2000)
    call(selector_init + 4, selector_veneer)
    call(0x900, selector_init)
    call(0x910, writer)
    return bytes(data)


def synthetic_gpio_table(image, table):
    return table is not None and image[table:table + 36] == bytes(range(36))


@patch('msm5xxx_emulator.detection.devices.baseband.rf_synth._gpio_table',
       side_effect=synthetic_gpio_table)
class CompactRFSynthSyntheticTest(unittest.TestCase):
    def test_source_linked_compact_routing_and_rejections(self, _gpio_table):
        source = image()
        profile = find_serial_rf_synth(source)
        self.assertIsNotNone(profile)
        self.assertEqual(profile['writer'], 0x200)
        self.assertEqual(machine_properties(source, source), ',serial-rf-synth=on')
        for at in (0x230, 0x71e, 0x81a, 0x8c2, 0x900):
            changed = bytearray(source)
            changed[at] ^= 1
            with self.subTest(at=at):
                self.assertIsNone(find_serial_rf_synth(bytes(changed)))
                self.assertEqual(machine_properties(source, bytes(changed)), '')
        changed = bytearray(source)
        changed[0x500 + 24] ^= 1
        self.assertIsNone(find_serial_rf_synth(bytes(changed)))
        self.assertIsNone(find_serial_rf_synth(source[:0x800]))
        self.assertIsNone(find_serial_rf_synth(source + source))

    def test_alternate_selector_register(self, _gpio_table):
        source = image(wide=True)
        self.assertEqual(machine_properties(source, source), ',serial-rf-synth=on')
        changed = bytearray(source)
        changed[0x82a] ^= 1
        self.assertIsNone(find_serial_rf_synth(bytes(changed)))


if __name__ == '__main__':
    unittest.main()
