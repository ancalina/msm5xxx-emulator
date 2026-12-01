"""Synthetic instruction evidence for the external serial RF family."""
import struct
import unittest
from msm5xxx_emulator.detection.devices.baseband.rf_synth import (
    find_serial_rf_synth, machine_properties,
)


class RFSynthDetectionTests(unittest.TestCase):
    def test_relocation_and_reject_changed_wire_or_writer(self):
        for delta in (0, 0x80):
            data = bytearray(0x900)
            reader, writer, table = 0x20 + delta, 0x200 + delta, 0x700
            def half(at, *values):
                struct.pack_into('<' + 'H' * len(values), data, at, *values)
            def literal(at, register, pool, value):
                half(at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
                struct.pack_into('<I', data, pool, value)
            half(reader, 0xb500 | 0xf8, 0x1c00 | 4)
            literal(reader + 4, 0, 0x180 + delta, 0x03000720)
            # LDRH R0,[R0,#16]; LSLS R0,#31; MOVS R3,#0; CMP R0,#0.
            half(reader + 6, 0x8800 | 8 << 6, 31 << 6, 0x2300, 0x2800)
            # Form a seven-bit register address and the slave command header.
            half(writer + 0x1e, 25 << 6 | 4 << 3 | 1,
                 0x0800 | 17 << 6 | 1 << 3 | 1, 0x4300 | 1 << 3)
            half(writer + 0x24, 0x2111, 18 << 6 | 1 << 3 | 1)
            literal(writer + 0x40, 0, writer + 0x180, table)
            # The writer emits three octets, eight falling edges per octet.
            half(writer + 0xde, 0x2708, 8 << 6 | 1 << 3 | 6, 0xd501)
            half(writer + 0xee, 0x6006, 0x6002, 1 << 6 | 1 << 3 | 1,
                 0x6006, 0x3f01, 0xd1f2)
            struct.pack_into('<9I', data, table,
                0x030006e8, 0x03000720, 0x030006f4,
                0x030006ec, 0x03000724, 0x030006f8,
                0x09000008, 0x09000060, 0x09000000)
            # Link the fixed bank-2 pin setup through its interworking thunk.
            initializer, veneer, wrapper, setter = 0x480, 0x500, 0x540, 0x580
            descriptor = 0x14001000
            def call(at, target):
                displacement = (target - at - 4) & 0x7fffff
                half(at, 0xf000 | displacement >> 12,
                     0xf800 | (displacement >> 1) & 0x7ff)
            def branch(at, target, condition):
                half(at, 0xd000 | condition << 8 | ((target - at - 4) // 2) & 255)
            for off, shift, role in ((0, 9, 0), (12, 10, 1)):
                half(initializer + off, 0x2201, shift << 6 | 2 << 3 | 2,
                     0x2102, 0x2000 | role)
                call(initializer + off + 8, veneer)
            half(initializer + 24, 0x22ff, 0x3201, 0x2102, 0x2002)
            call(initializer + 32, veneer)
            half(veneer, 0x4778, 0x46c0)
            struct.pack_into('<III', data, veneer + 4, 0xe59fc000, 0xe12fff1c, wrapper | 1)
            half(wrapper, 0xb580)
            call(wrapper + 2, setter)
            half(wrapper + 6, 0xbc80, 0xbc08, 0x4718)
            literal(writer + 0x28, 5, writer + 0x184, descriptor)
            half(setter, 0xb410, 0x2400, 0x2800)
            literal(setter + 6, 3, setter + 0x80, descriptor)
            branch(setter + 8, setter + 0x1e, 0)
            half(setter + 10, 0x2801)
            branch(setter + 12, setter + 0x28, 0)
            half(setter + 14, 0x2802)
            branch(setter + 16, setter + 0x1a, 1)
            for off, field in ((0x12, 0xc), (0x1e, 0x1c), (0x28, 0x2c)):
                half(setter + off, 0x6000 | (field // 4) << 6 | 3 << 3 | 1,
                     0x6000 | ((field + 4) // 4) << 6 | 3 << 3 | 2,
                     0x3300 | (field + 8), 0xc314)
            image = bytes(data)
            profile = find_serial_rf_synth(image)
            self.assertIsNotNone(profile)
            self.assertEqual((profile['consumer'], profile['writer']), (reader, writer))
            self.assertEqual(machine_properties(image, image), ',serial-rf-synth=on')
            changed = bytearray(image)
            changed[writer + 0x24] ^= 1
            self.assertIsNone(find_serial_rf_synth(bytes(changed)))
            self.assertEqual(machine_properties(image, bytes(changed)), '')
            changed = bytearray(image)
            struct.pack_into('<I', changed, table + 24, 0x0900000c)
            self.assertIsNone(find_serial_rf_synth(bytes(changed)))
            self.assertIsNone(find_serial_rf_synth(image[:table + 30]))
            self.assertIsNone(find_serial_rf_synth(image + image))
            changed = bytearray(image)
            changed[initializer + 2] ^= 0x40
            self.assertIsNone(find_serial_rf_synth(bytes(changed)))
            changed = bytearray(image)
            struct.pack_into('<I', changed, 0x180 + delta, 0x03000724)
            self.assertEqual(machine_properties(image, bytes(changed)), '')
