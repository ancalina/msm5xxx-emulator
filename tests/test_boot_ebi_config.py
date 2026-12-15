import struct
import unittest

from msm5xxx_emulator.detection.facts import bind_facts, fact_scope
from msm5xxx_emulator.detection.image_view import ImageView

from msm5xxx_emulator.detection.devices.memory.boot_rules import has_boot_ebi_config_reset
from msm5xxx_emulator.detection.devices.memory.irq_boot import requires_armv5


def fixture():
    image = bytearray(0x400)
    struct.pack_into('<I', image, 0, 0xea000006)
    struct.pack_into('<9I', image, 0x20, 0xe59f01d8, 0xe3a02000,
                     0xe5802000, 0xe59f01d0, 0xe3a01008, 0xe1c010b0,
                     0xe3a00458, 0xe3a01008, 0xe1c010b0)
    struct.pack_into('<2I', image, 0x200, 0x80001600, 0x58000008)
    struct.pack_into('<7I', image, 0x44, 0xe59f0234, 0xe1a0d000,
                     0xe59f0230, 0xee010f10, 0xee110f10, 0xe3800d40, 0xee010f10)
    struct.pack_into('<2I', image, 0x280, 0x64000210, 0x50078)
    struct.pack_into('<6I', image, 0xcc, 0xe59f01dc, 0xe3a01000, 0xe5801000,
                     0xe59f01d4, 0xe3a01000, 0xe5801000)
    struct.pack_into('<2I', image, 0x2b0, 0x600000a8, 0x600000ac)
    struct.pack_into('<2I', image, 0xe4, 0xe59f01cc, 0xe12fff30)
    struct.pack_into('<I', image, 0x2b8, 0xffff0415)
    for index, address in enumerate((0x600000b0, 0x600000b8, 0x600000c0,
                                    0x600000c8, 0x600000b4, 0x600000bc,
                                    0x600000c4, 0x600000cc, 0x600000a0)):
        at = 0x60 + index * 12
        literal = 0x220 + index * 8
        load = 0xe59f1000 | (literal - at - 8)
        if index < 4:
            value = 0xe59f3000 | (literal + 4 - at - 12)
            store = 0xe5813000
            struct.pack_into('<I', image, literal + 4, 0x11111 if index == 0 else 0x12200)
        elif index < 8:
            value, store = 0xe3a03000, 0xe5c13000
        else:
            value, store = 0xe3a03f80, 0xe5813000
        struct.pack_into('<3I', image, at, load, value, store)
        struct.pack_into('<I', image, literal, address)
    return image


class BootEbiConfigTest(unittest.TestCase):
    def test_direct_reset_event_and_exception_output(self):
        image = fixture()
        code = bytes(image[0x44:0xec])
        image[0x2c:0xd4] = code
        for at in range(0x2c, 0xd4, 4):
            word = struct.unpack_from('<I', image, at)[0]
            if word & 0xffff0000 == 0xe59f0000:
                struct.pack_into('<I', image, at, word + 24)
        struct.pack_into('<I', image, 4, 0xea0000bd)
        struct.pack_into('<3I', image, 0x300, 0xe59f0014, 0xe3a01000, 0xe1c010b0)
        struct.pack_into('<I', image, 0x31c, 0x58000008)
        self.assertTrue(has_boot_ebi_config_reset(image))
        struct.pack_into('<I', image, 0x31c, 0x58000000)
        self.assertFalse(has_boot_ebi_config_reset(image))

    def test_reset_link_addresses_values_and_widths(self):
        image = fixture()
        self.assertTrue(has_boot_ebi_config_reset(image))
        self.assertTrue(requires_armv5(image))
        for offset, replacement in ((0, 0xea000007), (0x220, 0x60000044),
                                    (0x224, 0x11110), (0x98, 0xe5813000),
                                    (0xc4, 0xe3a03000), (0x50, 0xea000000),
                                    (0x2b0, 0x600000a4), (0x2b8, 0xffff0414),
                                    (0xe8, 0xe12fff10)):
            with self.subTest(offset=offset):
                changed = bytearray(image)
                struct.pack_into('<I', changed, offset, replacement)
                self.assertFalse(has_boot_ebi_config_reset(changed))
        self.assertFalse(has_boot_ebi_config_reset(image[:0xc0]))

    def test_reset_event_prefix_requires_both_resolved_halfword_outputs(self):
        image = fixture()
        image[0x44:0x44] = bytes(24)
        for at in (0x20, 0x2c):
            struct.pack_into('<I', image, at, struct.unpack_from('<I', image, at)[0] + 24)
        struct.pack_into('<6I', image, 0x44, 0xe59f03b4, 0xe3a01d40, 0xe1c010b0,
                         0xe59f03ac, 0xe3a01d40, 0xe1c010b0)
        struct.pack_into('<2I', image, 0x400, 0x80001200, 0x8000120c)
        self.assertTrue(has_boot_ebi_config_reset(image))
        struct.pack_into('<I', image, 0x404, 0x80001208)
        self.assertFalse(has_boot_ebi_config_reset(image))

    def test_missing_instruction_or_literal_bytes_cannot_supply_ff(self):
        image = bytes(fixture())
        for missing in (0xe9, 0x2ba):
            with self.subTest(missing=missing), fact_scope():
                view = ImageView.sparse(((0, image[:missing]),
                                         (missing + 1, image[missing + 1:])))
                bind_facts(image, view)
                self.assertFalse(has_boot_ebi_config_reset(image))
