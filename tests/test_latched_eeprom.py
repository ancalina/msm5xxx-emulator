"""Pins of the latch-table 24LCxx driver are read from its operands."""
import struct
import unittest
from types import SimpleNamespace
from unittest import mock

from msm5xxx_emulator.detection.devices.eeprom import latched

WRITE, WRITER, READER, READ, INIT = 0x2000, 0x1000, 0x10E4 + 4, 0x3000, 0x4000
ACK, TABLE, GEOMETRY, COPY = 0x800, 0x01000400, 0x01000800, 0x5000


def call(image, at, target):
    offset = target - at - 4
    struct.pack_into("<2H", image, at, 0xF000 | offset >> 12 & 0x7FF, 0xF800 | offset >> 1 & 0x7FF)


def literal(image, at, register, pool, value):
    struct.pack_into("<H", image, at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
    struct.pack_into("<I", image, pool, value)


def body(image, at, spec, masks, bank, pool, value, targets):
    for offset, word, mask in spec.words:
        if mask == 0xFF00:
            word |= masks[offset]
        elif mask == 0xF83F:
            if word & 0xF000 == 0x8000:  # shadow halfword: output +0xC, direction +0xE
                direction = spec is latched._ACK and (offset < 0x14 or offset > 0x74)
                word |= (bank + (0xE if direction else 0xC)) // 2 << 6
            elif word & 0xF000 == 0x6000:
                field = {0x12: 8, 0x82: 8, 0x3C: 4}.get(offset, 0) if spec is latched._ACK else 0
                word |= (bank + field) // 4 << 6
            else:
                word |= masks["sample"] << 6
        struct.pack_into("<H", image, at + offset, word)
    for offset, register in spec.literals:
        literal(image, at + offset, register, pool, value)
    for offset in spec.calls:
        call(image, at + offset, targets.get(offset, 0x700))


def fixture(data=0x40, clock=0x80, bank=0x10):
    image = bytearray(0x6000)
    image[0x100:0x10B] = b"nv24lcxx.c\0"
    body(image, ACK, latched._ACK, {0x08: data, 0x7A: data, 0x24: clock, 0x5A: clock, "sample": data.bit_length()}, bank, ACK + 0x98, TABLE, {})
    # The last literal of the sampler is an unrelated busy flag.
    literal(image, ACK + 0x6E, 0, ACK + 0x9C, 0x01000900)
    masks = {0x1A: data, 0x76: data, 0x3C: clock, 0x5C: clock, 0x98: clock, 0xB8: clock}
    body(image, WRITER, latched._WRITER, masks, bank, WRITER + 0xE4, TABLE, {0xDA: ACK})
    struct.pack_into("<2H", image, READER, 0xB5F0, 0x2700)
    for entry, target in ((WRITE, WRITER), (READ, READER)):
        struct.pack_into("<H", image, entry, 0xB5F0)
        literal(image, entry + 2, 1, entry + 0x40, GEOMETRY)
        call(image, entry + 0x10, target)
    image[INIT:INIT + 18] = latched.EEPROM_24LCXX_X430_INIT_SIGNATURE
    struct.pack_into("<I", image, INIT + 0x14, GEOMETRY)
    struct.pack_into("<3I", image, COPY + bank, 0x03000720 + bank // 4, 0x03000720 + bank // 4, 0x0300072C + bank // 4)
    return image


class LatchedEepromTest(unittest.TestCase):
    def profile(self, image):
        driver = latched.find_latched_driver(bytes(image))
        if driver is None:
            return None
        config = SimpleNamespace(load_address=0, ram_base=0x01000000, ram_size=0x100000, flash_size=len(image),
                                 eeprom_read_address=driver[0], eeprom_write_address=driver[1], eeprom_geometry_address=driver[2])
        copy = SimpleNamespace(source_address=lambda address, size: COPY + address - TABLE)
        with mock.patch.object(latched, "reset_linked_copy", return_value=copy):
            return latched.latched_gpio_profile(bytes(image), config)

    def test_pins_follow_the_operands(self):
        self.assertEqual(self.profile(fixture()), (0x03000720, 4, 0x40, 4, 0x80, 0x10, 0x8000))
        self.assertEqual(self.profile(fixture(0x20, 0x40, 0)), (0x03000720, 0, 0x20, 0, 0x40, 0xC, 0x8000))

    def test_disagreeing_code_is_rejected(self):
        for name, offset, value in (
                ("data and clock share a pin", WRITER + 0x3C, 0x2340), ("ACK releases another pin", ACK + 0x08, 0x2320),
                ("ACK samples another bit", ACK + 0x44, 0x0809 | 5 << 6), ("one store uses another shadow", WRITER + 0x42, 0x8011 | 8 << 6),
                ("no capacity initializer", INIT + 4, 0x0380), ("changed body", WRITER + 0x32, 0x0600), ("reader shape", READER + 2, 0x2701)):
            image = fixture()
            struct.pack_into("<H", image, offset, value)
            self.assertIsNone(latched.find_latched_driver(bytes(image)), name)
        image = fixture()
        for length in (0, ACK + 8, WRITER + 0x20, READER + 2, INIT + 8):
            self.assertIsNone(latched.find_latched_driver(bytes(image[:length])), length)

    def test_port_pointers_must_form_one_bank(self):
        image = fixture()
        struct.pack_into("<I", image, COPY + 0x18, 0x0300072C)
        self.assertIsNone(self.profile(image))


if __name__ == "__main__":
    unittest.main()
