"""24LCxx driver that rejects offsets with bit 15 set."""
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.registry import device_domain
from test_legacy_keypad import branch, literal

eeprom = device_domain('eeprom')
guarded = device_domain('eeprom.guarded')
wire = device_domain('eeprom.wire_rules')
gpio = device_domain('eeprom.gpio_facts')
WRITE, READ, MARKER = 0x100, 0x200, 0x300


def place(image, entry, shape, pool, values):
    at = entry
    values = iter(values)
    for word in shape.split():
        if word == 'BL':
            branch(image, at, 0x380)
            at += 4
        elif word[0] == 'L':
            literal(image, at, int(word[1]), pool, next(values))
            pool += 4
            at += 2
        else:
            image[at:at + 2] = bytes.fromhex(word)
            at += 2


def fixture():
    image = bytearray(0x400)
    place(image, WRITE, guarded._WRITE, 0x190, (MARKER, 0x01000900, 0xFFFF, 0x340, 0x37F))
    place(image, READ, guarded._READ, 0x290, (MARKER, 0xFFFF, 0x01000900, 0x340, 0x48F))
    image[MARKER:MARKER + 11] = b'diagnostic\0'
    return image


class GuardedDriverTests(unittest.TestCase):
    def test_entries_and_capacity(self):
        image = bytes(fixture())
        self.assertEqual(guarded.find_24lcxx_guarded_driver(image), (READ, WRITE, 0x8000))
        entries = eeprom.capture_entries(image)
        self.assertEqual((entries.read, entries.write, entries.geometry, entries.capacity), (READ, WRITE, None, 0x8000))

    def test_missing_links_and_truncation(self):
        for at in (WRITE, WRITE + 0x16, READ, READ + 0x16, 0x190, 0x198, 0x290, 0x294, MARKER):
            image = fixture()
            image[at] ^= 0x80 if at == MARKER else 1
            with self.subTest(at=hex(at)):
                self.assertIsNone(guarded.find_24lcxx_guarded_driver(image))
        self.assertIsNone(guarded.find_24lcxx_guarded_driver(fixture() + fixture()))
        for size in (0, WRITE + 0x40, READ + 0x40, MARKER + 4):
            self.assertIsNone(guarded.find_24lcxx_guarded_driver(fixture()[:size]))

    def test_profile_needs_the_same_driver_and_its_wires(self):
        config = SimpleNamespace(eeprom_read_address=READ, eeprom_write_address=WRITE, eeprom_geometry_address=None,
                                 eeprom_static_capacity=0x8000, load_address=0)
        image = bytes(fixture())
        self.assertEqual(eeprom.eeprom_gpio_profile(image, config), (None, 'gpio-line-shape-mismatch'))
        config.eeprom_read_address = WRITE
        self.assertEqual(eeprom.eeprom_gpio_profile(image, config), (None, 'transport-entry-signature-mismatch'))
        config.eeprom_static_capacity = 0x2000  # the older static class keeps its own path
        self.assertEqual(eeprom.eeprom_gpio_profile(image, config), (None, None))


class WireTests(unittest.TestCase):
    def test_inverted_mask_clears_a_line(self):
        def transition(invert):
            image = bytearray(32)
            # ldr r4, port; ldrb r1, [r4]; movs r3, #0x80; mvns r3, r3; ands r1, r3; strb r1, [r4]; bx lr
            struct.pack_into('<7H', image, 0, 0x4C03, 0x7821, 0x2380, 0x43DB if invert else 0x46C0, 0x4019, 0x7021, 0x4770)
            struct.pack_into('<I', image, 16, 0x0300066C)
            facts = facts_for(bytes(image))
            function = facts.function(CodeAddress(0, 'thumb'))
            return gpio._gpio_store_transitions(facts, function, [item for item in function.accesses if item.operation == 'write'])

        self.assertEqual(transition(True), (('bics', 0x80),))
        self.assertEqual(transition(False), (('bics', 0x7F),))  # not one line, so no wire uses it

    def test_wires_may_cross_an_aligned_window(self):
        from test_qemu_input_transport import _complete_byte_gpio_fixture, _thumb_bl_bytes

        def profiles(clock, direction):
            image = bytearray(b'\xff' * 0x1400)
            writer, reader, ack, write, read = 0x400, 0x600, 0x200, 0x800, 0x900
            _complete_byte_gpio_fixture(image, writer, reader, ack)
            for old, new in ((0x03000660, clock), (0x03000678, direction)):
                image = bytearray(bytes(image).replace(struct.pack('<I', old), struct.pack('<I', new)))
            for entry, owner in ((write, writer), (read, reader)):
                struct.pack_into('<H', image, entry, 0xB500)
                image[entry + 2:entry + 6] = _thumb_bl_bytes(entry + 2, owner)
                struct.pack_into('<H', image, entry + 6, 0xBD00)
            return wire._direct_byte_gpio_profiles(
                facts_for(bytes(image)), (CodeAddress(write, 'thumb'), CodeAddress(read, 'thumb')), 0x8000)

        self.assertEqual(profiles(0x03000660, 0x03000678), {(0x03000660, 4, 1, 0, 0x20, 0x18, 0x8000)})
        self.assertEqual(profiles(0x03000668, 0x03000680), {(0x03000664, 0, 1, 4, 0x20, 0x1C, 0x8000)})
        self.assertEqual(profiles(0x03000668, 0x03000684), set())  # 32 bytes apart


if __name__ == '__main__':
    unittest.main()
