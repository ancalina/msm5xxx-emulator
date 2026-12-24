"""Two-channel tone writer that takes its periods from a note table."""
import struct
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.registry import device_domain
from test_legacy_keypad import branch, literal

tone_table = device_domain('audio.tone_table')
WRITER, TABLE = 0x100, 0x400
DTMF = (697, 770, 852, 941, 1209, 1336, 1477, 1633)


def fixture():
    image = bytearray(0x700)
    at = WRITER
    for word in tone_table._SHAPE.split():
        if word == 'BL':
            branch(image, at, 0x300)
            at += 4
        elif word[0] != 'L':
            image[at:at + 2] = bytes.fromhex(word)
            at += 2
        else:
            at += 2
    values = (TABLE, 10000, 0x030006C0, 0x030006A0, 10000, 0x030006C0)
    for index, ((offset, register), value) in enumerate(zip(tone_table._LITERALS, values)):
        literal(image, WRITER + offset, register, 0x240 + 4 * index, value)
    for note in range(74):
        row = (note, round(307500 * 5 / DTMF[note - 10]), 5) if 10 <= note < 18 else (note, 0, 0)
        struct.pack_into('<HHBBH', image, TABLE + 8 * note, *row, 0, 0)
    return image


class ToneTableTests(unittest.TestCase):
    def test_table_writer_selects_the_existing_tone_block(self):
        image = bytes(fixture())
        tone = device_domain('audio.tone').find_tone_generator(image)
        self.assertEqual((tone['static_status'], tone['reject_reason'], tone['grammar']),
                         ('accepted', None, 'note-table-plus-control-strb-v1'))
        for site in tone['writer_store_offsets']:
            self.assertEqual(image[site + 1] & 0xF8, 0x70)  # strb with an immediate offset
        project = device_domain('audio.transport_projection').qemu_tone_property
        self.assertEqual(project(image, SimpleNamespace(tone_generator=tone, flash_size=len(image))), 'tone=on')
        self.assertIsNone(project(image, SimpleNamespace(tone_generator=tone, flash_size=TABLE)))

    def test_changed_code_literals_and_table_are_rejected(self):
        for at in (WRITER, WRITER + 0x36, WRITER + 0xA4, 0x240, 0x248, 0x24C, 0x254, TABLE + 8 * 5,
                   TABLE + 8 * 10 + 3, TABLE + 8 * 12 + 4, TABLE + 8 * 20 + 2):
            image = fixture()
            image[at] ^= 2
            with self.subTest(at=hex(at)):
                self.assertIsNone(tone_table.find_table_tone_writer(image))
        image = fixture()
        image[TABLE + 80:TABLE + 88], image[TABLE + 88:TABLE + 96] = image[TABLE + 88:TABLE + 96], image[TABLE + 80:TABLE + 88]
        self.assertIsNone(tone_table.find_table_tone_writer(image))

    def test_repeated_and_truncated_images(self):
        self.assertIsNone(tone_table.find_table_tone_writer(fixture() + fixture()))
        for size in (0, WRITER + 0xA0, 0x250, TABLE + 8 * 73):
            self.assertIsNone(tone_table.find_table_tone_writer(fixture()[:size]))


if __name__ == '__main__':
    unittest.main()
