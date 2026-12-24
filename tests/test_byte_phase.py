"""Seven source-selected byte GPIO rows, independent of event-table contents."""
import struct
import unittest
from types import SimpleNamespace
from test_byte_rows import _fixture, _put16, _put32, _bl, _branch, _jump
from msm5xxx_emulator.detection.devices.input.byte_rows import byte_row_property
from msm5xxx_emulator.detection.devices.input.transport_projection import matrix_input_command


def fixture():
    image, details = _fixture()
    sense, footer, port = details['sense'], details['footer'], details['port']
    phase_port = 0x0300066c
    def literal(at, reg, pool, value):
        _put32(image, pool, value)
        _put16(image, at, 0x4800 | reg << 8 | (pool - ((at + 4) & ~3)) // 4)
    _put16(image, 0x1c0, 0xb5f0)
    _put16(image, 0x1c2, 0x2700)
    _bl(image, 0x1c4, 0x1000)
    literal(0x1c8, 2, 0x5c0, phase_port)
    _put16(image, 0x1ca, 0x2100)
    _put16(image, 0x1cc, 0x7011)
    _bl(image, 0x1ce, 0x1020)
    _jump(image, 0x1d2, 0x202)
    _put16(image, 0x200, 0x46c0)
    _put16(image, 0x216, 0x0704)
    _put16(image, 0x218, 0x0f24)
    _put16(image, 0x21a, 0x2c0f)
    _put16(image, 0x21e, 0x2f00)
    _bl(image, 0x222, 0x1000)
    literal(0x226, 2, 0x5c0, phase_port)
    _put16(image, 0x228, 0x2140)
    _put16(image, 0x22a, 0x7011)
    _bl(image, 0x22c, 0x1020)
    old = struct.unpack_from('<H', image, sense + 10)[0]
    _put16(image, sense + 10, 0x4900 | (old & 255))
    for offset, word in ((12, 0x5c08), (14, 0x00c3), (16, 0x1a18),
                         (18, 0x391c), (20, 0x1840), (22, 0x5d47)):
        _put16(image, sense + offset, word)
    image[footer + 2:footer + 12] = image[footer:footer + 10]
    footer += 2
    finish = footer + 10
    _jump(image, footer - 2, finish)
    _branch(image, sense + 8, 0, footer)
    _branch(image, footer + 8, 11, details['loop'])
    _bl(image, finish, 0x1000)
    literal(finish + 4, 2, 0x5c0, phase_port)
    _put16(image, finish + 6, 0x2100)
    _put16(image, finish + 8, 0x7011)
    _bl(image, finish + 10, 0x1020)
    _put16(image, finish + 14, 0x2f00)
    _put16(image, finish + 18, 0x2c0f)
    _bl(image, finish + 22, 0x1000)
    literal(finish + 26, 2, 0x5c4, port)
    _put16(image, finish + 28, 0x213f)
    _put16(image, finish + 30, 0x7011)
    _bl(image, finish + 32, 0x1020)
    literal(finish + 36, 0, 0x5c8, 0x03000690)
    extra = finish + 38
    for offset, word in ((0, 0x7900), (2, 0x0700), (4, 0x0f00), (6, 0x280f),
                         (12, 0x5c08), (14, 0x00c3), (16, 0x1a18),
                         (18, 0x391c), (20, 0x1840), (22, 0x7987), (24, 0xbdf0)):
        _put16(image, extra + offset, word)
    literal(extra + 10, 1, 0x5cc, 0x1500)
    end = extra + 24
    _branch(image, 0x21c, 0, end)
    _branch(image, 0x220, 1, end)
    _branch(image, finish + 16, 1, end)
    _branch(image, finish + 20, 0, end)
    _branch(image, extra + 8, 0, end)
    return image, details | dict(extra=extra, finish=finish)


class BytePhaseTests(unittest.TestCase):
    config = SimpleNamespace(load_address=0, flash_size=0x2400,
                             ram_base=0x01000000, ram_size=0x100000)

    def test_source_closed_seventh_row_and_all_cells_need_no_key_table(self):
        image, details = fixture()
        image[0x14e4:0x1510] = bytes(44)
        image[0x1600:0x1620] = bytes(32)
        value, profile = byte_row_property(bytes(image), self.config)
        self.assertTrue(value.startswith('matrix-gpio='))
        self.assertEqual((profile['grammar'], profile['rows'], profile['columns']),
                         ('byte-row-seven-keypad-v1', 7, 4))
        self.assertEqual(profile['row_ports'], [details['port'], 0x0300066c])
        self.assertEqual(profile['row_masks'], [63, 64])
        self.assertEqual(profile['row_wire_order'], list(range(7)))
        self.assertFalse(profile['labels_verified'])
        self.assertEqual(profile['phase_sense_site'], details['extra'])
        for row in range(7):
            for col, sense in enumerate((14, 13, 11, 7)):
                packet = matrix_input_command(profile, (0, row, col), True)
                self.assertEqual(packet[1:], bytes((1, row, sense)))
        image, _ = fixture()
        image[0x14e4:0x1500] = bytes(range(28))
        _, profile = byte_row_property(bytes(image), self.config)
        self.assertEqual(profile['event_codes'], list(range(28)))
        self.assertEqual(profile['event_load_site'], details['sense'] + 22)
        self.assertFalse(profile['labels_verified'])

    def test_navigation_names_need_the_whole_key_set_once(self):
        image, _ = fixture()
        codes = bytes((9, 0x14, 0x12, 0x16, 0x11, 0x0f, 0x13, 0x10, 0x50, 0x52)) + b'123456789*0#'
        image[0x14e4:0x1500] = codes + bytes(6)
        _, profile = byte_row_property(bytes(image), self.config)
        self.assertTrue(profile['labels_verified'])
        self.assertEqual(profile['navigation_events'][1], 0x14)
        image[0x14e4 + len(codes)] = 0x14
        _, profile = byte_row_property(bytes(image), self.config)
        self.assertFalse(profile['labels_verified'])
        self.assertNotIn('navigation_events', profile)

    def test_unclosed_seventh_phase_is_rejected_instead_of_reported_as_six(self):
        image, details = fixture()
        for site in (0x228, 0x21e, details['finish'] + 28, details['extra'] + 22):
            with self.subTest(site=site):
                bad = bytearray(image)
                bad[site] ^= 1
                self.assertEqual(byte_row_property(bytes(bad), self.config), (None, None))
