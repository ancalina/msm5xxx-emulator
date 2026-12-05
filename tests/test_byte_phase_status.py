"""A source-owned bit4 contact retains the original two-scan byte filter."""
import unittest
from types import SimpleNamespace
from test_byte_rows import _put16, _put32, _bl, _branch, _jump
from msm5xxx_emulator.detection.devices.input.byte_phase import phase_status_input


def fixture():
    image = bytearray(0x800)
    entry, join = 0x100, 0x1c0
    state, busy, owner = 0x01001000, 0x01002000, 0x01003000
    def literal(at, register, pool, value):
        _put32(image, pool, value)
        _put16(image, at, 0x4800 | register << 8 | (pool - ((at + 4) & ~3)) // 4)
    for offset, word in {0: 0xb5f0, 4: 0x7b80, 6: 0x2800, 12: 0x7940,
                         14: 0x2800, 20: 0x2104, 26: 0x2700,
                         30: 0x7928, 32: 0x0940, 36: 0x2751}.items():
        _put16(image, entry + offset, word)
    for offset, reg, pool, value in ((2, 0, 0x500, state), (10, 0, 0x504, busy),
                                    (18, 0, 0x508, owner), (28, 5, 0x50c, 0x03000690)):
        literal(entry + offset, reg, pool, value)
    _bl(image, entry + 22, 0x600)
    _branch(image, entry + 34, 2, entry + 40)
    _jump(image, entry + 38, join)
    _jump(image, entry + 40, join + 46)
    for offset in (8, 16):
        _branch(image, entry + offset, 1, join + 46)
    words = {2: 0x7b02, 4: 0x2a01, 8: 0x2100, 10: 0x2a02, 14: 0x2a03,
             18: 0x2f00, 22: 0x7341, 24: 0x2201, 26: 0x7302, 28: 0x20ff,
             36: 0x7347, 38: 0x2f00, 42: 0x2102, 44: 0x7301, 46: 0xbdf0,
             48: 0x7b42, 50: 0x4297, 54: 0x2103, 56: 0x7301, 58: 0x1c38,
             66: 0x7347, 68: 0x2f00, 72: 0x2201, 74: 0x7302, 76: 0x7341,
             80: 0x2104}
    for offset, word in words.items():
        _put16(image, join + offset, word)
    for offset, condition, target in ((6, 0, 36), (12, 0, 48), (16, 1, 46),
                                      (20, 1, 46), (40, 0, 78), (52, 1, 66), (70, 1, 46)):
        _branch(image, join + offset, condition, join + target)
    for offset, target in ((34, 78), (64, 46), (86, 46)):
        _jump(image, join + offset, join + target)
    literal(join, 0, 0x500, state)
    literal(join + 78, 0, 0x508, owner)
    for offset, target in ((30, 0x640), (60, 0x640), (82, 0x620)):
        _bl(image, join + offset, target)
    for target in (0x600, 0x620, 0x640):
        _put16(image, target, 0x4770)
    return image, entry, join


class PhaseStatusTests(unittest.TestCase):
    config = SimpleNamespace(ram_base=0x01000000, ram_size=0x100000)

    def test_separate_active_low_contact_keeps_original_filter_and_sink(self):
        image, entry, join = fixture()
        result = phase_status_input(bytes(image), entry, self.config)
        self.assertIsNotNone(result)
        contact = result['sideband_input']
        self.assertEqual((contact['register'], contact['mask'], contact['polarity'], contact['event']),
                         (0x03000694, 16, 'active-low', 0x51))
        self.assertEqual((result['debounce']['press_equal_scans'], result['debounce']['release_equal_scans']), (2, 1))
        self.assertEqual(result['event_sink'], 0x640)
        for site in (entry + 32, entry + 36, join + 22, join + 50, join + 54):
            bad = bytearray(image)
            bad[site] ^= 1
            self.assertIsNone(phase_status_input(bytes(bad), entry, self.config))
        bad = bytearray(image)
        _bl(bad, join + 30, 0x600)
        self.assertIsNone(phase_status_input(bytes(bad), entry, self.config))
