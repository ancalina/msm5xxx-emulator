"""Small Thumb image builder shared by synthetic detector tests."""
import struct

from test_startup_word_copy import LOOP, PLAIN


class ThumbImage(bytearray):
    def code(self, at, text):
        code = bytes.fromhex(text)
        self[at:at + len(code)] = code
        return at + len(code)

    def literal(self, at, pool, value):
        self[at] = (pool - (at + 4 & ~3)) // 4
        struct.pack_into('<I', self, pool, value)

    def call(self, at, target):
        offset = target - at - 4 >> 1
        struct.pack_into('<2H', self, at, 0xF000 | offset >> 11 & 0x7FF, 0xF800 | offset & 0x7FF)

    def startup_copy(self, at, source, target, size):
        """Add the word-copy loop at `at` and its record at `at` + 0x100."""
        row = at + 0x100
        struct.pack_into('<3I', self, row, source, target, size)
        self[at:at + len(LOOP + PLAIN)] = LOOP + PLAIN
        for slot, (offset, value) in enumerate(((0, row + 4), (4, row + 8), (12, row), (18, row + 4))):
            self.literal(at + offset, at + 0x60 + slot * 4, value)
