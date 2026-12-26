"""Place synthetic Thumb code, literals, calls and one startup copy in a test image."""
import struct

from test_external_devices import _thumb_bl
from test_startup_word_copy import LOOP, PLAIN


class ThumbImage:
    def __init__(self, size):
        self.data = bytearray(size)

    def code(self, at, text, calls=(), literals=()):
        body = bytes.fromhex(text)
        self.data[at:at + len(body)] = body
        for offset, target in calls:
            struct.pack_into('<2H', self.data, at + offset, *_thumb_bl(at + offset, target))
        for offset, value in literals:
            # Pools follow their code because a literal load reaches 1020 bytes forward.
            pool = at + len(body) + 7 & ~3
            while self.data[pool:pool + 4] != bytes(4):
                pool += 4
            self.words(pool, value)
            self.data[at + offset] = (pool - (at + offset + 4 & ~3)) // 4

    def words(self, at, *values):
        struct.pack_into(f'<{len(values)}I', self.data, at, *values)

    def startup_copy(self, at, source, target, size):
        self.words(at + 0x80, source, target, size)
        self.code(at, (LOOP + PLAIN).hex(), literals=((0, at + 0x84), (4, at + 0x88), (12, at + 0x80), (18, at + 0x84)))
