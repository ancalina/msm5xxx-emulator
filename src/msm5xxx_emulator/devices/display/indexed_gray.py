"""Four-level gray panel behind a byte-wide 16-bit register port, with a paged monochrome outside panel."""
from __future__ import annotations

from .outside_page import OutsidePage

_DRIVER, _ADDRESS, _DATA = 0x01, 0x11, 0x12
_SHADES = [bytes((shade,)) * 3 for shade in (255, 170, 85, 0)]


class IndexedGray:
    # shortcut: contrast, sleep, rotation and the write mask are ignored; add them if a firmware uses them.
    geometry_source = 'runtime:indexed-gray'
    protocol = 'indexed-gray-2bpp'
    disable_fast = True
    port, secondary_port = 0x02000000, 0x02800000

    def __init__(self, width, height, columns, pages):
        if width != 128 or type(height) is not int or not 0 < height <= 128 or height % 8:
            raise ValueError('invalid indexed gray panel dimensions')
        self.width, self.height = width, height
        self.rgb = bytearray(b'\xff' * (width * height * 3))
        self.index = self.address = 0
        self.high = None
        self.reversed = False
        self.outside = OutsidePage(self.secondary_port, columns, pages)

    def _word(self, word):
        """Store eight pixels, lowest bits first, and advance the memory address."""
        row, column = self.address >> 4, self.address & 15
        self.address = self.address + 1 & 0x7ff
        if row >= self.height:
            return None
        shades = [_SHADES[word >> 2 * pixel & 3] for pixel in range(8)]
        if self.reversed:
            column = 15 - column
            shades.reverse()
        at = 3 * (row * self.width + 8 * column)
        self.rgb[at:at + 24] = b''.join(shades)
        return bytes(self.rgb)

    def write(self, address, size, value):
        if address in (self.secondary_port, self.secondary_port + 2):
            if size == 1 and 0 <= value <= 255:
                self.outside.write(address, value)
            return True, None
        if address not in (self.port, self.port + 2):
            return False, None
        if size != 1 or not 0 <= value <= 255:
            self.high = None
            return True, None
        if self.high is None or self.high[0] != address:
            self.high = address, value
            return True, None
        word, self.high = self.high[1] << 8 | value, None
        if address == self.port:
            self.index = word
        elif self.index == _DRIVER:
            self.reversed = bool(word & 0x100)
        elif self.index == _ADDRESS:
            self.address = word & 0x7ff
        elif self.index == _DATA:
            return True, self._word(word)
        return True, None

    def secondary_snapshot(self):
        # The panel is mounted upside down: column 0 of page 0 is the lower right corner.
        width, height = self.outside.columns, 8 * self.outside.pages
        return self.outside.snapshot(width, height, lambda x, y: (width - 1 - x, height - 1 - y), 'indexed-gray-writers')
