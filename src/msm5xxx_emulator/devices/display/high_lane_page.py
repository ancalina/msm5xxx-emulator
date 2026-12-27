"""Monochrome page panel wired to the upper half of a halfword bus and mounted upside down."""
from __future__ import annotations


class HighLanePage:
    owns_port = True
    complete_reason = "high-lane-page"
    data_offset = 2
    bias = 0

    def __init__(self, port: int, columns: int, pages: int) -> None:
        self.port, self.width, self.height = port, columns, pages * 8
        self.committed = self.enabled = False
        self.rejection = None
        self.sequence = 0
        self.frame = b'\xff' * (columns * pages * 24)
        self._pixels = bytearray(self.frame)
        self._page = self._column = 0
        self._argument = self._dirty = False

    def owns(self, address: int) -> bool:
        return address in (self.port, self.port + self.data_offset)

    def flush(self) -> None:
        if self._dirty:
            self._dirty = False
            self.frame = bytes(self._pixels)
            self.committed = True
            self.sequence += 1

    def write(self, address: int, size: int, value: int) -> None:
        if size != 2:
            return
        value >>= 8
        if address != self.port:
            self._data(value)
            return
        self.flush()
        if self._argument:
            self._argument = False
        elif value == 0x81:  # contrast
            self._argument = True
        elif value & 0xF0 == 0xB0:
            self._page = value & 15
        elif value & 0xF0 == 0x10:
            self._column = self._column & 15 | (value & 15) << 4
        elif value & 0xF0 == 0:
            self._column = self._column & 0xF0 | value
        elif value in (0xAE, 0xAF):
            self.enabled = value == 0xAF

    def _data(self, value: int) -> None:
        if self._column < self.width and self._page * 8 < self.height:
            for bit in range(8):
                at = ((self.height - 1 - self._page * 8 - bit) * self.width + self._column) * 3
                self._pixels[at:at + 3] = b'\0\0\0' if value >> bit & 1 else b'\xff\xff\xff'
            self._dirty = True
        self._column = min(self._column + 1, 255)
        if self._column == self.width:
            self.flush()
