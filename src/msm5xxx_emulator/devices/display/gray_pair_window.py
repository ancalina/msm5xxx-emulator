"""Second panel with 16 gray levels, two pixels per byte, behind an indexed port."""
from __future__ import annotations


_LEVELS = bytes(min(level, 15) * 17 for level in range(256))


class GrayPairWindow:
    controller = "gray-pair-window"
    data_offset = 2
    owns_port = True
    complete_reason = "gray-pair-window"
    bias = 0

    def __init__(self, port: int, width: int, height: int) -> None:
        self.port, self.width, self.height = port, width, height
        self.committed = False
        self.rejection = None
        self.sequence = 0
        self.frame = bytes(width * height * 3)
        self._pixels = bytearray(self.frame)
        self._index = None
        self._on, self._sleep = False, False
        # First and last byte column, first and last row.
        self._window = [0, width // 2 - 1, 0, height - 1]
        self._column = self._row = 0
        self._dirty = False

    @property
    def enabled(self) -> bool:
        return self._on and not self._sleep

    def owns(self, address: int) -> bool:
        return address in (self.port, self.port + self.data_offset)

    def flush(self) -> None:
        if self._dirty:
            self._dirty = False
            self.frame = bytes(self._pixels)
            self.committed = True
            self.sequence += 1

    def write(self, address: int, size: int, value: int) -> None:
        if address == self.port:
            self.flush()
            self._index = value & 0xFF
            if self._index == 0x08:
                self._column, self._row = self._window[0], self._window[2]
        elif self._index == 0x08:
            self._pair(value & 0xFF)
        elif self._index == 0x02:
            self._on = bool(value & 1)
        elif self._index == 0x14:
            self._sleep = bool(value & 1)
        elif self._index is not None and 0x34 <= self._index <= 0x37:
            self._window[self._index - 0x34] = value & 0xFF

    def _pair(self, value: int) -> None:
        if self._column * 2 < self.width and self._row < self.height:
            # shortcut: linear gray, upgrade when the level table (B0) needs to be visible.
            at = (self._row * self.width + self._column * 2) * 3
            self._pixels[at:at + 6] = bytes((value & 15,) * 3 + (value >> 4,) * 3).translate(_LEVELS)
            self._dirty = True
        first, last, top, bottom = self._window
        self._column += 1
        if self._column > last:
            self._column = first
            self._row += 1
            if self._row > bottom:
                self._row = top
                self.flush()
