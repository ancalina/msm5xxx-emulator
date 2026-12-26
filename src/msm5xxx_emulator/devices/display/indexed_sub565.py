"""Second RGB565 panel whose controller takes 16-bit registers through a byte port."""
from __future__ import annotations


class IndexedSub565:
    controller = "indexed-sub565"
    owns_port = True
    complete_reason = "indexed-sub565-window"
    width, height = 96, 64
    data_offset = 0x80
    bias = 0

    def __init__(self, port: int) -> None:
        self.port = port
        self.committed = False
        self.rejection = None
        self.sequence = 0
        self.frame = bytes(self.width * self.height * 3)
        self.enabled = False
        self._pixels = bytearray(self.frame)
        self._index = 0
        self._high = None
        self._window = [0, self.width - 1, 0, self.height - 1]
        self._x = self._y = 0
        self._dirty = False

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
            # Index bytes also arrive high first, so the register is the last two.
            self._index = (self._index << 8 | value) & 0xFFFF
            self._high = None
        elif self._high is None:
            self._high = value
        else:
            value |= self._high << 8
            self._high = None
            if self._index == 0x22:
                self._pixel(value)
            else:
                self.flush()
                self._register(value)

    def _register(self, value: int) -> None:
        if self._index == 0x07:
            self.enabled = bool(value & 3)
        elif self._index == 0x16:
            self._window[:2] = value & 0xFF, value >> 8
        elif self._index == 0x17:
            self._window[2:] = value & 0xFF, value >> 8
        elif self._index == 0x21:
            self._x, self._y = value & 0xFF, value >> 8

    def _pixel(self, value: int) -> None:
        if self._x < self.width and self._y < self.height:
            red, green, blue = value >> 11, value >> 5 & 63, value & 31
            at = (self._y * self.width + self._x) * 3
            self._pixels[at:at + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
            self._dirty = True
        left, right, top, bottom = self._window
        self._x += 1
        if self._x > right:
            self._x = left
            self._y += 1
            if self._y > bottom:
                self._y = top
                self.flush()
