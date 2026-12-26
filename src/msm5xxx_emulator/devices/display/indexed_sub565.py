"""Second RGB565 panel whose controller takes 16-bit registers through a byte port."""
from __future__ import annotations


class IndexedSub565:
    controller = "indexed-sub565"
    owns_port = True
    complete_reason = "indexed-sub565-window"
    bias = 0

    def __init__(self, port: int, *, width: int = 96, height: int = 64, data_offset: int = 0x80,
                 left: int = 0, flipped: bool = False) -> None:
        self.port, self.data_offset = port, data_offset
        self.width, self.height, self.left = width, height, left
        # The glass is mounted upside down and the firmware counts both axes down.
        self.flipped = flipped
        self.committed = False
        self.rejection = None
        self.sequence = 0
        self.frame = bytes(self.width * self.height * 3)
        self.enabled = False
        self._pixels = bytearray(self.frame)
        self._index = 0
        self._high = None
        self._window = [left, left + width - 1, 0, height - 1]
        self._x = self._y = 0
        self._entry = 0x30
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
        if self._index == 0x05:
            # shortcut: only the two count directions; add the vertical-first bit when a writer uses it.
            self._entry = value
        elif self._index == 0x07:
            self.enabled = bool(value & 3)
        elif self._index == 0x16:
            self._window[:2] = value & 0xFF, value >> 8
        elif self._index == 0x17:
            self._window[2:] = value & 0xFF, value >> 8
        elif self._index == 0x21:
            self._x, self._y = value & 0xFF, value >> 8

    def _pixel(self, value: int) -> None:
        x, y = self._x - self.left, self._y
        if 0 <= x < self.width and y < self.height:
            if self.flipped:
                x, y = self.width - 1 - x, self.height - 1 - y
            red, green, blue = value >> 11, value >> 5 & 63, value & 31
            at = (y * self.width + x) * 3
            self._pixels[at:at + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
            self._dirty = True
        left, right, top, bottom = self._window
        across, down = self._entry & 0x10, self._entry & 0x20
        if self._x != (right if across else left):
            self._x = self._x + (1 if across else -1) & 0xFF
            return
        self._x = left if across else right
        if self._y != (bottom if down else top):
            self._y = self._y + (1 if down else -1) & 0xFF
            return
        self._y = top if down else bottom
        self.flush()
