"""Second RGB565 panel with an F4..F7 window, fed one byte at a time."""
from __future__ import annotations


class BytePairWindow:
    owns_port = True
    complete_reason = "bytepair-window"
    data_offset = 2
    # Contrast, driver setting and the four window bounds take one value on the command port.
    _ARGUMENT = {0x81, 0xF1, 0xF4, 0xF5, 0xF6, 0xF7}

    def __init__(self, port: int, width: int, height: int, origin: int) -> None:
        self.port, self.width, self.height, self.bias = port, width, height, origin
        self.committed = self.enabled = False
        self.rejection = None
        self.sequence = 0
        self.frame = bytes(width * height * 3)
        self._pixels = bytearray(self.frame)
        self._command = self._high = None
        self._window = {0xF4: origin, 0xF5: 0, 0xF6: origin + width - 1, 0xF7: height - 1}
        self._x = self._y = None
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
        if size != 1:
            return
        if address != self.port:
            # Before a RAM write command these are registers of another controller on the same port.
            if self._x is None:
                return
            if self._high is None:
                self._high = value
            else:
                self._pixel(self._high << 8 | value)
                self._high = None
            return
        self._high = None
        if self._command is not None:
            if self._command in self._window:
                self._window[self._command] = value
            self._command = None
            return
        self.flush()
        if value in self._ARGUMENT:
            self._command = value
        elif value in (0xAC, 0xAF):
            self.enabled = value == 0xAF
        elif value == 0xF9:
            self._x, self._y = self._window[0xF4], self._window[0xF5]

    def _pixel(self, value: int) -> None:
        column = self._x - self.bias
        if 0 <= column < self.width and self._y < self.height:
            red, green, blue = value >> 11, value >> 5 & 63, value & 31
            at = (self._y * self.width + column) * 3
            self._pixels[at:at + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
            self._dirty = True
        self._x += 1
        if self._x > self._window[0xF6]:
            self._x = self._window[0xF4]
            self._y += 1
            if self._y > self._window[0xF7]:
                self._y = self._window[0xF5]
                self.flush()
