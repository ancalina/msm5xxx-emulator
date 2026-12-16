"""Byte-wide 75/15/5C window panel with RGB565 pixels, high byte first."""
from __future__ import annotations

_RGB565 = 0x28


class FormatWindow:
    # shortcut: only the 16-bit format is decoded, add the others when a firmware selects them.
    # Display off, sleep and contrast are not modelled: the panel keeps its last image.
    geometry_source = 'runtime:format-window'
    protocol = 'format-window-rgb565'
    disable_fast = True

    def __init__(self, width, height, port, x_origin):
        if any(type(value) is not int or not 1 < value <= 256 for value in (width, height)):
            raise ValueError('invalid panel dimensions')
        self.width, self.height, self.port, self.x_origin = width, height, port, x_origin
        self.rgb = bytearray(width * height * 3)
        self.command, self.arguments = None, []
        self.rows = self.columns = self.window = self.high = None
        self.format = None
        self.position = 0
        self.dirty = False

    def _take(self):
        if not self.dirty:
            return None
        self.dirty = False
        return bytes(self.rgb)

    def _start(self):
        self.window, self.position, self.high = None, 0, None
        if self.format != _RGB565 or self.rows is None or self.columns is None:
            return
        (y0, y1), (x0, x1) = self.rows, (value - self.x_origin for value in self.columns)
        if 0 <= x0 <= x1 < self.width and 0 <= y0 <= y1 < self.height:
            self.window = x0, y0, x1, y1

    def _argument(self, value):
        self.arguments.append(value)
        if self.command == 0xBC and len(self.arguments) == 1:
            self.format = value
        elif self.command == 0x75 and len(self.arguments) == 2:
            self.rows = tuple(self.arguments)
        elif self.command == 0x15 and len(self.arguments) == 4:
            low0, high0, low1, high1 = self.arguments
            self.columns = low0 | high0 << 8, low1 | high1 << 8

    def _pixel(self, value):
        if self.high is None:
            self.high = value
            return None
        word, self.high = self.high << 8 | value, None
        x0, y0, x1, y1 = self.window
        columns = x1 - x0 + 1
        row, column = divmod(self.position, columns)
        offset = ((y0 + row) * self.width + x0 + column) * 3
        red, green, blue = word >> 11, word >> 5 & 63, word & 31
        self.rgb[offset:offset + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
        self.dirty = True
        self.position += 1
        if self.position < columns * (y1 - y0 + 1):
            return None
        self.position = 0
        return self._take()

    def write(self, address, size, value):
        if address not in (self.port, self.port + 2):
            return False, None
        if size not in (1, 2):
            return True, None
        # The panel sits on the low byte lane; its halfword writes carry one byte.
        value &= 0xFF
        if address == self.port:
            self.command, self.arguments = value, []
            if value == 0x5C:
                self._start()
            return True, self._take()
        if self.command == 0x5C:
            return True, self._pixel(value) if self.window is not None else None
        if len(self.arguments) < 4:
            self._argument(value)
        return True, None
