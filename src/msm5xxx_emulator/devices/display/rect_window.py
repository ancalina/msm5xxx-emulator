"""Panel with a packed register port and a rectangle in registers 2 to 5.

Register 0 bit 6 runs the columns backwards.  Register 0D bit 0 selects one
RGB565 transfer per pixel; when clear, an RGB666 pixel takes two transfers and
the first one carries its two highest bits.
"""
from __future__ import annotations


class RectWindow:
    # shortcut: power, contrast and display-off commands are ignored; add them if a frame depends on them.
    geometry_source = 'runtime:rect-window'
    protocol = 'rect-window-rgb565'
    disable_fast = True
    port = 0x02000000

    def __init__(self, width, height, data):
        if (any(type(value) is not int or not 1 < value <= 256 for value in (width, height))
                or type(data) is not int or not self.port < data < self.port + 0x1000 or data & 1):
            raise ValueError('invalid rectangle window panel')
        self.width, self.height, self.data = width, height, data
        self.rgb = bytearray(width * height * 3)
        self.window = [0, 0, width - 1, height - 1]
        self.x = self.y = 0
        self.writing = False
        self.reverse, self.wide, self.high = False, False, None

    def _command(self, register, value):
        self.writing, self.high = register == 0x0e, None
        if self.writing:
            left, top, right, _ = self.window
            self.x, self.y = right if self.reverse else left, top
        elif register == 0:
            self.reverse = bool(value & 0x40)
        elif register == 0x0d:
            self.wide = not value & 1
        elif 2 <= register <= 5:
            self.window[register - 2] = value

    def write(self, address, size, value):
        if address not in (self.port, self.data) or size != 2 or not 0 <= value <= 0xffff:
            return False, None
        if address == self.port:
            self._command(value >> 8, value & 0xff)
            return True, None
        if not self.writing:
            return True, None
        if self.wide:
            if self.high is None:
                self.high = value & 3
                return True, None
            value, self.high = self.high << 16 | value, None
            red, green, blue = value >> 12, value >> 6 & 63, value & 63
        else:
            red, green, blue = value >> 11 << 1 | value >> 15, value >> 5 & 63, (value & 31) << 1 | value >> 4 & 1
        if self.x < self.width and self.y < self.height:
            # shortcut: without bit 6 the glass would show a mirror image; no firmware path draws that way.
            column = self.width - 1 - self.x if self.reverse else self.x
            at = 3 * (self.y * self.width + column)
            self.rgb[at:at + 3] = bytes(level << 2 | level >> 4 for level in (red, green, blue))
        left, top, right, bottom = self.window
        first, last, step = (right, left, -1) if self.reverse else (left, right, 1)
        if self.x != last:
            self.x = self.x + step & 0xff
            return True, None
        self.x = first
        if self.y != bottom:
            self.y = self.y + 1 & 0xff
            return True, None
        self.y = top
        return True, bytes(self.rgb)
