"""75/15/5C window panel whose command and data share one port behind a select latch."""
from __future__ import annotations

from functools import lru_cache


@lru_cache(maxsize=1)
def _colours():
    return tuple(bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
                 for red in range(32) for green in range(64) for blue in range(32))


class LatchWindow:
    # shortcut: only the 16-bit format is decoded, add the others when a firmware selects them.
    # Display off, sleep and contrast are not modelled: the panel keeps its last image.
    geometry_source = 'runtime:latch-window'
    protocol = 'latch-window-rgb565'
    disable_fast = True
    FORMAT = 0x22

    def __init__(self, width, height, port, x_origin):
        if any(type(value) is not int or not 1 < value <= 256 for value in (width, height)):
            raise ValueError('invalid panel dimensions')
        self.width, self.height, self.port, self.x_origin = width, height, port, x_origin
        self.rgb = bytearray(width * height * 3)
        self.data = False
        self.command, self.arguments, self.bounds = None, [], {}
        self.format = None
        self.window, self.words, self.expected = None, [], 0

    def _start(self):
        self.window = None
        if self.format != self.FORMAT or len(self.bounds) != 2:
            return
        (y0, y1), (x0, x1) = self.bounds[0x75], (value - self.x_origin for value in self.bounds[0x15])
        if 0 <= x0 <= x1 < self.width and 0 <= y0 <= y1 < self.height:
            self.window = x0, y0, x1 - x0 + 1
            self.expected = (x1 - x0 + 1) * (y1 - y0 + 1)

    def _draw(self):
        if not self.words:
            return None
        x0, y0, columns = self.window
        pixels = b''.join(map(_colours().__getitem__, self.words))
        self.words.clear()
        for row, start in enumerate(range(0, len(pixels), columns * 3)):
            line = pixels[start:start + columns * 3]
            offset = ((y0 + row) * self.width + x0) * 3
            self.rgb[offset:offset + len(line)] = line
        return bytes(self.rgb)

    def _argument(self, value):
        self.arguments.append(value & 0xFF)
        if self.command == 0xBC and len(self.arguments) == 1:
            self.format = value
        elif self.command in (0x75, 0x15) and len(self.arguments) == 4:
            low0, high0, low1, high1 = self.arguments
            self.bounds[self.command] = low0 | high0 << 8, low1 | high1 << 8

    def collecting(self, address, size):
        """Whether the next write to this port can only be a pixel of the open window."""
        return address == self.port + 4 and size == 2 and self.data and self.window is not None

    def collect(self, address, size, value):
        """Take a pixel that neither completes the window nor ends the run."""
        if len(self.words) + 1 >= self.expected:
            return False
        self.words.append(value)
        return True

    def write(self, address, size, value):
        if address not in (self.port, self.port + 4):
            return False, None
        if size != 2:
            return True, None
        if address == self.port:
            self.data = bool(value & 1)
            return True, None
        if not self.data:
            frame = self._draw()
            self.command, self.arguments, self.window = value & 0xFF, [], None
            if self.command == 0x5C:
                self._start()
            return True, frame
        if self.window is not None:
            self.words.append(value)
            return True, self._draw() if len(self.words) == self.expected else None
        if len(self.arguments) < 4:
            self._argument(value)
        return True, None
