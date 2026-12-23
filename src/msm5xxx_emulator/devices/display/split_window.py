"""Main RGB565 window sent whole or in two halves, with an RGB444 outside panel."""
from __future__ import annotations


class SplitWindow:
    # Standby and display-off are not modelled: a sleeping panel keeps its last image.
    geometry_source = 'runtime:split-window'
    protocol = 'split-window-rgb565'
    disable_fast = True
    port, secondary_port = 0x02000000, 0x02800000

    def __init__(self, width, height, secondary_width, secondary_height, x_origin, y_origin):
        if (any(type(value) is not int or not 1 < value <= 256
                for value in (width, height, secondary_width, secondary_height))
                or secondary_width % 2
                or any(type(value) is not int or not 0 <= value <= 255 for value in (x_origin, y_origin))):
            raise ValueError('invalid split window panel dimensions')
        self.width, self.height = width, height
        self.rgb = bytearray(width * height * 3)
        self.bounds = [0, width - 1, 0, height - 1]
        self.words = []
        self.secondary_size = secondary_width, secondary_height
        self.origin = x_origin, y_origin
        self.secondary_rgb = bytearray(secondary_width * secondary_height * 3)
        self.secondary_sequence = 0
        self.dirty = False
        self.command, self.arguments = None, []
        self.columns = self.rows = None
        self.count = 0

    def _finish(self):
        """Draw a finished window: one RGB565 word per pixel, or that word in two halves."""
        words, self.words = self.words, []
        x0, x1, y0, y1 = self.bounds
        if not words or not (x0 <= x1 < self.width and y0 <= y1 < self.height):
            return None
        columns = x1 - x0 + 1
        pixels = columns * (y1 - y0 + 1)
        if len(words) == 2 * pixels:
            words = [high & 0xf800 | low >> 1 & 0x7ff for high, low in zip(words[::2], words[1::2])]
        elif len(words) != pixels:
            return None
        for index, value in enumerate(words):
            y, x = divmod(index, columns)
            red, green, blue = value >> 11, value >> 5 & 63, value & 31
            offset = ((y0 + y) * self.width + x0 + x) * 3
            self.rgb[offset:offset + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4,
                                                 blue << 3 | blue >> 2))
        return bytes(self.rgb)

    def _secondary_write(self, command, value):
        if command:
            self.command, self.arguments, self.count = value, [], 0
        elif self.command in (0x2a, 0x2b):
            self.arguments.append(value)
            if len(self.arguments) == 2:
                axis = self.command - 0x2a
                low, high = (argument - self.origin[axis] for argument in self.arguments)
                bounds = (low, high) if 0 <= low <= high < self.secondary_size[axis] else None
                if axis:
                    self.rows = bounds
                else:
                    self.columns = bounds
        elif self.command == 0x2c and self.columns and self.rows:
            (x0, x1), (y0, y1) = self.columns, self.rows
            columns = x1 - x0 + 1
            # Each byte holds two of the red, green and blue nibbles.
            for nibble in (value >> 4, value & 15):
                y, x = divmod(self.count // 3, columns)
                if y0 + y <= y1:
                    offset = ((y0 + y) * self.secondary_size[0] + x0 + x) * 3 + self.count % 3
                    self.secondary_rgb[offset] = nibble * 17
                    self.dirty = True
                self.count += 1

    def write(self, address, size, value):
        if address in (self.secondary_port, self.secondary_port + 2):
            if size == 1 and 0 <= value <= 255:
                self._secondary_write(address == self.secondary_port, value)
            return True, None
        if address not in (self.port, self.port + 2):
            return False, None
        if size != 2 or not 0 <= value <= 0xffff:
            self.words = []
            return True, None
        if address == self.port:
            frame = self._finish()
            if 8 <= value >> 8 <= 11:
                self.bounds[(value >> 8) - 8] = value & 255
            return True, frame
        if len(self.words) <= 2 * self.width * self.height:
            self.words.append(value)
        return True, None

    def secondary_snapshot(self):
        if self.dirty:
            self.dirty = False
            self.secondary_sequence += 1
        width, height = self.secondary_size
        return {'width': width, 'height': height, 'frame': bytes(self.secondary_rgb),
                'qualified': bool(self.secondary_sequence), 'enabled': None, 'column_offset': None,
                'rejection': None, 'port': self.secondary_port, 'sequence': self.secondary_sequence,
                'detection': 'split-window-test-pattern'}
