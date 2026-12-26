"""Byte-indexed RGB565 window panel with a paged monochrome panel on the outside of the fold."""
from __future__ import annotations


class IndexWindow:
    # shortcut: contrast, sleep and scroll registers are ignored; add them if a panel is measured.
    geometry_source = 'runtime:index-window'
    protocol = 'index-window-rgb565'
    disable_fast = True
    port, secondary_port = 0x02000000, 0x02800000

    def __init__(self, width, height, columns, pages):
        if (any(type(value) is not int or not 1 < value <= 256 for value in (width, height))
                or type(columns) is not int or type(pages) is not int
                or not (1 < columns <= 128 and 0 < pages <= 8)):
            raise ValueError('invalid index window panel dimensions')
        self.width, self.height = width, height
        self.rgb = bytearray(width * height * 3)
        self.registers = bytearray(256)
        self.index = self.x = self.y = 0
        self.dirty = False
        self.columns, self.pages = columns, pages
        self.memory = bytearray(columns * pages)
        self.page = self.column = 0
        self.operand = False
        self.secondary_dirty = False
        self.secondary_sequence = 0

    def _select(self, value):
        self.index = value
        frame = bytes(self.rgb) if self.dirty else None
        self.dirty = False
        return frame

    def _register(self, value):
        self.registers[self.index] = value
        if self.index == 0x40:
            self.x = value
        elif self.index == 0x41:
            self.y = value

    def _pixel(self, value):
        if self.x < self.width and self.y < self.height:
            red, green, blue = value >> 11, value >> 5 & 63, value & 31
            at = 3 * (self.y * self.width + self.x)
            self.rgb[at:at + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
            self.dirty = True
        # Register 42 bit 6 limits the address counter to the window in 4D-50.
        x0, y0, x1, y1 = (self.registers[0x4d:0x51] if self.registers[0x42] & 0x40
                          else (0, 0, self.width - 1, self.height - 1))
        if self.x != x1:
            self.x = self.x + 1 & 255
        else:
            self.x = x0
            self.y = y0 if self.y == y1 else self.y + 1 & 255

    def _outside(self, command, value):
        if not command:
            if self.page < self.pages and self.column < self.columns:
                self.memory[self.page * self.columns + self.column] = value
                self.secondary_dirty = True
            self.column = min(self.column + 1, 131)
        elif self.operand:
            self.operand = False
        elif value == 0x81:
            self.operand = True
        elif value & 0xf0 == 0xb0:
            self.page = value & 15
        elif value & 0xf0 == 0x10:
            self.column = self.column & 15 | (value & 15) << 4
        elif value & 0xf0 == 0:
            self.column = self.column & 0xf0 | value

    def write(self, address, size, value):
        if address not in (self.port, self.port + 2, self.secondary_port, self.secondary_port + 2):
            return False, None
        if address == self.port + 2 and size == 2 and 0 <= value <= 0xffff:
            self._pixel(value)
        elif size == 1 and 0 <= value <= 255:
            if address == self.port:
                return True, self._select(value)
            if address == self.port + 2:
                self._register(value)
            else:
                self._outside(address == self.secondary_port, value)
        return True, None

    def secondary_snapshot(self):
        if self.secondary_dirty:
            self.secondary_dirty = False
            self.secondary_sequence += 1
        # The last page holds the top line, and bit 7 is its upper dot.
        height = 8 * self.pages
        frame = b''.join(
            b'\0\0\0' if self.memory[(self.pages - 1 - y // 8) * self.columns + x] >> (7 - y % 8) & 1 else b'\xff\xff\xff'
            for y in range(height) for x in range(self.columns))
        return {'width': self.columns, 'height': height, 'frame': frame,
                'qualified': bool(self.secondary_sequence), 'enabled': None, 'column_offset': None,
                'rejection': None, 'port': self.secondary_port, 'sequence': self.secondary_sequence,
                'detection': 'index-window-writers'}
