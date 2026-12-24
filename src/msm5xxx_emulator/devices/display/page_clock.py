"""Byte RGB332 window panel with a paged monochrome panel mounted a quarter turn away."""
from __future__ import annotations

# Commands followed by operand bytes; the 80-93 grey table is two bytes per level.
_OPERANDS = {**dict.fromkeys((0x44, 0x48, 0x4c, 0xa3, 0xb6, 0xb7, 0xbc, 0xbd, 0xbe, 0xbf,
                              0xc0, 0xc1, 0xc3, 0xc8, 0xc9, 0xcb, 0xcc, 0xcd, 0xce, 0xcf), 1),
             **dict.fromkeys(range(0x80, 0x94), 2)}


class PageClock:
    # shortcut: the grey table, contrast and sleep are ignored; add them if a panel is measured.
    geometry_source = 'runtime:page-clock'
    protocol = 'byte-window-rgb332'
    disable_fast = True
    port, secondary_port = 0x02800000, 0x02000000

    def __init__(self, width, height, x_origin, y_origin, columns, pages, column_origin):
        if (any(type(value) is not int or not 1 < value <= 256 for value in (width, height))
                or any(type(value) is not int or value < 0 for value in (x_origin, y_origin, column_origin))
                or x_origin + width > 256 or y_origin + height > 256
                or type(columns) is not int or type(pages) is not int
                or not (0 < pages <= 8 and 0 < columns <= 132 - column_origin)):
            raise ValueError('invalid page clock panel dimensions')
        self.width, self.height = width, height
        self.origin = x_origin, y_origin
        self.rgb = bytearray(width * height * 3)
        self.command, self.operands = None, 0
        self.window = {0xbd: x_origin, 0xbf: x_origin + width - 1, 0xbc: y_origin, 0xbe: y_origin + height - 1}
        self.x, self.y = x_origin, y_origin
        self.dirty = False
        self.columns, self.pages, self.column_origin = columns, pages, column_origin
        self.memory = bytearray(columns * pages)
        self.page = self.column = 0
        self.secondary_dirty = False
        self.secondary_sequence = 0

    def _publish(self):
        frame = bytes(self.rgb) if self.dirty else None
        self.dirty = False
        return frame

    def _command(self, value):
        if not self.operands:
            self.command, self.operands = value, _OPERANDS.get(value, 0)
            return self._publish()
        self.operands -= 1
        if self.command in self.window:
            self.window[self.command] = value
        elif self.command == 0xb7:
            self.x = value
        elif self.command == 0xb6:
            self.y = value
        return None

    def _pixel(self, value):
        x, y = self.x - self.origin[0], self.y - self.origin[1]
        if 0 <= x < self.width and 0 <= y < self.height:
            at = 3 * (y * self.width + x)
            self.rgb[at:at + 3] = bytes(((value >> 5) * 255 // 7, (value >> 2 & 7) * 255 // 7, (value & 3) * 85))
            self.dirty = True
        if self.x != self.window[0xbf]:
            self.x = self.x + 1 & 255
            return None
        self.x = self.window[0xbd]
        self.y = self.window[0xbc] if self.y == self.window[0xbe] else self.y + 1 & 255
        return self._publish()

    def _outside(self, command, value):
        if not command:
            column = self.column - self.column_origin
            if self.page < self.pages and 0 <= column < self.columns:
                self.memory[self.page * self.columns + column] = value
                self.secondary_dirty = True
            self.column = min(self.column + 1, 131)
        elif value & 0xf0 == 0xb0:
            self.page = value & 15
        elif value & 0xf0 == 0x10:
            self.column = self.column & 15 | (value & 15) << 4
        elif value & 0xf0 == 0:
            self.column = self.column & 0xf0 | value

    def write(self, address, size, value):
        if address not in (self.port, self.port + 2, self.secondary_port, self.secondary_port + 2):
            return False, None
        if size != 1 or not 0 <= value <= 255:
            return True, None
        if address == self.port:
            return True, self._command(value)
        if address == self.port + 2:
            return True, self._pixel(value)
        self._outside(address == self.secondary_port, value)
        return True, None

    def secondary_snapshot(self):
        if self.secondary_dirty:
            self.secondary_dirty = False
            self.secondary_sequence += 1
        # The firmware draws its clock on its side: page 0 is the right edge of the upright picture.
        width, height = 8 * self.pages, self.columns
        frame = b''.join(
            b'\0\0\0' if self.memory[(self.pages - 1 - x // 8) * height + y] >> (7 - x % 8) & 1 else b'\xff\xff\xff'
            for y in range(height) for x in range(width))
        return {'width': width, 'height': height, 'frame': frame,
                'qualified': bool(self.secondary_sequence), 'enabled': None, 'column_offset': None,
                'rejection': None, 'port': self.secondary_port, 'sequence': self.secondary_sequence,
                'detection': 'page-clock-writers'}
