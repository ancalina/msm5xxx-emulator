"""RGB565 window panel and upside-down mono page panel behind one mode port."""
from __future__ import annotations

# Commands followed by values; the rest of the set takes one, and 00 only switches the display on.
_OPERANDS = {0x00: 0, 0x20: 2}


class ModePageWindow:
    # Display off, contrast and sleep are not modelled: a sleeping panel keeps its last image.
    geometry_source = 'runtime:mode-page-window'
    protocol = 'mode-page-window-rgb565'
    disable_fast = True
    port, main_port, secondary_port = 0x02000000, 0x02000004, 0x0200000C

    def __init__(self, width, height, columns, pages, column_origin):
        if (any(type(value) is not int or not 1 < value <= 256 for value in (width, height))
                or any(type(value) is not int for value in (columns, pages, column_origin))
                or not (0 < pages <= 8 and 0 <= column_origin and 0 < columns <= 132 - column_origin)):
            raise ValueError('invalid mode page panel dimensions')
        self.width, self.height = width, height
        self.rgb = bytearray(width * height * 3)
        self.mode = None
        self.command, self.values, self.operands = None, [], 0
        self.windowed = self.vertical = False
        self.window = {0x4D: 0, 0x4E: 0, 0x4F: width - 1, 0x50: height - 1}
        self.x = self.y = 0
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
            # Bit 7 of the command switches the display off.
            self.command, self.values = value & 0x7F, []
            self.operands = _OPERANDS.get(self.command, 1)
            return self._publish()
        self.operands -= 1
        self.values.append(value)
        if self.command in self.window:
            self.window[self.command] = value
        elif self.command == 0x42:
            self.windowed = bool(value & 0x40)
            self.vertical = bool(value & 0x02)
        elif self.command == 0x40:
            self.x = value
        elif self.command == 0x41:
            self.y = value
        elif self.command == 0x20 and not self.operands:
            self.x, self.y = self.values
        return None

    def _pixel(self, value):
        if self.x < self.width and self.y < self.height:
            red, green, blue = value >> 11, value >> 5 & 63, value & 31
            at = 3 * (self.y * self.width + self.x)
            self.rgb[at:at + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
            self.dirty = True
        x0, y0, x1, y1 = self.window.values() if self.windowed else (0, 0, self.width - 1, self.height - 1)
        column_end, row_end = self.x == x1, self.y == y1
        if not self.vertical or row_end:
            self.x = x0 if column_end else self.x + 1 & 255
        if self.vertical or column_end:
            self.y = y0 if row_end else self.y + 1 & 255
        return self._publish() if column_end and row_end else None

    def _outside(self, value):
        if self.mode:
            column = self.column - self.column_origin
            if self.page < self.pages and 0 <= column < self.columns:
                self.memory[self.page * self.columns + column] = value
                self.secondary_dirty = True
            self.column = min(self.column + 1, 131)
        elif value & 0xF0 == 0xB0:
            self.page = value & 15
        elif value & 0xF0 == 0x10:
            self.column = self.column & 15 | (value & 15) << 4
        elif value & 0xF0 == 0:
            self.column = self.column & 0xF0 | value

    def write(self, address, size, value):
        if address not in (self.port, self.main_port, self.secondary_port):
            return False, None
        if address == self.port:
            self.mode = value if value in (0, 1) else None
        elif self.mode is None:
            pass
        elif address == self.main_port:
            if size == 2 and 0 <= value <= 0xFFFF:
                return True, self._pixel(value) if self.mode else self._command(value & 0xFF)
        elif size == 1 and 0 <= value <= 0xFF:
            self._outside(value)
        return True, None

    def secondary_snapshot(self):
        if self.secondary_dirty:
            self.secondary_dirty = False
            self.secondary_sequence += 1
        # The glass is mounted upside down: the last page is the top of the picture.
        rows = 8 * self.pages
        frame = b''.join(
            b'\0\0\0' if self.memory[row // 8 * self.columns + x] >> row % 8 & 1 else b'\xff\xff\xff'
            for row in range(rows - 1, -1, -1) for x in range(self.columns))
        return {'width': self.columns, 'height': rows, 'frame': frame,
                'qualified': bool(self.secondary_sequence), 'enabled': None, 'column_offset': None,
                'rejection': None, 'port': self.secondary_port, 'sequence': self.secondary_sequence,
                'detection': 'mode-page-window-writers'}


class PortPageWindow(ModePageWindow):
    """The same controllers, each on its own chip select: commands at its port, data two bytes up."""
    geometry_source = 'runtime:port-page-window'
    protocol = 'port-page-window-rgb565'
    main_port, secondary_port = 0x02000000, 0x02C00000

    def write(self, address, size, value):
        port = address & ~2
        if port not in (self.main_port, self.secondary_port):
            return False, None
        self.mode = address >> 1 & 1
        if size not in (1, 2) or not 0 <= value < 1 << 8 * size:
            return True, None
        if port == self.secondary_port:
            if size == 1:
                self._outside(value)
        elif size == self.mode + 1:
            return True, self._pixel(value) if self.mode else self._command(value)
        return True, None
