"""Graphic RAM addressed by a window, an address counter and an entry mode."""
from __future__ import annotations


class GramWindow:
    """16-bit index registers: 05 entry mode, 16/17 window, 21 counter, 22 data.

    The window registers hold end<<8 | start and the counter y<<8 | x.  Entry
    mode bit 3 steps the counter down a column first; bits 4 and 5 select the
    increment direction of x and y.  Bit 9 writes whole groups of four columns,
    whose pixels outside the window are padding.  The counter survives a new index write.
    """
    geometry_source = 'runtime:gram-window'
    protocol = 'gram-window-rgb565'
    disable_fast = True

    def __init__(self, width, height, columns, rows, command_port, data_port):
        if not (0 < width <= columns <= 256 and 0 < height <= rows <= 256):
            raise ValueError('invalid graphic RAM geometry')
        self.width, self.height, self.columns, self.rows = width, height, columns, rows
        self.command_port, self.data_port = command_port, data_port
        self.rgb = bytearray(width * height * 3)
        self.registers = {0x05: 0x30, 0x16: (columns - 1) << 8, 0x17: (rows - 1) << 8}
        self.command = None
        self.x = self.y = 0
        self.dirty = False

    def write(self, address, size, value):
        if address == self.command_port:
            self.command = value if size == 2 else None
            if not self.dirty:
                return True, None
            # Text is drawn glyph by glyph inside a larger window.
            self.dirty = False
            return True, bytes(self.rgb)
        if address != self.data_port:
            return False, None
        if size != 2 or self.command is None:
            return True, None
        if self.command != 0x22:
            self.registers[self.command] = value
            if self.command == 0x21:
                self.x, self.y = value & 0xFF, value >> 8
            return True, None
        x0, x1 = self.registers[0x16] & 0xFF, self.registers[0x16] >> 8
        y0, y1 = self.registers[0x17] & 0xFF, self.registers[0x17] >> 8
        mode = self.registers[0x05]
        inside = x0 <= self.x <= x1
        if mode & 0x200:
            x0, x1 = x0 & ~3, x1 | 3
        if not (x0 <= self.x <= x1 < self.columns and y0 <= self.y <= y1 < self.rows):
            return True, None
        if inside and self.x < self.width and self.y < self.height:
            red, green, blue = value >> 11, value >> 5 & 63, value & 31
            offset = 3 * (self.y * self.width + self.x)
            self.rgb[offset:offset + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
            self.dirty = True
        right, down = mode & 0x10, mode & 0x20
        x, x_wrapped = (self.x + 1, self.x == x1) if right else (self.x - 1, self.x == x0)
        y, y_wrapped = (self.y + 1, self.y == y1) if down else (self.y - 1, self.y == y0)
        x = (x0 if right else x1) if x_wrapped else x
        y = (y0 if down else y1) if y_wrapped else y
        if mode & 0x08:
            self.x, self.y = x if y_wrapped else self.x, y
        else:
            self.x, self.y = x, y if x_wrapped else self.y
        if self.dirty and x_wrapped and y_wrapped:
            self.dirty = False
            return True, bytes(self.rgb)
        return True, None
