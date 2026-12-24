"""Main and sub RGB565 window panels that share one command and pixel layout."""
from __future__ import annotations

_COMMAND, _DATA = 0x10, 0x14


class _Panel:
    def __init__(self, width, height):
        self.width, self.height = width, height
        self.pixels = bytearray(width * height * 3)
        self.frame = bytes(self.pixels)
        self.sequence = 0
        self.window = None
        self.x = self.y = 0
        self.dirty = False

    def select(self, x0, y0, x1, y1):
        valid = x0 <= x1 < self.width and y0 <= y1 < self.height
        self.window = (x0, y0, x1, y1) if valid else None
        self.x, self.y = x0, y0

    def pixel(self, value):
        """Store one RGB565 pixel; return a frame when the window is complete."""
        if self.window is None:
            return None
        x0, y0, x1, y1 = self.window
        red, green, blue = value >> 11, value >> 5 & 63, value & 31
        at = (self.y * self.width + self.x) * 3
        self.pixels[at:at + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
        self.dirty = True
        self.x += 1
        if self.x <= x1:
            return None
        self.x = x0
        self.y += 1
        if self.y <= y1:
            return None
        self.y = y0
        return self.take()

    def take(self):
        if not self.dirty:
            return None
        self.dirty = False
        self.frame = bytes(self.pixels)
        self.sequence += 1
        return self.frame


class PairedWindow:
    # Display off is not modelled: a sleeping panel keeps its last image.
    geometry_source = 'runtime:paired-window'
    protocol = 'paired-window-rgb565'
    disable_fast = True
    # Commands of the sub controller that take values on the same port.
    _ARGUMENTS = {0x02: 1, 0x10: 1, 0x20: 1, 0x22: 1, 0x24: 1, 0x26: 1, 0x28: 1, 0x2A: 1, 0x30: 1, 0x32: 1,
                  0x34: 1, 0x40: 1, 0x42: 2, 0x43: 2, 0x53: 1}

    def __init__(self, width, height, port, sub_width, sub_height, sub_port, column, row):
        self.width, self.height, self.port = width, height, port
        self.main, self.sub = _Panel(width, height), _Panel(sub_width, sub_height)
        self.sub_port, self.origin = sub_port, (column, row)
        self.bounds = {}
        self.command, self.arguments = None, []
        self.sub_bounds = {}

    def _main_command(self, value):
        register = value >> 8
        self.main.window = None
        if 2 <= register <= 5:
            self.bounds[register] = value & 0xFF
        elif register == 0x0E and len(self.bounds) == 4:
            self.main.select(*(self.bounds[index] for index in (2, 3, 4, 5)))
        return self.main.take()

    def _sub_command(self, value):
        self.sub.take()
        if self.command is None:
            if value in self._ARGUMENTS:
                self.command, self.arguments = value, []
            return
        self.arguments.append(value & 0xFF)
        if len(self.arguments) < self._ARGUMENTS[self.command]:
            return
        if self.command in (0x42, 0x43):
            origin = self.origin[self.command == 0x42]
            self.sub_bounds[self.command] = [bound - origin & 0xFF for bound in self.arguments]
            if len(self.sub_bounds) == 2:
                (x0, x1), (y0, y1) = self.sub_bounds[0x43], self.sub_bounds[0x42]
                self.sub.select(x0, y0, x1, y1)
        self.command = None

    def write(self, address, size, value):
        for port in (self.port, self.sub_port):
            if address in (port + _COMMAND, port + _DATA):
                break
        else:
            return False, None
        if size != 2:
            return True, None
        if address == self.port + _COMMAND:
            return True, self._main_command(value)
        if address == self.port + _DATA:
            return True, self.main.pixel(value)
        if address == self.sub_port + _COMMAND:
            self._sub_command(value)
        else:
            self.sub.pixel(value)
        return True, None

    def secondary_snapshot(self):
        return {'width': self.sub.width, 'height': self.sub.height, 'frame': self.sub.frame,
                'qualified': bool(self.sub.sequence), 'enabled': None, 'column_offset': None, 'rejection': None,
                'port': self.sub_port, 'sequence': self.sub.sequence, 'detection': 'paired-window-writer'}
