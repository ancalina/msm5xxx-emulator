"""RGB565 main and RGB444 secondary panel on a companion processor's chip select."""
from __future__ import annotations


class _Panel:
    def __init__(self, width, height):
        if any(type(value) is not int or not 1 < value <= 256 for value in (width, height)):
            raise ValueError('invalid panel dimensions')
        self.width, self.height = width, height
        self.rgb = bytearray(width * height * 3)
        self.window = None
        self.position = 0
        self.dirty = False

    def select(self, x0, y0, x1, y1):
        valid = 0 <= x0 <= x1 < self.width and 0 <= y0 <= y1 < self.height
        self.window = (x0, y0, x1, y1) if valid else None
        self.position = 0

    def pixel(self, colour):
        """Store one pixel; return True when the window is complete."""
        if self.window is None:
            return False
        x0, y0, x1, y1 = self.window
        columns = x1 - x0 + 1
        row, column = divmod(self.position, columns)
        offset = ((y0 + row) * self.width + x0 + column) * 3
        self.rgb[offset:offset + 3] = colour
        self.dirty = True
        self.position += 1
        if self.position < columns * (y1 - y0 + 1):
            return False
        self.position = 0
        return True

    def take(self):
        if not self.dirty:
            return None
        self.dirty = False
        return bytes(self.rgb)


def _rgb565(value):
    red, green, blue = value >> 11, value >> 5 & 63, value & 31
    return bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))


def _rgb444(value):
    return bytes((value >> shift & 15) * 17 for shift in (8, 4, 0))


class CompanionWindow:
    # Display off is not modelled: a sleeping panel keeps its last image.
    geometry_source = 'runtime:companion-window'
    protocol = 'companion-window-rgb565'
    disable_fast = True
    # Parameter count of the secondary controller's commands; it has no separate parameter port.
    _SECONDARY_ARGUMENTS = {0x02: 1, 0x10: 1, 0x20: 1, 0x24: 1, 0x26: 1, 0x28: 1, 0x2A: 1, 0x30: 1, 0x32: 1, 0x34: 1,
                            0x40: 1, 0x42: 2, 0x43: 2, 0x53: 1, 0x55: 1, 0x56: 1, 0x57: 1, 0x59: 4, 0x5A: 1}

    def __init__(self, width, height, port, secondary_width, secondary_height, secondary_port, x_origin, y_origin):
        self.width, self.height, self.port = width, height, port
        self.main = _Panel(width, height)
        self.secondary = _Panel(secondary_width, secondary_height)
        self.secondary_port, self.origin = secondary_port, (x_origin, y_origin)
        self.secondary_frame = bytes(self.secondary.rgb)
        self.secondary_sequence = 0
        self.command, self.arguments = None, []
        self.bounds = {0x15: None, 0x75: None}
        self.secondary_command, self.secondary_arguments = None, []
        self.secondary_bounds = {0x42: None, 0x43: None}

    def _main_command(self, command):
        self.command, self.arguments = command, []
        if command == 0x5C:
            start, end = self.bounds[0x15], self.bounds[0x75]
            if start is None or end is None:
                self.main.window = None
            else:
                self.main.select(*start, *end)

    def _publish_secondary(self):
        frame = self.secondary.take()
        if frame is not None:
            self.secondary_frame = frame
            self.secondary_sequence += 1

    def _secondary_control(self, value):
        if self.secondary_command is not None:
            self.secondary_arguments.append(value)
            if len(self.secondary_arguments) < self._SECONDARY_ARGUMENTS[self.secondary_command]:
                return
            if self.secondary_command in self.secondary_bounds:
                self.secondary_bounds[self.secondary_command] = tuple(self.secondary_arguments)
                rows, columns = self.secondary_bounds[0x42], self.secondary_bounds[0x43]
                if rows is not None and columns is not None:
                    x, y = self.origin
                    self.secondary.select(columns[0] - x, rows[0] - y, columns[1] - x, rows[1] - y)
            self.secondary_command = None
        elif value in self._SECONDARY_ARGUMENTS:
            self.secondary_command, self.secondary_arguments = value, []

    def write(self, address, size, value):
        if address not in (self.port, self.port + 2, self.secondary_port, self.secondary_port + 2):
            return False, None
        if size != 2 or not 0 <= value <= 0xFFFF:
            return True, None
        if address == self.port:
            self._main_command(value >> 8)
            return True, self.main.take()
        if address == self.secondary_port:
            self._publish_secondary()
            self._secondary_control(value & 0xFF)
        elif address == self.secondary_port + 2:
            if self.secondary.pixel(_rgb444(value)):
                self._publish_secondary()
        elif self.command == 0x5C:
            if self.main.pixel(_rgb565(value)):
                return True, self.main.take()
        elif self.command in self.bounds and len(self.arguments) < 2:
            self.arguments.append(value >> 8)
            if len(self.arguments) == 2:
                self.bounds[self.command] = tuple(self.arguments)
        return True, None

    def secondary_snapshot(self):
        return {'width': self.secondary.width, 'height': self.secondary.height,
                'frame': self.secondary_frame, 'qualified': bool(self.secondary_sequence),
                'enabled': None, 'column_offset': None, 'rejection': None,
                'port': self.secondary_port, 'sequence': self.secondary_sequence,
                'detection': 'companion-window-writer'}
