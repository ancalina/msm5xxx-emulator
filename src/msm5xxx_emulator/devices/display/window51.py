"""Halfword window commands and a separate RGB565 pixel FIFO."""
from __future__ import annotations


class Window51:
    geometry_source = 'runtime:window51'
    protocol = 'window51-rgb565'

    def __init__(self, width, height, x_origin=0, y_origin=0, byte_commands=False):
        if type(byte_commands) is not bool and byte_commands not in ('selector', 'byte-pixels', 'linear', 'counted'):
            raise ValueError('invalid window transport')
        if type(width) is not int or type(height) is not int or not 1 < width <= 255 or not 1 < height <= 255:
            raise ValueError('invalid window dimensions')
        if (type(x_origin) is not int or type(y_origin) is not int
                or not 0 <= x_origin <= 256 - width or not 0 <= y_origin <= 256 - height):
            raise ValueError('invalid window origin')
        self.width, self.height = width, height
        self.x_origin, self.y_origin = x_origin, y_origin
        linear, counted = byte_commands == 'linear', byte_commands == 'counted'
        self.command_port = 0x02800000 if linear else 0x02000000 if counted else 0x1c000000 if byte_commands else 0x02000000
        self.data_port = (0x02800004 if linear else
                          0x02000004 if counted else
                          0x1c000004 if byte_commands == 'byte-pixels' else
                          0x1c000002 if byte_commands else 0x02000002)
        self.command_size = 1 if byte_commands and not linear and not counted else 2
        self.pixel_size = 1 if byte_commands == 'byte-pixels' else 2
        self.selector = 0 if byte_commands == 'selector' else None
        self.disable_fast = byte_commands
        # shortcut: only this transport shows unfinished windows, extend it once the other panels are checked.
        self.show_unfinished = counted
        self.unfinished = False
        self.owns_primary = False
        # shortcut: source-bound primary promotion needs full pixel coverage;
        # upgrade when the panel's reset contents are established.
        self.coverage = bytearray(width * height) if byte_commands else None
        self.covered = 0
        self.high = None
        self.rgb = bytearray(width * height * 3)
        self.bounds = {}
        self.pending = None
        self.parameters = []
        self.cursor = 0
        self.window = None

    def _select_window(self):
        self.cursor = 0
        self.window = None
        if 0x42 in self.bounds and 0x43 in self.bounds:
            x0, x1 = self.bounds[0x43]
            y0, y1 = self.bounds[0x42]
            # Full-window writes can select a different controller origin.
            if (self.coverage is not None and x1 - x0 + 1 == self.width
                    and y1 - y0 + 1 == self.height):
                if not self.owns_primary and (x0, y0) != (self.x_origin, self.y_origin):
                    self.coverage = bytearray(self.width * self.height)
                    self.covered = 0
                self.x_origin, self.y_origin = x0, y0
            if (self.x_origin <= x0 <= x1 < self.x_origin + self.width
                    and self.y_origin <= y0 <= y1 < self.y_origin + self.height):
                self.window = (x0, x1, y0, y1)

    def write(self, address, size, value):
        if address not in (self.command_port, self.data_port):
            return False, None
        if self.selector is not None:
            if size != 2 or not 0 <= value <= 0xffff:
                self.pending = None
                self.window = None
                return True, None
            if address == self.command_port:
                self.selector = value if value in (0, 1) else -1
                return True, None
            if self.selector == 0:
                address, size = self.command_port, 1
            elif self.selector != 1:
                return True, None
        sizes = ((1, 2) if self.command_size == 1 else (2,)) if address == self.command_port else (self.pixel_size,)
        if (size not in sizes or not 0 <= value <= 0xffff
                or (address == self.command_port and self.command_size == 1 and value > 0xff)):
            self.pending = None
            self.window = None
            return True, None
        if address == self.command_port:
            self.high = None
            # A glyph may send fewer pixels than its window holds.
            frame = bytes(self.rgb) if self.unfinished else None
            self.unfinished = False
            if self.pending is not None:
                self.parameters.append(value)
                count = 2 if self.pending in (0x42, 0x43) else 1
                if len(self.parameters) == count:
                    if self.pending in (0x42, 0x43):
                        self.bounds[self.pending] = tuple(self.parameters)
                        self._select_window()
                    self.pending = None
                return True, frame
            if value in (0x42, 0x43, 0x60, 0x61):
                self.pending = value
                self.parameters = []
            elif value == 0x51:
                self._select_window()
            return True, frame
        if self.window is None:
            return True, None
        if self.pixel_size == 1:
            if self.high is None:
                self.high = value
                return True, None
            value, self.high = self.high << 8 | value, None
        x0, x1, y0, y1 = self.window
        width = x1 - x0 + 1
        expected = width * (y1 - y0 + 1)
        x, y = x0 + self.cursor % width, y0 + self.cursor // width
        offset = 3 * ((y - self.y_origin) * self.width + x - self.x_origin)
        red, green, blue = value >> 11, (value >> 5) & 63, value & 31
        self.rgb[offset:offset + 3] = bytes(((red << 3) | (red >> 2),
                                           (green << 2) | (green >> 4),
                                           (blue << 3) | (blue >> 2)))
        if self.coverage is not None:
            pixel = offset // 3
            if not self.coverage[pixel]:
                self.coverage[pixel] = 1
                self.covered += 1
        self.cursor += 1
        self.unfinished = self.show_unfinished and self.covered == self.width * self.height
        if self.cursor == expected:
            self.cursor = 0
            self.unfinished = False
            if self.coverage is None or self.covered == self.width * self.height:
                self.owns_primary = self.coverage is not None
                return True, bytes(self.rgb)
        # The last glyph of a text has no next command, so small windows show every finished row.
        elif self.unfinished and expected <= 1024 and self.cursor % width == 0:
            self.unfinished = False
            return True, bytes(self.rgb)
        return True, None
