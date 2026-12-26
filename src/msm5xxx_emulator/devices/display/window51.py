"""Halfword window commands and a separate RGB565 pixel FIFO."""
from __future__ import annotations


class Window51:
    geometry_source = 'runtime:window51'
    protocol = 'window51-rgb565'

    def __init__(self, width, height, x_origin=0, y_origin=0, byte_commands=False):
        if type(byte_commands) is not bool and byte_commands not in ('selector', 'byte-pixels', 'linear'):
            raise ValueError('invalid window transport')
        if type(width) is not int or type(height) is not int or not 1 < width <= 255 or not 1 < height <= 255:
            raise ValueError('invalid window dimensions')
        if (type(x_origin) is not int or type(y_origin) is not int
                or not 0 <= x_origin <= 256 - width or not 0 <= y_origin <= 256 - height):
            raise ValueError('invalid window origin')
        self.width, self.height = width, height
        self.x_origin, self.y_origin = x_origin, y_origin
        linear = byte_commands == 'linear'
        self.command_port = 0x02800000 if linear else 0x1c000000 if byte_commands else 0x02000000
        self.data_port = (0x02800004 if linear else
                          0x1c000004 if byte_commands == 'byte-pixels' else
                          0x1c000002 if byte_commands else 0x02000002)
        self.command_size = 1 if byte_commands and not linear else 2
        self.pixel_size = 1 if byte_commands == 'byte-pixels' else 2
        self.selector = 0 if byte_commands == 'selector' else None
        self.disable_fast = byte_commands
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
        if (size not in sizes or type(value) is not int or not 0 <= value <= 0xffff
                or (size == 1 and value > 0xff)
                or (address == self.command_port and self.command_size == 1 and value > 0xff)):
            self.pending = None
            self.window = None
            return True, None
        if address == self.command_port:
            self.high = None
            if self.pending is not None:
                self.parameters.append(value)
                count = 2 if self.pending in (0x42, 0x43) else 1
                if len(self.parameters) == count:
                    if self.pending in (0x42, 0x43):
                        self.bounds[self.pending] = tuple(self.parameters)
                        self._select_window()
                    self.pending = None
                return True, None
            if value in (0x42, 0x43):
                self.window = None
                self.bounds.pop(value, None)
            if value in (0x42, 0x43, 0x60, 0x61):
                self.pending = value
                self.parameters = []
            elif value == 0x51:
                self._select_window()
            return True, None
        if self.window is None:
            if self.pending in (0x42, 0x43):
                self.pending = None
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
        self._store(offset, value)
        if self.coverage is not None:
            pixel = offset // 3
            if not self.coverage[pixel]:
                self.coverage[pixel] = 1
                self.covered += 1
        self.cursor += 1
        if self.cursor == expected:
            self.cursor = 0
            if self.coverage is None or self.covered == self.width * self.height:
                self.owns_primary = self.coverage is not None
                return True, bytes(self.rgb)
        return True, None

    def _store(self, offset, value):
        red, green, blue = value >> 11, (value >> 5) & 63, value & 31
        self.rgb[offset:offset + 3] = bytes(((red << 3) | (red >> 2),
                                           (green << 2) | (green >> 4),
                                           (blue << 3) | (blue >> 2)))


class _BytePreview(Window51):
    # shortcut: preserve intensity bytes, replace the preview when a colour lookup is proved.
    def _store(self, offset, value):
        self.rgb[offset:offset + 3] = bytes((value,)) * 3


class FifoWindows:
    """Separate halfword FIFOs, with the outer viewport inside a taller clear."""
    geometry_source = 'runtime:window-fifo'
    protocol = 'window-fifo-rgb565'
    disable_fast = True

    def __init__(self, displays, top, rows):
        self.displays = displays
        main, outside = displays
        self.width, self.height = main.width, main.height
        self.main = Window51(self.width, self.height, byte_commands='linear')
        self.main.command_port, self.main.data_port = main.command_port, main.data_port
        self.secondary = _BytePreview(outside.width, rows, outside.x_origin, top)
        self.secondary.command_port, self.secondary.data_port = outside.command_port, outside.data_port
        first = (outside.y_origin - top) * outside.width * 3
        size = outside.width * outside.height * 3
        if not 0 <= first <= len(self.secondary.rgb) - size:
            raise ValueError('outer viewport outside display RAM')
        self.visible = slice(first, first + size)
        self.published = 0, bytes(size)

    def write(self, address, size, value):
        if address in (self.main.command_port, self.main.data_port):
            return self.main.write(address, size, value)
        if address not in (self.secondary.command_port, self.secondary.data_port):
            return False, None
        if size != 2 or type(value) is not int or not 0 <= value <= 255:
            self.secondary.window = self.secondary.pending = None
            return True, None
        _, frame = self.secondary.write(address, size, value)
        if frame is not None:
            self.published = self.published[0] + 1, frame[self.visible]
        return True, None

    def secondary_snapshot(self):
        panel = self.displays[1]
        sequence, frame = self.published
        return {'width': panel.width, 'height': panel.height, 'frame': frame,
                'qualified': bool(sequence), 'sequence': sequence, 'enabled': None,
                'column_offset': panel.x_origin, 'port': panel.command_port, 'rejection': None,
                'encoding': 'unverified-byte-preview', 'detection': 'byte-window-fifo'}
