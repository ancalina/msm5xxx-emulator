"""Two windowed RGB565 panels that share one register/pixel mode port."""
from __future__ import annotations


class _Panel:
    def __init__(self, width, height):
        if any(type(value) is not int or not 1 < value <= 256 for value in (width, height)):
            raise ValueError('invalid panel dimensions')
        self.width, self.height = width, height
        self.rgb = bytearray(width * height * 3)
        self.bounds = [0, width - 1, 0, height - 1]
        self.x = self.y = 0
        self.dirty = False

    def register(self, value):
        index, data = value >> 8, value & 255
        if index == 6:
            self.x = data
        elif index == 7:
            self.y = data
        elif 8 <= index <= 11:
            self.bounds[index - 8] = data

    def pixel(self, value):
        """Store one pixel; return True when the window is complete."""
        if self.x < self.width and self.y < self.height:
            red, green, blue = value >> 11, value >> 5 & 63, value & 31
            offset = (self.y * self.width + self.x) * 3
            self.rgb[offset:offset + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4,
                                                 blue << 3 | blue >> 2))
            self.dirty = True
        x0, x1, y0, y1 = self.bounds
        if self.x != x1:
            self.x = self.x + 1 & 255
            return False
        self.x = x0
        if self.y != y1:
            self.y = self.y + 1 & 255
            return False
        self.y = y0
        return True

    def take(self):
        if not self.dirty:
            return None
        self.dirty = False
        return bytes(self.rgb)


class ModeWindow:
    # Standby (register 0) is not modelled: a sleeping panel keeps its last image.
    geometry_source = 'runtime:mode-window'
    protocol = 'mode-window-rgb565'
    disable_fast = True
    port = 0x02000000

    def __init__(self, width, height, secondary_width, secondary_height):
        self.width, self.height = width, height
        self.main = _Panel(width, height)
        self.secondary = _Panel(secondary_width, secondary_height)
        self.secondary_frame = bytes(self.secondary.rgb)
        self.secondary_sequence = 0
        self.mode = None

    def _publish_secondary(self):
        frame = self.secondary.take()
        if frame is not None:
            self.secondary_frame = frame
            self.secondary_sequence += 1

    def write(self, address, size, value):
        if address not in (self.port, self.port + 2, self.port + 4):
            return False, None
        if size != 2 or not 0 <= value <= 0xffff:
            self.mode = None
            return True, None
        if address == self.port:
            self.mode = value
            # Text is drawn in short runs that never fill the window.
            self._publish_secondary()
            return True, self.main.take()
        panel = self.main if address == self.port + 2 else self.secondary
        if self.mode == 0:
            panel.register(value)
        elif self.mode == 1 and panel.pixel(value):
            if panel is self.main:
                return True, panel.take()
            self._publish_secondary()
        return True, None

    def secondary_snapshot(self):
        return {'width': self.secondary.width, 'height': self.secondary.height,
                'frame': self.secondary_frame, 'qualified': bool(self.secondary_sequence),
                'enabled': None, 'column_offset': None, 'rejection': None,
                'port': self.port + 4, 'sequence': self.secondary_sequence,
                'detection': 'mode-window-initializer'}
