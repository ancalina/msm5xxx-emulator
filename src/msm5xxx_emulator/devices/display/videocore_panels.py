"""Two RGB565 panels driven by the VideoCore device.

The native device reports each changed pixel pair at its place in the panel and
marks a finished picture with one halfword at the panel's base.
"""
from __future__ import annotations


def _rgb(value):
    red, green, blue = value >> 11, value >> 5 & 63, value & 31
    return bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))


class VideocorePanels:
    # Panel power is not modelled: a sleeping panel keeps its last image.
    geometry_source = 'runtime:videocore-panels'
    protocol = 'videocore-rgb565'
    disable_fast = True
    PANEL_STEP = 0x100000

    def __init__(self, width, height, port, secondary_width, secondary_height):
        if any(type(value) is not int or not 1 < value <= 256 or value & 1
               for value in (width, height, secondary_width, secondary_height)):
            raise ValueError('invalid panel dimensions')
        self.width, self.height = width, height
        self.sizes = ((width, height), (secondary_width, secondary_height))
        self.ports = tuple(port + self.PANEL_STEP * index for index in (1, 2))
        self.pixels = [bytearray(w * h * 3) for w, h in self.sizes]
        self.secondary_frame = bytes(self.pixels[1])
        self.secondary_sequence = 0

    def write(self, address, size, value):
        for index, port in enumerate(self.ports):
            offset = address - port
            pixels = self.pixels[index]
            if not 0 <= offset < self.PANEL_STEP:
                continue
            if size == 4 and not offset & 3 and offset // 2 * 3 < len(pixels):
                at = offset // 2 * 3
                pixels[at:at + 6] = _rgb(value & 0xFFFF) + _rgb(value >> 16 & 0xFFFF)
            elif size == 2 and not offset:
                if not index:
                    return True, bytes(pixels)
                self.secondary_frame = bytes(pixels)
                self.secondary_sequence += 1
            return True, None
        return False, None

    def secondary_snapshot(self):
        width, height = self.sizes[1]
        return {'width': width, 'height': height, 'frame': self.secondary_frame,
                'qualified': bool(self.secondary_sequence), 'enabled': None,
                'column_offset': None, 'rejection': None, 'port': self.ports[1],
                'sequence': self.secondary_sequence, 'detection': 'videocore-panels'}
