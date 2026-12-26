"""RGB565 panel whose controller registers are memory mapped and whose GRAM has one linear address."""
from __future__ import annotations

ADDRESS_LOW, ADDRESS_HIGH, PIXEL = 0x0c, 0x10, 0x14


class LinearGram:
    # shortcut: display power and the partial window are ignored; add them if a frame depends on them.
    geometry_source = 'runtime:linear-gram'
    protocol = 'linear-gram-565'
    disable_fast = True

    def __init__(self, width, height, port):
        if any(type(value) is not int or not 1 < value <= 256 for value in (width, height)):
            raise ValueError('invalid linear GRAM panel dimensions')
        self.width, self.height, self.port = width, height, port
        self.rgb = bytearray(width * height * 3)
        self.address = 0
        self.dirty = False

    def write(self, address, size, value):
        offset = address - self.port
        if not 0 <= offset < 0x40:
            return False, None
        if size != 2:
            return True, None
        if offset == PIXEL:
            at = self.address * 3
            if at < len(self.rgb):
                red, green, blue = value >> 11, value >> 5 & 63, value & 31
                self.rgb[at:at + 3] = bytes((red << 3 | red >> 2, green << 2 | green >> 4, blue << 3 | blue >> 2))
                self.dirty = True
            self.address += 1
            return True, None
        if offset == ADDRESS_LOW:
            self.address = self.address & ~0xffff | value
        elif offset == ADDRESS_HIGH:
            self.address = self.address & 0xffff | value << 16
        # Writers set the address again after every row, the last one included.
        frame = bytes(self.rgb) if self.dirty else None
        self.dirty = False
        return True, frame
