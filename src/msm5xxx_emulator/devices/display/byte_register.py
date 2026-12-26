"""High-byte-first transport for packed 44/45 windows and a 21 cursor."""

from .indexed44 import Indexed44


class ByteRegisterPanel(Indexed44):
    geometry_source = 'runtime:byte-register'
    protocol = 'byte-register-rgb565'

    def __init__(self, width, height):
        if (type(width) is not int or type(height) is not int
                or not 1 < width <= 255 or not 1 < height <= 255):
            raise ValueError('invalid register panel dimensions')
        # The native alias at 0x1c002000 emits offset 2 on the LCD trace.
        super().__init__(width, height, command_port=0x1c000000, data_port=0x1c000002)
        self.high = None
        self.x = self.y = 0
        self.seen = bytearray(width * height)
        self.covered = 0
        self.qualified = self.dirty = False

    def write(self, address, size, value):
        if address not in (self.command_port, self.data_port):
            return False, None
        if size != 1 or type(value) is not int or not 0 <= value <= 255:
            self.command, self.high = None, None
            return True, None
        if address == self.command_port:
            frame = bytes(self.rgb) if self.qualified and self.dirty else None
            self.dirty = False
            self.command, self.high, self.written = value, None, 0
            # An interrupted register pair must not revive the previous bounds.
            if value in (0x44, 0x45):
                self.registers.pop(value, None)
            elif value == 0x21:
                self.x = self.y = None
            return True, frame
        if self.high is None:
            self.high = value
            return True, None
        word, self.high = self.high << 8 | value, None
        if self.command in (0x44, 0x45):
            self.registers[self.command] = word
        elif self.command == 0x21:
            self.x, self.y = word & 255, word >> 8
        elif self.command == 0x22:
            pixel = self._write_pixel(word)
            if pixel is not None:
                if not self.seen[pixel]:
                    self.seen[pixel] = 1
                    self.covered += 1
                self.dirty = True
                if not self.written and self.covered == len(self.seen):
                    self.qualified, self.dirty = True, False
                    return True, bytes(self.rgb)
        return True, None
