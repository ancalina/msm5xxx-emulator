"""Byte-wide indexed-register LCD with RGB565 GRAM writes."""


class ByteRegisterPanel:
    geometry_source = 'runtime:byte-register'
    protocol = 'byte-register-rgb565'
    disable_fast = True

    def __init__(self, width, height):
        if (type(width) is not int or type(height) is not int
                or not 1 < width <= 255 or not 1 < height <= 255):
            raise ValueError('invalid register panel dimensions')
        self.width, self.height = width, height
        self.rgb = bytearray(width * height * 3)
        self.command = None
        self.high = None
        self.x = self.y = self.count = 0
        self.window_x = self.window_y = False
        self.qualified = self.dirty = False

    def write(self, address, size, value):
        if address not in (0x1c000000, 0x1c000002):
            return False, None
        if size != 1 or type(value) is not int or not 0 <= value <= 255:
            self.command, self.high = None, None
            return True, None
        if address == 0x1c000000:
            frame = bytes(self.rgb) if self.qualified and self.dirty else None
            self.dirty = False
            self.command, self.high, self.count = value, None, 0
            return True, frame
        if self.high is None:
            self.high = value
            return True, None
        word, self.high = self.high << 8 | value, None
        if self.command == 0x44:
            self.window_x = word == (self.width - 1) << 8
        elif self.command == 0x45:
            self.window_y = word == (self.height - 1) << 8
        elif self.command == 0x21:
            self.x, self.y = word & 255, word >> 8
        elif (self.command == 0x22 and self.window_x and self.window_y
              and 0 <= self.x < self.width and 0 <= self.y < self.height):
            at = 3 * (self.y * self.width + self.x)
            r, g, b = word >> 11, word >> 5 & 63, word & 31
            self.rgb[at:at + 3] = bytes(((r << 3) | (r >> 2),
                                        (g << 2) | (g >> 4),
                                        (b << 3) | (b >> 2)))
            self.dirty = True
            self.x += 1
            if self.x == self.width:
                self.x = 0
                self.y = (self.y + 1) % self.height
            self.count += 1
            # shortcut: initial publication needs one full transfer; upgrade
            # when coverage of partial register writes is tracked.
            if self.count == self.width * self.height:
                self.count = 0
                self.qualified, self.dirty = True, False
                return True, bytes(self.rgb)
        return True, None
