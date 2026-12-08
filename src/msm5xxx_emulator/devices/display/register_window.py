"""RGB565 panel whose commands pack the register in the high byte."""
from __future__ import annotations


class RegisterWindow:
    width, height = 176, 220
    # The firmware blits 240 GRAM rows; the glass shows the first 220.
    rows = 240
    geometry_source = 'runtime:register-window'
    protocol = 'register-window-rgb565'

    def __init__(self):
        self.rgb = bytearray(self.width * self.height * 3)
        # 5: window enable (0x10), 6/7: cursor x/y, 8..B: x0, x1, y0, y1
        self.registers = {5: 0, 6: 0, 7: 0, 8: 0, 9: self.width - 1, 10: 0, 11: self.rows - 1}
        self.x = self.y = 0

    def _window(self):
        if not self.registers[5] & 0x10:
            return 0, self.width - 1, 0, self.rows - 1
        return tuple(self.registers[index] for index in (8, 9, 10, 11))

    def write(self, address, size, value):
        if address not in (0x02000000, 0x02000002) or size != 2:
            return False, None
        if address == 0x02000000:
            register = value >> 8
            if register in self.registers:
                self.registers[register] = value & 0xff
                if register == 7:
                    self.x, self.y = self.registers[6], self.registers[7]
            return True, None
        x0, x1, y0, y1 = self._window()
        if not (x0 <= self.x <= x1 < self.width and y0 <= self.y <= y1 < self.rows):
            return True, None
        if self.y < self.height:
            red, green, blue = value >> 11, (value >> 5) & 63, value & 31
            offset = 3 * (self.y * self.width + self.x)
            self.rgb[offset:offset + 3] = bytes(((red << 3) | (red >> 2),
                                                 (green << 2) | (green >> 4),
                                                 (blue << 3) | (blue >> 2)))
        self.x += 1
        if self.x <= x1:
            return True, None
        self.x = x0
        self.y += 1
        if self.y <= y1:
            return True, None
        self.y = y0
        return True, bytes(self.rgb)
