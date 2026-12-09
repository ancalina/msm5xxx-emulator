"""Cursor raster using firmware-proven RGB444 and two-word RGB888 paths."""


class CursorRaster:
    geometry_source = 'runtime:cursor-raster'
    protocol = 'cursor-raster'
    disable_fast = True

    def __init__(self, width, height):
        if (type(width) is not int or type(height) is not int
                or not 1 < width <= 255 or not 1 < height <= 255):
            raise ValueError('invalid cursor raster dimensions')
        self.width, self.height = width, height
        self.rgb = bytearray(width * height * 3)
        self.seen = bytearray(height)
        self.command = None
        self.x = self.y = 0
        self.words = []
        self.mode = None
        self.qualified = False

    def _finish(self):
        if not self.words:
            return None
        words, self.words = self.words, []
        mode = self.mode
        # shortcut: partial runs wait for a full row to identify the pixel
        # format; upgrade when the controller's entry-mode writes are proven.
        if self.x == 0 and len(words) in (self.width, 2 * self.width):
            mode = 1 if len(words) == self.width else 2
        elif (self.x == 0 and self.width % 2 == 0
              and len(words) == 3 * self.width // 2):
            mode = 3
        if mode is None or len(words) % mode:
            return None
        count = len(words) * 2 // 3 if mode == 3 else len(words) // mode
        if not 0 <= self.y < self.height or not 0 <= self.x <= self.width - count:
            return None
        if (mode == 1 and any(word & 0xf000 for word in words)
                or mode == 2 and any(word > 255 for word in words[::2])
                or mode == 3 and any(word > 255 for word in words)):
            return None
        self.mode = mode
        changed = False
        for index in range(count):
            if mode == 1:
                word = words[index]
                r, g, b = word >> 8 & 15, word >> 4 & 15, word & 15
                r, g, b = (r << 1 | r >> 3), (g << 2 | g >> 2), (b << 1 | b >> 3)
                rgb = ((r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2))
            elif mode == 2:
                high, low = words[2 * index:2 * index + 2]
                rgb = (high, low >> 8, low & 255)
            else:
                first, middle, last = words[(index // 2) * 3:(index // 2) * 3 + 3]
                packed = ((first << 4 | middle >> 4) if index % 2 == 0
                          else ((middle & 15) << 8 | last))
                rgb = tuple(((packed >> shift) & 15) * 17 for shift in (8, 4, 0))
            at = 3 * (self.y * self.width + self.x + index)
            pixel = bytes(rgb)
            if self.rgb[at:at + 3] != pixel:
                self.rgb[at:at + 3] = pixel
                changed = True
        if self.x == 0 and count == self.width:
            self.seen[self.y] = 1
        newly_qualified = not self.qualified and all(self.seen)
        if newly_qualified:
            self.qualified = True
        return bytes(self.rgb) if self.qualified and (changed or newly_qualified) else None

    def write(self, address, size, value):
        if address not in (0x02000000, 0x02000002):
            return False, None
        if size != 2 or type(value) is not int or not 0 <= value <= 0xffff:
            self.command, self.words = None, []
            return True, None
        if address == 0x02000000:
            frame = self._finish() if self.command == 0x0b else None
            self.command = value
            return True, frame
        if self.command == 3:
            self.x = value
        elif self.command == 5:
            self.y = value
        elif self.command == 0x0b:
            self.words.append(value)
            if len(self.words) > 2 * self.width:
                self.words.clear()
                self.command = None
        return True, None
