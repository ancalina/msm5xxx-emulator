"""Pair-addressed RGB444 byte stream with retained partial windows."""


class PackedPair:
    geometry_source = 'runtime:packed-pair-rgb444'
    protocol = 'packed-pair-rgb444'
    disable_fast = True

    def __init__(self, width, height):
        if (type(width) is not int or type(height) is not int or width % 2
                or not 1 < width <= 320 or not 1 < height <= 255):
            raise ValueError('invalid packed pair panel dimensions')
        self.width, self.height = width, height
        self.rgb = bytearray(width * height * 3)
        self.seen = bytearray(width * height)
        self.seen_count = 0
        self.command = None
        self.args = []
        self.columns = self.rows = None
        self.data = bytearray()

    def write(self, address, size, value):
        if address not in (0x1c000000, 0x1c000002):
            return False, None
        if size != 1 or type(value) is not int or not 0 <= value <= 255:
            self.command, self.data = None, bytearray()
            return True, None
        if address == 0x1c000000:
            self.command, self.args = value, []
            self.data.clear()
            return True, None
        if self.command in (0x15, 0x75):
            self.args.append(value)
            if len(self.args) == 2:
                low, high = self.args
                limit = self.width // 2 if self.command == 0x15 else self.height
                bounds = (low, high) if 0 <= low <= high < limit else None
                if self.command == 0x15:
                    self.columns = bounds
                else:
                    self.rows = bounds
            return True, None
        if self.command != 0x5c or self.columns is None or self.rows is None:
            return True, None
        self.data.append(value)
        x0, x1 = self.columns
        y0, y1 = self.rows
        cells = (x1 - x0 + 1) * (y1 - y0 + 1)
        if len(self.data) < cells * 3:
            return True, None
        for index in range(cells):
            b0, b1, b2 = self.data[index * 3:index * 3 + 3]
            # shortcut: RGB channel order is provisional; upgrade when the
            # panel's channel mapping is established from firmware evidence.
            pixels = ((b0 >> 4, b0 & 15, b1 >> 4),
                      (b1 & 15, b2 >> 4, b2 & 15))
            x = 2 * (x0 + index % (x1 - x0 + 1))
            y = y0 + index // (x1 - x0 + 1)
            for dx, rgb in enumerate(pixels):
                at = y * self.width + x + dx
                self.rgb[3 * at:3 * at + 3] = bytes(channel * 17 for channel in rgb)
                if not self.seen[at]:
                    self.seen[at] = 1
                    self.seen_count += 1
        self.data.clear()
        # shortcut: initial publication needs complete coverage; upgrade when
        # the panel's reset pixel contents are established.
        return True, bytes(self.rgb) if self.seen_count == self.width * self.height else None
