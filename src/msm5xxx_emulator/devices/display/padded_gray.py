"""Complete grayscale transfers from a source-qualified padded row writer."""


class PaddedGray:
    geometry_source = 'runtime:source-padded-gray'
    protocol = 'source-padded-gray'
    disable_fast = True

    def __init__(self, width, height):
        if (type(width) is not int or type(height) is not int
                or not 1 < width <= 320 or not 1 < height <= 320):
            raise ValueError('invalid padded panel dimensions')
        self.width, self.height = width, height
        self.words = []
        self.qualified = False

    def write(self, address, size, value):
        if address != 0x02800010:
            self.words.clear()
            return False, None
        if size != 2 or not 0 <= value <= 0xffff:
            self.words.clear()
            return False, None
        self.words.append(value)
        stride = self.width + 8
        if len(self.words) < 4 + self.height * stride:
            return True, None
        words, self.words = self.words, []
        if (any(words[:4]) or
                any(words[4 + row * stride + col]
                    for row in range(self.height) for col in range(self.width, stride))):
            return True, None
        pixels = [pixel for row in range(self.height)
                  for pixel in words[4 + row * stride:4 + row * stride + self.width]]
        # shortcut: grayscale only; upgrade when colored pixel encoding is proven.
        # Only publish a transfer when all observed pixels encode equal
        # red and blue, with the corresponding six-bit green component.
        # Other pixel formats and colored transfers remain unclaimed.
        if any((p >> 11) != (p & 31) or ((p >> 5) & 63) not in
               (2 * (p & 31), 2 * (p & 31) + 1) for p in pixels):
            return True, None
        if not any(pixels) and not self.qualified:
            return True, None
        self.qualified = True
        frame = bytearray()
        for pixel in pixels:
            red, green, blue = pixel >> 11, (pixel >> 5) & 63, pixel & 31
            frame.extend(((red << 3) | (red >> 2),
                          (green << 2) | (green >> 4),
                          (blue << 3) | (blue >> 2)))
        return True, bytes(frame)
